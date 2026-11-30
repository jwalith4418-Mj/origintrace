"""Pipeline: discovery -> classification -> validation -> scoring.

The order is not arbitrary:

1. **Baseline first.** Without the public page there is nothing to compare
   against, and comparing against nothing is how tools report a parking page as
   an origin.
2. **Classify before validating.** A Cloudflare edge node never needs a vhost
   probe; skipping it saves most of the runtime on a CDN-protected target.
3. **Validate, then score.** Scoring reads evidence, so it must run last.

Each stage records what it skipped and why, and every skip surfaces in the
report. A silent skip looks identical to a negative result, which is the single
easiest way to mislead an operator.
"""

from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Iterable, List, Optional

from origintrace import discover as discovery
from origintrace import evidence as scoring
from origintrace import intel, probe, validate
from origintrace.credentials import Credentials
from origintrace.models import (
    Candidate,
    Evidence,
    EvidenceKind,
    OriginType,
    ScanContext,
    digest,
)

logger = logging.getLogger("origintrace.pipeline")


@dataclass
class Options:
    """Knobs exposed by the CLI, grouped so the pipeline signature stays small."""

    #: Skip TLS identity checks — useful behind a TLS-terminating proxy.
    tls: bool = True

    #: Compare TLS stack fingerprints. One extra handshake per candidate.
    tlsfp: bool = True

    #: Run the JARM-style active fingerprint (ten crafted ClientHellos per host).
    #: Off by default: it is roughly twenty extra connections per host, which is
    #: acceptable for a handful of candidates and rude for forty.
    jarm: bool = False

    #: Compare favicons. Cheap and strong, but does one extra request per IP.
    favicon: bool = True

    #: Enrich candidates with ASN/hosting context through Team Cymru DNS.
    asn: bool = True

    #: Run the advanced passive sources (SPF, robots, CSP, wayback, reverse-IP).
    extended: bool = False

    #: Extra subdomain hints to resolve.
    subdomains: List[str] = field(default_factory=list)

    #: Network timeout for HTTP probes.
    timeout: float = 8.0

    #: Hard cap on candidates, so a wildcard-DNS target cannot melt the run.
    max_candidates: int = 40

    #: Hard cap on discovered hostnames before DNS resolution.
    max_hostnames: int = 300

    #: Concurrent candidate validation workers. Six keeps a full scan useful
    #: without turning it into a load test.
    validate_workers: int = 6

    #: Use the built-in hint wordlist in addition to ``subdomains``.
    use_hints: bool = False

    #: Optional provider keys, loaded from the environment by default.
    credentials: Credentials = field(default_factory=Credentials.from_env)

    #: Called as ``progress(stage, message)`` so the CLI can stream results.
    progress: Optional[object] = None


def _emit(options: Options, stage: str, message: str) -> None:
    """Send a live progress line if a callback was supplied."""
    callback = options.progress
    if callable(callback):
        try:
            callback(stage, message)
        except Exception:  # noqa: BLE001 - progress must never break a scan
            pass


def _baseline(context: ScanContext, options: Options) -> None:
    """Fetch the public page and store what later stages compare against."""
    response = probe.baseline(context.target, timeout=options.timeout)
    context.baseline_status = response.status
    context.baseline_title = response.title
    context.baseline_headers = dict(response.headers)
    context.baseline_body_hash = response.body_hash

    # The raw body is kept on the context (not in ``stats``), because scoring
    # needs it and dropping it would silently degrade every similarity check.
    context.stats["_baseline_body_len"] = len(response.body)
    setattr(context, "_baseline_body", response.body)
    context.baseline_hfp = response.header_fingerprint()

    # The public edge's certificate is a useful baseline: a stale or undisclosed
    # CDN address often presents the exact same certificate while serving a
    # default page. That combination is an edge node, not an origin.
    for ip in probe.resolve(context.target, "A")[:1]:
        certificate = probe.certificate(ip, context.target,
                                        timeout=options.timeout)
        if certificate.ok and certificate.sha256:
            context.baseline_cert_sha256 = certificate.sha256
            break

    if not response.ok:
        context.warn(
            f"baseline fetch failed ({response.error or response.status}); "
            "content comparison will be limited to header/behaviour signals"
        )
        return

    # Favicon is part of the baseline because it is the strongest cheap signal.
    if options.favicon:
        icon = _fetch_favicon(context.target, options.timeout)
        if icon:
            context.baseline_favicon = icon

    context.bump("baseline_ok")


def _fetch_favicon(target: str, timeout: float) -> str:
    import hashlib
    import httpx
    base = target if "://" in target else f"https://{target}"
    try:
        with httpx.Client(timeout=timeout, verify=False, trust_env=False) as client:
            response = client.get(f"{base.rstrip('/')}/favicon.ico")
            if response.status_code == 200 and response.content:
                return hashlib.sha256(response.content).hexdigest()[:16]
    except Exception:  # noqa: BLE001
        pass
    return ""


def _classify(candidates: Iterable[Candidate], context: ScanContext) -> None:
    """Attach CDN facts so downstream stages can skip edge nodes."""
    for candidate in candidates:
        owner = intel.cdn_owner(candidate.ip)
        candidate.is_cdn = owner is not None
        candidate.cdn_name = owner or ""
        if owner:
            candidate.add(Evidence(
                kind=EvidenceKind.HOSTED_ON_CDN,
                source="intel",
                confidence=1.0,
                details={"provider": owner},
            ))
            context.bump("edge_nodes")
        else:
            context.bump("non_cdn")


def _demote_cdn_edge(candidate: Candidate, context: ScanContext) -> None:
    """Treat a certificate-identical default page as an edge, not an origin.

    Large CDNs own thousands of small prefixes, so a static range file will
    always lag behind. When an address presents the public site's exact
    certificate but serves a default page, it is almost certainly another edge
    node: an origin would serve the site, and an unrelated host would not have
    the certificate. This is a safety net, not a replacement for the range data.
    """
    if not context.baseline_cert_sha256 or not context.baseline_body_hash \
            or not getattr(context, "_baseline_body", "") \
            or not candidate.has(EvidenceKind.DEFAULT_PAGE):
        return
    for item in candidate.evidence:
        if item.kind not in (EvidenceKind.TLS_EXACT_SAN,
                             EvidenceKind.TLS_WILDCARD_SAN):
            continue
        if item.details.get("sha256") != context.baseline_cert_sha256:
            continue
        if not candidate.is_cdn:
            candidate.is_cdn = True
            candidate.cdn_name = candidate.cdn_name or "CDN edge (cert reuse)"
            candidate.add(Evidence(
                kind=EvidenceKind.HOSTED_ON_CDN,
                source="tls-cert",
                confidence=1.0,
                details={"reason": "baseline certificate on a default page"},
            ))
            context.bump("edge_nodes")
            context.stats["non_cdn"] = max(
                0, int(context.stats.get("non_cdn", 0)) - 1)
        return


def _prioritise(candidates: List[Candidate]) -> List[Candidate]:
    """Order candidates so the cap keeps the most promising addresses.

    Discovery order is an implementation detail. A candidate that is not a CDN
    and was seen by several independent sources is worth probing before the
    twentieth Cloudflare edge, even if it was discovered last.
    """
    def rank(candidate: Candidate) -> tuple:
        score = 0
        if candidate.is_cdn is False:
            score += 1000
        elif candidate.is_cdn is None:
            score += 500
        score += 20 * len(candidate.discovered_by)
        trail = " ".join(candidate.discovered_by)
        if "dns: current A record" in trail:
            score += 300
        elif "aaaa: current AAAA record" in trail:
            score += 250
        if candidate.has(EvidenceKind.PASSIVE_DNS_HISTORY):
            score += 100
        if candidate.has(EvidenceKind.CERT_TRANSPARENCY):
            score += 80
        if candidate.has(EvidenceKind.SPF_OR_MX_LEAK):
            score += 60
        if candidate.has(EvidenceKind.SUBDOMAIN_UNIQUE_IP):
            score += 40
        return (-score, candidate.ip)

    return sorted(candidates, key=rank)


def run(context: ScanContext, options: Optional[Options] = None) -> ScanContext:
    """Execute the full pipeline for ``context.target``."""
    options = options or Options()
    started = time.monotonic()

    # ── 1. baseline ─────────────────────────────────────────────────────────
    _emit(options, "baseline", f"fetching https://{context.target}/")
    _baseline(context, options)
    _emit(options, "baseline",
          f"{context.baseline_status} · {context.baseline_title[:50] or '(no title)'}")

    # ── 2. discovery ────────────────────────────────────────────────────────
    subdomains = list(options.subdomains)
    if options.use_hints:
        subdomains.extend(discovery.COMMON_HINTS)

    from origintrace import discover as _discovery

    sources = list(_discovery.DEFAULT_SOURCES)
    if options.extended:
        # Advanced sources are opt-in: every one of them makes an outbound
        # request to a third party, which should be a deliberate choice.
        sources.extend(_discovery.extended_sources(
            context.baseline_headers,
            credentials=options.credentials,
            body=getattr(context, "_baseline_body", ""),
        ))
    context.stats["sources_total"] = len(sources) + (1 if subdomains else 0)
    _emit(options, "discovery",
          f"{context.stats['sources_total']} sources "
          f"({len(sources) - len(_discovery.DEFAULT_SOURCES)} advanced)")

    def _on_source(name: str, count: int, error: str) -> None:
        if error:
            context.bump("source_errors")
            context.warn(f"source {name} failed: {error}")
        else:
            context.bump("source_ok")
        note = f"error: {error}" if error else f"{count} new address(es)"
        _emit(options, f"source:{name}", note)

    found = _discovery.discover(
        context.target, sources=sources, subdomains=subdomains,
        progress=_on_source,
        max_hostnames=options.max_hostnames,
    )
    for ip, trail in found.items():
        candidate = context.track(ip, "discovery", "; ".join(trail[:3]))
        joined = " ".join(trail)
        if "ct:" in joined or "certspotter:" in joined:
            candidate.add(Evidence(kind=EvidenceKind.CERT_TRANSPARENCY,
                                   source="ct", confidence=0.8,
                                   details={"trail": trail[:3]}))
        if any(source in joined for source in (
                "securitytrails:", "virustotal:", "otx:", "shodan:",
                "urlscan:", "rapiddns:", "hackertarget:", "subdomain.center:",
                "threatminer:", "wayback:", "reverse-ip:")):
            candidate.add(Evidence(kind=EvidenceKind.PASSIVE_DNS_HISTORY,
                                   source="passive-dns", confidence=0.7,
                                   details={"trail": trail[:3]}))
        if "mx:" in joined:
            candidate.add(Evidence(kind=EvidenceKind.PASSIVE_DNS_HISTORY,
                                   source="mx", confidence=0.7,
                                   details={"trail": trail[:3]}))
        if "spf:" in joined:
            candidate.add(Evidence(kind=EvidenceKind.SPF_OR_MX_LEAK,
                                   source="spf", confidence=0.8,
                                   details={"trail": trail[:3]}))

    context.bump("discovered", len(found))
    _emit(options, "discovery", f"{len(found)} candidate address(es)")

    # ── 3. classification ───────────────────────────────────────────────────
    # Classify *before* applying the cap. Otherwise a run that discovers fifty
    # CDN edges before the first direct candidate would throw the useful address
    # away without ever checking it.
    all_candidates = list(context.candidates.values())
    _classify(all_candidates, context)
    candidates = _prioritise(all_candidates)[: options.max_candidates]
    if len(all_candidates) > len(candidates):
        context.stats["candidate_cap_skipped"] = len(all_candidates) - len(candidates)
        context.warn(
            f"candidate cap reached: validated {len(candidates)} of "
            f"{len(all_candidates)} addresses (raise --max to cover more)"
        )
    _emit(options, "classify",
          f"{context.stats.get('edge_nodes', 0)} behind a CDN, "
          f"{context.stats.get('non_cdn', 0)} direct")

    # ── 4. validation ───────────────────────────────────────────────────────
    baseline_fp = None
    if options.tlsfp:
        baseline_fp = _baseline_fingerprint(context, options)

    baseline_jarm = None
    if options.jarm:
        baseline_jarm = _jarm_baseline(context, options)

    to_probe: List[Candidate] = []
    for candidate in candidates:
        if candidate.is_cdn:
            # Still scored, but not probed: an edge node answers for thousands of
            # sites, so a match would be meaningless and the request pointless.
            context.bump("skipped_edge")
            _emit(options, "validate", f"{candidate.ip}  skipped (CDN edge)")
        else:
            to_probe.append(candidate)

    def _validate_one(candidate: Candidate) -> tuple:
        before = len(candidate.evidence)
        if options.asn:
            _enrich_asn(candidate, options)
        validate.validate(candidate, context, with_tls=options.tls,
                          with_favicon=options.favicon,
                          timeout=options.timeout)
        if options.tlsfp:
            _fingerprint_candidate(candidate, context, baseline_fp, options)
        if options.jarm:
            _jarm_candidate(candidate, context, baseline_jarm, options)
        return candidate, before

    if to_probe:
        workers = min(max(1, options.validate_workers), len(to_probe))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_validate_one, candidate)
                       for candidate in to_probe]
            for future in as_completed(futures):
                try:
                    candidate, before = future.result()
                except Exception as exc:  # noqa: BLE001 - one bad IP is not fatal
                    context.warn(f"validation failed: {exc}")
                    continue
                _demote_cdn_edge(candidate, context)
                context.bump("validated")
                _emit(options, "validate",
                      f"{candidate.ip}  {len(candidate.evidence) - before} signal(s)")

    # ── 5. scoring ──────────────────────────────────────────────────────────
    context.verdicts = scoring.score_all(list(context.candidates.values()))
    context.bump("elapsed_ms", int((time.monotonic() - started) * 1000))

    best = context.best
    if best and best.origin_type in (OriginType.EXPOSED_ORIGIN,
                                     OriginType.PROTECTED_ORIGIN,
                                     OriginType.HOSTING_ORIGIN):
        context.bump("origins_found")

    return context


def _enrich_asn(candidate: Candidate, options: Options) -> None:
    """Attach ASN and shared-hosting context without failing the scan."""
    info = probe.asn_lookup(candidate.ip, timeout=min(2.5, options.timeout))
    if not info:
        return
    candidate.asn = info.get("asn", "")
    provider = intel.hosting_provider(candidate.asn)
    candidate.as_org = provider or candidate.asn
    if not provider:
        return

    hosting_type = intel.hosting_type(candidate.asn)
    candidate.hosting_type = hosting_type
    # A dedicated server at a hosting provider is weaker evidence than a
    # multi-tenant cloud address. Confidence, not the declared weight, carries
    # that distinction.
    confidence = 0.50 if hosting_type == "hosting" else 0.20
    candidate.add(Evidence(
        kind=EvidenceKind.SHARED_HOSTING,
        source="asn",
        confidence=confidence,
        details={"asn": candidate.asn, "provider": provider,
                 "type": hosting_type, "prefix": info.get("prefix", "")},
    ))


def _baseline_fingerprint(context: ScanContext, options: Options):
    """Fingerprint the public endpoint so candidates can be compared to it."""
    from origintrace import probe, tlsfp

    for ip in probe.resolve(context.target, "A")[:1]:
        result = tlsfp.fingerprint(ip, context.target, timeout=options.timeout)
        if result.ok:
            context.stats["baseline_tlsfp"] = result.digest  # type: ignore[assignment]
            _emit(options, "tlsfp", f"baseline {result.version}/{result.cipher}")
            return result
    return None


def _fingerprint_candidate(candidate: Candidate, context: ScanContext,
                           baseline, options: Options) -> None:
    """Add a TLS-stack match when the candidate's stack equals the baseline's."""
    from origintrace import tlsfp

    if baseline is None or not baseline.ok:
        return

    result = tlsfp.fingerprint(candidate.ip, context.target,
                              timeout=options.timeout)
    if not tlsfp.compare(baseline, result):
        return

    candidate.add(Evidence(
        kind=EvidenceKind.TLS_STACK_MATCH,
        source="tlsfp",
        confidence=1.0,
        details={"digest": result.digest, "version": result.version,
                 "cipher": result.cipher},
    ))


def _jarm_baseline(context: ScanContext, options: Options):
    """Fingerprint the public endpoint with the active JARM probes."""
    from origintrace import jarm

    result = jarm.fingerprint(context.target, timeout=options.timeout)
    if result.ok:
        context.stats["baseline_jarm"] = 1  # type: ignore[assignment]
        _emit(options, "jarm", f"baseline {result.fingerprint[:24]}…")
        return result
    _emit(options, "jarm", f"baseline failed: {result.error}")
    return None


def _jarm_candidate(candidate: Candidate, context: ScanContext, baseline,
                    options: Options) -> None:
    """Attach a JARM match when the candidate's active fingerprint is identical.

    This is the signal that survives a shared hosting provider's identical web
    server: two machines behind the same reverse-proxy version answer the ten
    probes byte-for-byte the same way, whatever their content.
    """
    from origintrace import jarm

    if baseline is None or not baseline.ok:
        return

    result = jarm.fingerprint(candidate.ip, timeout=options.timeout,
                              server_name=context.target)
    if not jarm.compare(baseline.fingerprint, result.fingerprint):
        return

    candidate.add(Evidence(
        kind=EvidenceKind.TLS_JARM_MATCH,
        source="jarm",
        confidence=0.85,
        details={"fingerprint": result.fingerprint},
    ))


def explain_candidate(context: ScanContext, ip: str) -> str:
    """Render the score breakdown for one IP (used by ``--explain``)."""
    candidate = context.candidates.get(ip)
    if candidate is None:
        return f"{ip}: not seen in this scan"
    return scoring.explain(candidate)
