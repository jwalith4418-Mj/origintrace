"""Validation: decide whether a candidate really serves the target.

This module is where false positives die. Each function answers one narrow
question and returns evidence rather than a boolean, so the report can show what
was checked even when nothing matched.

The four questions, in order of strength:

1. **Does the certificate name the domain?** Hard to fake, cheap to check.
2. **Does the IP serve the site when asked for this hostname?** The definition of
   an origin, and the test most tools skip.
3. **Is the content the same as the public site?** Supports a match but cannot
   prove one — parked pages and mirrors look identical too.
4. **Is it a catch-all?** A server answering *any* hostname with the real page is
   the single most common source of false "origin found" claims.
"""

from __future__ import annotations

import difflib
import hashlib
import logging
import re
from typing import Dict, List, Optional, Tuple

from origintrace import intel, probe, runtime
from origintrace.hashes import favicon_hash
from origintrace.models import Candidate, Evidence, EvidenceKind, ScanContext
from origintrace.target import default_port

logger = logging.getLogger("origintrace.validate")

#: Similarity above which two pages are considered "the same site". Below 0.60
#: the visual difference is usually a hosting provider's default page.
SAME_SITE_THRESHOLD = 0.78

#: Similarity below which a page is considered clearly different.
DIFFERENT_THRESHOLD = 0.45

#: Hostname used to test for a catch-all. It cannot resolve to the target, so any
#: "success" is the server answering everything — exactly what we look for.
CATCHALL_HOST = "origintrace-canary.invalid"


# ══════════════════════════════════════════════════════════════════════════════
#  Certificate identity
# ══════════════════════════════════════════════════════════════════════════════


def _domain_matches(pattern: str, domain: str) -> Tuple[bool, str]:
    """Match a certificate name against the target, returning (hit, kind)."""
    pattern = pattern.lower().strip().rstrip(".")
    domain = domain.lower().strip().rstrip(".")

    if pattern == domain:
        return True, "exact"
    if pattern.startswith("*."):
        suffix = pattern[2:]
        # A wildcard covers exactly one label: *.example.com covers
        # a.example.com but not a.b.example.com.
        if domain.endswith("." + suffix) and domain.count(".") == suffix.count(".") + 1:
            return True, "wildcard"
    return False, ""


def tls_identity(candidate: Candidate, domain: str,
                 timeout: float = 8.0,
                 baseline_cert_sha256: str = "",
                 port: int = 443) -> List[Evidence]:
    """Collect certificate-based evidence for one candidate."""
    if port == 443:
        cert = probe.certificate(candidate.ip, domain, timeout=timeout)
    else:
        cert = probe.certificate(candidate.ip, domain, port=port,
                                 timeout=timeout)
    if not cert.ok:
        logger.debug("no certificate from %s: %s", candidate.ip, cert.error)
        return []

    names = list(cert.sans or ([cert.subject_cn] if cert.subject_cn else []))
    candidate.cert_sans = names

    found: List[Evidence] = []
    for name in names:
        hit, kind = _domain_matches(name, domain)
        if not hit:
            continue
        if kind == "exact":
            found.append(Evidence(
                kind=EvidenceKind.TLS_EXACT_SAN,
                source="tls",
                confidence=1.0,
                details={"san": name, "issuer": cert.issuer,
                         "sha256": cert.sha256},
            ))
            break
        found.append(Evidence(
            kind=EvidenceKind.TLS_WILDCARD_SAN,
            source="tls",
            confidence=1.0,
            details={"san": name, "issuer": cert.issuer,
                     "sha256": cert.sha256},
        ))
        break

    if found:
        # A certificate is stronger when it was not self-signed: anyone can mint
        # one, but a public CA only issues for a name the requester controls.
        for item in found:
            item.details["self_signed"] = cert.self_signed
            item.details["expired"] = cert.expired
    elif cert.sha256 and cert.sha256 == baseline_cert_sha256:
        found.append(Evidence(
            kind=EvidenceKind.TLS_CERT_REUSED,
            source="tls",
            confidence=0.8,
            details={"sha256": cert.sha256,
                     "note": "same certificate as the public endpoint"},
        ))

    if not found:
        # A certificate with no name for the target but with a sibling under the
        # target's suffix is a pivot, not proof: shared certificates are common.
        # It is deliberately weighted below the identity checks.
        pivots = sorted({
            name.lower().rstrip(".")
            for name in names
            if name.lower().rstrip(".").endswith("." + domain.lower())
            or domain.lower().endswith("." + name.lower().rstrip("."))
        })
        if pivots:
            found.append(Evidence(
                kind=EvidenceKind.CERT_SAN_PIVOT,
                source="tls",
                confidence=0.6,
                details={"sans": pivots[:8], "sha256": cert.sha256},
            ))
    return found


# ══════════════════════════════════════════════════════════════════════════════
#  Vhost behaviour
# ══════════════════════════════════════════════════════════════════════════════


def vhost_behaviour(candidate: Candidate, context: ScanContext,
                    timeout: float = 8.0) -> List[Evidence]:
    """Ask the candidate to serve the target's hostname, then judge the answer."""
    found: List[Evidence] = []

    primary_scheme = context.scheme or "https"
    primary_port = context.port or default_port(primary_scheme)
    primary_kwargs = {"scheme": primary_scheme, "timeout": timeout}
    if primary_port != default_port(primary_scheme):
        primary_kwargs["port"] = primary_port
    response = probe.probe_vhost(candidate.ip, context.vhost,
                                 **primary_kwargs)
    scheme, port = primary_scheme, primary_port
    if not response.ok:
        fallback_scheme = "http" if primary_scheme == "https" else "https"
        fallback_port = (primary_port
                         if primary_port != default_port(primary_scheme)
                         else default_port(fallback_scheme))
        fallback_kwargs = {"scheme": fallback_scheme, "timeout": timeout}
        if fallback_port != default_port(fallback_scheme):
            fallback_kwargs["port"] = fallback_port
        fallback = probe.probe_vhost(candidate.ip, context.vhost,
                                     **fallback_kwargs)
        if fallback.ok:
            response = fallback
            scheme, port = fallback_scheme, fallback_port
    candidate.scheme = scheme
    candidate.port = port
    candidate.status_code = response.status
    candidate.title = response.title

    if not response.ok:
        found.append(Evidence(
            kind=EvidenceKind.UNREACHABLE,
            source="vhost",
            confidence=1.0,
            details={"error": response.error},
        ))
        return found

    vendor = intel.detect_waf(response.headers, response.cookies, response.body)
    if vendor:
        candidate.is_waf = True
        candidate.waf_name = vendor
        found.append(Evidence(
            kind=EvidenceKind.BEHIND_WAF,
            source="waf",
            confidence=0.9,
            details={"vendor": vendor},
        ))
    else:
        candidate.is_waf = False

    # A challenge page is the WAF refusing to talk to us, not the origin.
    if _is_challenge(response):
        found.append(Evidence(
            kind=EvidenceKind.CHALLENGE_PAGE,
            source="vhost",
            confidence=0.9,
            details={"server": response.server, "status": response.status},
        ))
        return found

    if _is_catch_all(candidate.ip, context.vhost, response, scheme=scheme,
                     port=port, timeout=timeout):
        found.append(Evidence(
            kind=EvidenceKind.CATCH_ALL_VHOST,
            source="vhost",
            confidence=1.0,
            details={"canary": CATCHALL_HOST,
                     "note": "server answers any hostname with this content"},
        ))
        return found

    if _is_parking_page(response):
        found.append(Evidence(
            kind=EvidenceKind.GENERIC_PARKING_PAGE,
            source="vhost",
            confidence=0.9,
            details={"title": response.title},
        ))
        return found

    similarity = similarity_to_baseline(response, context)

    if similarity >= SAME_SITE_THRESHOLD:
        found.append(Evidence(
            kind=EvidenceKind.VHOST_IDENTICAL,
            source="vhost",
            confidence=similarity,
            details={"similarity": round(similarity, 3),
                     "status": response.status},
        ))
    elif similarity >= DIFFERENT_THRESHOLD:
        found.append(Evidence(
            kind=EvidenceKind.CONTENT_SIMILAR,
            source="vhost",
            confidence=similarity,
            details={"similarity": round(similarity, 3)},
        ))
    else:
        found.append(Evidence(
            kind=EvidenceKind.DEFAULT_PAGE,
            source="vhost",
            confidence=1.0,
            details={"similarity": round(similarity, 3),
                     "title": response.title},
        ))

    if response.title and context.baseline_title and \
            response.title.strip().lower() == context.baseline_title.strip().lower():
        found.append(Evidence(
            kind=EvidenceKind.TITLE_MATCH,
            source="vhost",
            confidence=1.0,
            details={"title": response.title},
        ))

    if response.header_fingerprint() and \
            response.header_fingerprint() == context.baseline_hfp:
        found.append(Evidence(
            kind=EvidenceKind.HEADER_FINGERPRINT_MATCH,
            source="vhost",
            confidence=1.0,
        ))

    candidate.header_order = response.header_order_fingerprint()
    if context.baseline_header_order and \
            candidate.header_order == context.baseline_header_order:
        found.append(Evidence(
            kind=EvidenceKind.HEADER_ORDER_MATCH,
            source="vhost",
            confidence=0.7,
            details={"headers": response.header_order[:12]},
        ))

    etag = (response.headers.get("etag") or "").strip()
    baseline_etag = (context.baseline_headers.get("etag") or "").strip()
    if etag and baseline_etag and etag == baseline_etag:
        found.append(Evidence(
            kind=EvidenceKind.ETAG_MATCH,
            source="vhost",
            confidence=0.8,
            details={"etag": etag},
        ))

    location = (response.headers.get("location") or "").strip()
    baseline_location = (context.baseline_headers.get("location") or "").strip()
    if location and baseline_location and location == baseline_location:
        found.append(Evidence(
            kind=EvidenceKind.REDIRECT_CHAIN_MATCH,
            source="vhost",
            confidence=0.8,
            details={"location": location},
        ))

    return found


def _is_challenge(response: probe.Response) -> bool:
    """Detect a CDN/WAF interstitial rather than real content."""
    server = (response.server or "").lower()
    body = (response.body or "")[:8192].lower()
    markers = (
        "just a moment", "checking your browser", "cloudflare",
        "attention required", "ddos protection by", "cf-browser-verification",
        "please enable javascript and cookies",
    )
    if response.status in (403, 429, 503) and any(m in body for m in markers):
        return True
    return "cloudflare" in server and any(m in body for m in markers)


def _is_parking_page(response: probe.Response) -> bool:
    """Detect registrar and expired-domain parking pages."""
    body = (response.body or "")[:8192].lower()
    title = (response.title or "").lower()
    text = f"{title} {body}"
    markers = (
        "domain is for sale", "buy this domain", "this domain is parked",
        "parked free", "domain parking", "afternic", "hugedomains",
        "sedoparking", "domain has expired", "renew this domain",
    )
    return any(marker in text for marker in markers)


def _is_catch_all(ip: str, vhost: str, real: probe.Response,
                  scheme: str = "https", timeout: float = 8.0,
                  port: int = 0) -> bool:
    """Return True when the server serves the same page for an unknown host.

    Only a *matching* response to the canary counts: a 404 from the canary means
    the server is behaving correctly and the real response is meaningful.
    """
    kwargs = {"scheme": scheme, "timeout": timeout}
    if port and port != default_port(scheme):
        kwargs["port"] = port
    canary = probe.probe_vhost(ip, CATCHALL_HOST, **kwargs)
    if not canary.ok or canary.status != real.status:
        return False
    if not real.body or not canary.body:
        return False
    return _ratio(real.body, canary.body) >= SAME_SITE_THRESHOLD


# ══════════════════════════════════════════════════════════════════════════════
#  Content comparison
# ══════════════════════════════════════════════════════════════════════════════


def _ratio(left: str, right: str) -> float:
    """Similarity of two documents on a normalised body.

    ``difflib`` alone is too generous on short pages — "Acme / hello world" and
    "Parked / domain for sale" score 0.74 because they share HTML scaffolding,
    which would report a parked page as the real site. Blending in token overlap
    pulls genuinely different content down without hurting identical pages.
    """
    a, b = _normalise_body(left), _normalise_body(right)
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0

    sequence = difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()

    tokens_a, tokens_b = set(a.split()), set(b.split())
    union = tokens_a | tokens_b
    jaccard = len(tokens_a & tokens_b) / len(union) if union else 0.0

    return max(0.0, min(1.0, 0.5 * sequence + 0.5 * jaccard))


def _normalise_body(text: str) -> str:
    text = re.sub(r"\s+", " ", text or "").strip().lower()
    text = re.sub(r"[a-f0-9]{16,}", " ", text)      # hashes / nonces / ids
    text = re.sub(r"\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}[^ ]*", " ", text)  # stamps
    text = re.sub(r"\b\d{10,13}\b", " ", text)     # epoch values
    return text[:6000]


def similarity_to_baseline(response: probe.Response,
                           context: ScanContext) -> float:
    """Compare a vhost response with the public baseline page."""
    if not context.baseline_body_hash:
        return 0.0
    baseline_body = getattr(context, "_baseline_body", "")
    if not baseline_body:
        # Baseline body was not retained; fall back to the stored hash, which can
        # only tell us "identical" or "not identical".
        return 1.0 if response.body_hash == context.baseline_body_hash else 0.0
    return _ratio(baseline_body, response.body)


def favicon(candidate: Candidate, context: ScanContext,
            timeout: float = 8.0) -> Optional[Evidence]:
    """Favicon hashes survive CDNs and survive content changes — cheap and strong."""
    if not context.baseline_favicon:
        return None

    scheme = candidate.scheme or "https"
    port = candidate.port or context.port or default_port(scheme)
    response = probe.fetch(
        probe.origin_url(context.vhost, scheme, port, "/favicon.ico"),
        host_header=probe.host_header(context.vhost, scheme, port),
        connect_ip=candidate.ip,
        timeout=timeout,
    )
    if not response.ok or not response.content:
        return None
    digest = hashlib.sha256(response.content).hexdigest()[:16]
    pivot = favicon_hash(response.content)
    candidate.favicon_mmh3 = pivot

    if digest == context.baseline_favicon:
        return Evidence(
            kind=EvidenceKind.FAVICON_MATCH,
            source="favicon",
            confidence=1.0,
            details={"hash": digest, "mmh3": pivot},
        )
    if context.baseline_favicon_mmh3 and pivot == context.baseline_favicon_mmh3:
        return Evidence(
            kind=EvidenceKind.FAVICON_MMH3_MATCH,
            source="favicon",
            confidence=0.9,
            details={"mmh3": pivot},
        )
    return None


# ══════════════════════════════════════════════════════════════════════════════
#  Orchestration
# ══════════════════════════════════════════════════════════════════════════════


def path_corroboration(candidate: Candidate, context: ScanContext,
                       timeout: float = 8.0) -> Optional[Evidence]:
    """Compare the same secondary pages against the public baseline.

    A single matching home page can be a mirror, a parked page with shared
    markup, or a catch-all. Two independent paths matching byte-for-byte (after
    whitespace normalisation) make that explanation much less likely. The cost
    is one GET per retained path, so the caller opts in and the baseline keeps
    at most two paths.
    """
    if not context.baseline_paths:
        return None

    scheme = candidate.scheme or "https"
    port = candidate.port or context.port or default_port(scheme)
    kwargs = {"scheme": scheme, "timeout": timeout}
    if port != default_port(scheme):
        kwargs["port"] = port
    matched: List[str] = []
    for path, expected in context.baseline_paths.items():
        response = probe.probe_vhost(candidate.ip, context.vhost,
                                     path=path, **kwargs)
        if not response.ok or response.status != 200:
            continue
        if response.body_hash != expected:
            continue
        matched.append(path)
        if len(matched) >= 2:
            break

    if not matched:
        return None

    candidate.path_matches = matched
    return Evidence(
        kind=EvidenceKind.PATH_CORROBORATION,
        source="paths",
        confidence=min(1.0, 0.7 + 0.15 * len(matched)),
        details={"paths": matched,
                 "note": "secondary pages match the public baseline"},
    )


def validate(candidate: Candidate, context: ScanContext,
             with_tls: bool = True, with_favicon: bool = True,
             with_corroboration: bool = False,
             timeout: float = 8.0) -> Candidate:
    """Run every validation check for one candidate and attach the evidence."""
    if with_tls:
        tls_port = context.port
        if context.scheme == "http" and context.port == 80:
            tls_port = 443
        for item in tls_identity(
                candidate, context.host, timeout=timeout,
                baseline_cert_sha256=context.baseline_cert_sha256,
                port=tls_port):
            candidate.add(item)

    for item in vhost_behaviour(candidate, context, timeout=timeout):
        candidate.add(item)

    if with_favicon and not candidate.has(EvidenceKind.CATCH_ALL_VHOST) \
            and not candidate.has(EvidenceKind.DEFAULT_PAGE) \
            and not candidate.has(EvidenceKind.UNREACHABLE):
        item = favicon(candidate, context, timeout=timeout)
        if item:
            candidate.add(item)

    if with_corroboration and not candidate.has(EvidenceKind.CATCH_ALL_VHOST) \
            and not candidate.has(EvidenceKind.DEFAULT_PAGE) \
            and not candidate.has(EvidenceKind.UNREACHABLE):
        item = path_corroboration(candidate, context, timeout=timeout)
        if item:
            candidate.add(item)

    return candidate
