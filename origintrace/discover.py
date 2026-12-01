"""Discovery: produce candidate IPs without touching the target.

Every source here is passive — it asks a third party "what do you know about
this name", never the target itself. That keeps discovery fast, quiet, and
inside the rules of most bounty programs even ones that forbid active scanning.

A source is a callable returning ``(ip, detail)`` pairs. Sources fail
independently: one dead API must not abort the scan, it becomes a warning.
"""

from __future__ import annotations

import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Iterator, List, Set, Tuple

from origintrace import __version__, probe, runtime
from origintrace.sources import _clean

logger = logging.getLogger("origintrace.discover")

#: ``(ip, detail)`` — the detail lands in the evidence trail.
Hit = Tuple[str, str]


@dataclass
class Source:
    """A named discovery source."""

    name: str
    collect: Callable[[str], Iterable[Hit]]
    enabled: bool = True
    #: Credential field required by this source, empty for keyless sources.
    requires: str = ""
    #: Human-readable purpose used by ``--list-sources``.
    purpose: str = ""


def _http_json(url: str, timeout: float = 8.0):
    """Plain GET returning parsed JSON, or ``None``.

    ``trust_env=False`` matters: a corporate proxy would otherwise silently
    answer for any host, and the tool would report the proxy's IP as an origin.
    """
    policy = runtime.current()
    timeout = policy.source_timeout or timeout
    cache_key = ("discover", url)
    cached = runtime.cache_get(cache_key)
    if cached is not None:
        return cached
    try:
        import httpx
        runtime.wait()
        with httpx.Client(
                timeout=timeout, trust_env=False,
                proxy=policy.proxy or None,
                headers={
                    "User-Agent": policy.user_agent
                    or f"origintrace/{__version__}",
                },
        ) as client:
            response = client.get(url)
            if response.status_code != 200:
                return None
            value = response.json()
            runtime.cache_set(cache_key, value)
            return value
    except Exception as exc:  # noqa: BLE001
        logger.debug("source request failed %s: %s", url, exc)
        return None


# ══════════════════════════════════════════════════════════════════════════════
#  Sources
# ══════════════════════════════════════════════════════════════════════════════


def from_dns(domain: str) -> Iterator[Hit]:
    """Current A records. Not an origin, but the reference point."""
    for ip in probe.resolve(domain, "A"):
        yield ip, "current A record"


def from_aaaa(domain: str) -> Iterator[Hit]:
    """Current AAAA records. An IPv6-only origin is still an origin."""
    for ip in probe.resolve(domain, "AAAA"):
        yield ip, "current AAAA record"


def from_certificate_transparency(domain: str) -> Iterator[Hit]:
    """crt.sh: certificates issued for the name often name an origin host.

    Only *hostnames* are returned, not IPs — the caller resolves them. Entries
    are filtered to the target's own suffix so a shared host's unrelated
    certificates do not leak in.
    """
    data = _http_json(f"https://crt.sh/?q=%25.{domain}&output=json")
    if not isinstance(data, list):
        return
    seen: Set[str] = set()
    for row in data[:400]:
        for name in str(row.get("name_value", "")).splitlines():
            name = str(name).strip().lower().rstrip(".").lstrip("*.")
            cleaned = _clean(name, domain)
            if not cleaned or cleaned in seen:
                continue
            seen.add(cleaned)
            for ip in probe.resolve(cleaned, "A")[:2]:
                yield ip, f"ct: {cleaned}"


def from_mx(domain: str) -> Iterator[Hit]:
    """Mail exchangers usually bypass the CDN, which is why they leak origins."""
    for host in probe.mx_hosts(domain):
        for ip in probe.resolve(host, "A")[:3]:
            yield ip, f"mx: {host}"


def from_subdomains(domain: str, names: Iterable[str]) -> Iterator[Hit]:
    """Resolve operator-supplied (or wordlist) subdomains."""
    for name in names:
        hint = str(name).strip().lower().rstrip(".").lstrip("*.")
        if not hint:
            continue
        if hint == domain or hint.endswith("." + domain):
            candidate = hint
        else:
            candidate = f"{hint}.{domain}"
        for ip in probe.resolve(candidate, "A")[:3]:
            yield ip, f"subdomain: {candidate}"


def from_shodan_internetdb(domain: str) -> Iterator[Hit]:
    """Shodan InternetDB: free, keyless, and returns hostnames per IP.

    It is used in reverse here: resolve the current A records, then ask which
    *other* hostnames share those IPs, then resolve those hostnames. That finds
    sibling origins without any paid passive-DNS feed.
    """
    for ip in probe.resolve(domain, "A")[:3]:
        data = _http_json(f"https://internetdb.shodan.io/{ip}")
        if not isinstance(data, dict):
            continue
        for hostname in (data.get("hostnames") or [])[:20]:
            hostname = _clean(str(hostname).lower(), domain)
            if not hostname:
                continue
            for resolved in probe.resolve(hostname, "A")[:3]:
                if resolved != ip:
                    yield resolved, f"internetdb: {hostname}"


DEFAULT_SOURCES: List[Source] = [
    Source("dns", from_dns, purpose="current IPv4 records"),
    Source("aaaa", from_aaaa, purpose="current IPv6 records"),
    Source("mx", from_mx, purpose="mail exchangers"),
    Source("ct", from_certificate_transparency, purpose="crt.sh certificates"),
    Source("internetdb", from_shodan_internetdb,
           purpose="Shodan InternetDB sibling hosts"),
]


# ══════════════════════════════════════════════════════════════════════════════
#  Driver
# ══════════════════════════════════════════════════════════════════════════════


def discover(domain: str, sources: Iterable[Source] = (),
             subdomains: Iterable[str] = (),
             headers: dict | None = None,
             progress=None,
             max_hostnames: int = 300,
             max_source_workers: int = 8) -> Dict[str, List[str]]:
    """Run every enabled source and return ``{ip: [details]}``.

    Duplicates are merged so one IP reached from three sources is remembered
    once with all three trail entries — the count of independent sources is
    itself a weak signal, and merging preserves it.

    ``progress`` is called as ``progress(name, found_count, error_or_empty)``
    after each source, so the CLI can print results the moment a source returns
    instead of waiting for the slowest one.
    """
    chosen = list(sources) or list(DEFAULT_SOURCES)
    if subdomains:
        chosen.append(Source("subdomains",
                             lambda d: from_subdomains(d, subdomains)))

    found: Dict[str, List[str]] = {}
    hostnames: List[Tuple[str, str]] = []
    blocked: List[str] = []
    enabled = [source for source in chosen if source.enabled]

    def _collect(source: Source) -> Tuple[str, Dict[str, List[str]],
                                           List[Tuple[str, str]], List[str]]:
        local_found: Dict[str, List[str]] = {}
        local_hosts: List[Tuple[str, str]] = []
        local_blocked: List[str] = []
        for value, detail in source.collect(domain):
            # Sources may return a hostname instead of an address; resolving
            # here keeps every source simple and puts DNS in one place.
            if _looks_like_ip(value):
                if not is_probeable(value):
                    # Never probe the operator's own network, however the
                    # address was discovered.
                    local_blocked.append(value)
                    continue
                local_found.setdefault(value, []).append(
                    f"{source.name}: {detail}")
            else:
                local_hosts.append((value, f"{source.name}: {detail}"))
        return source.name, local_found, local_hosts, local_blocked

    if enabled:
        workers = min(max(1, max_source_workers), len(enabled))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(_collect, source): source for source in enabled}
            for future in as_completed(futures):
                source = futures[future]
                try:
                    name, local_found, local_hosts, local_blocked = future.result()
                except Exception as exc:  # noqa: BLE001 - one source must not kill the run
                    logger.warning("source %s failed: %s", source.name, exc)
                    if progress:
                        progress(source.name, 0, str(exc)[:80])
                    continue
                for ip, details in local_found.items():
                    found.setdefault(ip, []).extend(details)
                hostnames.extend(local_hosts)
                for ip in local_blocked:
                    if ip not in blocked:
                        blocked.append(ip)
                if progress:
                    progress(name, len(local_found), "")

    # Resolve every hostname discovered above. AAAA is included because an
    # IPv6-only origin would otherwise be invisible. Resolution is concurrent:
    # a passive index can return hundreds of names, and serial 5-second DNS
    # timeouts would turn a useful scan into an apparent hang.
    unique_hosts = _unique(hostnames)
    if max_hostnames > 0:
        unique_hosts = unique_hosts[:max_hostnames]

    def _resolve(host: str, trail: str) -> Tuple[List[str], List[str]]:
        addresses: List[str] = []
        blocked_here: List[str] = []
        for record_type in ("A", "AAAA"):
            try:
                answers = probe.resolve(host, record_type)[:3]
            except Exception:  # noqa: BLE001 - one name must not stop the run
                continue
            for ip in answers:
                if not _looks_like_ip(ip):
                    continue
                if not is_probeable(ip):
                    blocked_here.append(ip)
                    continue
                addresses.append(ip)
        return addresses, blocked_here

    if unique_hosts:
        workers = min(16, max(1, len(unique_hosts)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(_resolve, host, trail): (host, trail)
                for host, trail in unique_hosts
            }
            for future in as_completed(futures):
                _host, trail = futures[future]
                try:
                    addresses, blocked_here = future.result()
                except Exception:  # noqa: BLE001
                    continue
                for ip in addresses:
                    found.setdefault(ip, []).append(trail)
                for ip in blocked_here:
                    if ip not in blocked:
                        blocked.append(ip)

    if blocked:
        logger.info("skipped %d non-routable address(es): %s",
                    len(blocked), ", ".join(blocked[:5]))
    found.pop("__warnings__", None)
    return found


def _unique(pairs: Iterable[Tuple[str, str]]) -> List[Tuple[str, str]]:
    """Drop duplicate hostnames while keeping the first explanation for each."""
    seen: Set[str] = set()
    result: List[Tuple[str, str]] = []
    for host, trail in pairs:
        if host in seen:
            continue
        seen.add(host)
        result.append((host, trail))
    return result


def extended_sources(headers: dict, credentials=None, body: str = "",
                     port: int = 443) -> List[Source]:
    """The advanced passive sources, wired to the baseline response.

    They live here rather than in :data:`DEFAULT_SOURCES` because most of them
    make an outbound request to a third party, which should be a deliberate
    choice on a scan of a live target.

    Keyed sources are included only when their credential is configured. A
    missing key is not an error: the keyless sources remain a complete baseline.
    """
    from origintrace import sources as advanced
    from origintrace.credentials import Credentials

    creds = credentials or Credentials.from_env()
    wired: List[Source] = []
    passive = runtime.current().passive

    for spec in advanced.PASSIVE_SOURCES:
        if passive and spec.target_facing:
            continue
        if spec.name == "csp":
            if headers:
                wired.append(Source(
                    "csp",
                    lambda domain: advanced.from_csp(headers, domain),
                    purpose=spec.purpose,
                ))
            continue
        if spec.name == "headers":
            if headers:
                wired.append(Source(
                    "headers",
                    lambda domain: advanced.from_headers_generic(headers, domain),
                    purpose=spec.purpose,
                ))
            continue
        if spec.name == "html-ips":
            if body:
                wired.append(Source(
                    "html-ips",
                    lambda domain: advanced.from_ip_literals(body, domain),
                    purpose=spec.purpose,
                ))
            continue

        if spec.name == "cert-san":
            wired.append(Source(
                "cert-san",
                lambda domain: advanced.from_cert_san_expansion(domain, port),
                purpose=spec.purpose,
            ))
            continue

        if spec.name == "urlscan":
            key = creds.get("urlscan")
            collector = (
                lambda domain, key=key: advanced.from_urlscan(domain, key)
            )
        elif spec.requires:
            if not creds.has(spec.requires):
                continue
            collector = (
                lambda domain, fn=spec.collect,
                key=creds.get(spec.requires): fn(domain, key)
            )
        else:
            collector = spec.collect
        wired.append(Source(
            spec.name,
            collector,
            requires=spec.requires,
            purpose=spec.purpose,
        ))
    return wired


def source_catalog() -> List[Tuple[str, str, str]]:
    """``(name, purpose, requires)`` for every source, including keyed ones.

    Used by ``--list-sources`` so an operator can see the difference between
    "this source found nothing" and "this source never ran".
    """
    from origintrace import sources as advanced

    catalog = [(source.name, source.purpose, source.requires)
               for source in DEFAULT_SOURCES]
    for spec in advanced.PASSIVE_SOURCES:
        catalog.append((spec.name, spec.purpose, spec.requires))
    return catalog


def _looks_like_ip(value: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(str(value))
        return True
    except ValueError:
        return False


def is_probeable(ip: str) -> bool:
    """False for addresses that must never be probed.

    A passive source can leak an internal hostname (``10.32.10.95`` from an MX
    record, a CT entry for a pre-CDN staging name). Probing that address would
    send traffic to **the operator's own network** — useless as evidence and
    actively harmful. Private, loopback, link-local, multicast, reserved and
    unspecified ranges are therefore dropped at discovery time, and the drop is
    reported rather than hidden.
    """
    import ipaddress

    try:
        address = ipaddress.ip_address(str(ip))
    except ValueError:
        return False

    return not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


#: Subdomain wordlist kept short on purpose: this is a hint generator, not a
#: bruteforcer. Large lists belong in a real recon tool, not in an origin check.
COMMON_HINTS: List[str] = [
    "direct", "origin", "origin-www", "internal", "backend", "staging",
    "dev", "test", "old", "legacy", "mail", "webmail", "smtp", "vpn",
    "admin", "portal", "api-internal", "ftp", "cpanel", "server1",
]
