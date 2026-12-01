"""Extended passive discovery.

Every source here answers a question a third party already knows the answer to.
None of them touch the target, which keeps the tool quiet and inside the rules of
programs that forbid active scanning of ancillary infrastructure.

Sources are grouped by the leak they exploit:

* **DNS records** — SPF, DMARC, TXT and MX often name hosts that never went
  behind the CDN, because mail and verification flows predate it.
* **Published files** — ``robots.txt`` and ``sitemap.xml`` list internal or
  staging hostnames that the marketing site does not link to.
* **Response headers** — a ``Content-Security-Policy`` frequently enumerates the
  real backend origins, which is why it is such a good leak.
* **Archives** — the Wayback Machine holds hostnames from before the CDN was
  introduced.
* **Reverse lookups** — asking "what else is on this IP" finds siblings.

Each function returns ``(value, detail)`` pairs. ``value`` may be a hostname or an
IP; the discovery driver resolves hostnames, so a source can return whichever it
naturally has.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Set, Tuple
from urllib.parse import quote, urlparse

from origintrace import __version__, runtime

logger = logging.getLogger("origintrace.sources")

Hit = Tuple[str, str]

#: A bounded response is a feature: a hostile or broken upstream must not turn a
#: single source into an unbounded DNS-resolution job.
MAX_NAMES_PER_SOURCE = 200


@dataclass(frozen=True)
class PassiveSource:
    """Metadata for one optional source.

    ``requires`` names a :class:`origintrace.credentials.Credentials` field. An
    empty value means the source is keyless and runs whenever it is enabled.
    """

    name: str
    purpose: str
    collect: Callable[..., Iterable[Hit]]
    requires: str = ""
    target_facing: bool = False

#: Hostnames that are never an origin even if they appear in a leak.
NOISE = re.compile(
    r"(^|\.)(w3\.org|schema\.org|googleapis\.com|gstatic\.com|"
    r"cloudflare\.com|cloudflareinsights\.com|jsdelivr\.net|unpkg\.com|"
    r"bootstrapcdn\.com|fontawesome\.com|sentry\.io|segment\.io|"
    r"doubleclick\.net|googletagmanager\.com|hotjar\.com|intercom\.io)$",
    re.I,
)


def _http(url: str, timeout: float = 10.0, as_json: bool = False,
          headers: Optional[Dict[str, str]] = None):
    """GET a third-party endpoint; ``None`` on any failure.

    ``trust_env=False`` is deliberate: an operator behind a corporate proxy must
    not receive the proxy's answer for a third-party API. The caller decides how
    to interpret a non-200 response; the helper keeps the failure quiet because
    one dead source must never stop a scan.
    """
    policy = runtime.current()
    timeout = policy.source_timeout or timeout
    header_key = tuple(sorted((str(k).lower(), str(v))
                              for k, v in (headers or {}).items()))
    cache_key = ("source", url, bool(as_json), header_key)
    cached = runtime.cache_get(cache_key)
    if cached is not None:
        return cached
    try:
        import httpx
        request_headers = {
            "User-Agent": policy.user_agent or f"origintrace/{__version__}",
            "Accept": "application/json, text/plain, */*",
        }
        request_headers.update(headers or {})
        runtime.wait()
        with httpx.Client(timeout=timeout, trust_env=False, follow_redirects=True,
                          headers=request_headers,
                          proxy=policy.proxy or None) as client:
            response = client.get(url)
            if response.status_code != 200:
                logger.debug("source %s returned HTTP %s", _safe_url(url),
                             response.status_code)
                return None
            value = response.json() if as_json else response.text
            runtime.cache_set(cache_key, value)
            return value
    except Exception as exc:  # noqa: BLE001
        logger.debug("source %s failed: %s", _safe_url(url), exc)
        return None


def _safe_url(url: str) -> str:
    """Redact credential-bearing query parameters from debug logs."""
    return re.sub(
        r"(?i)([?&](?:key|apikey|api_key|token|access_token)=)[^&]+",
        r"\1[redacted]",
        str(url),
    )


def _http_json(url: str, timeout: float = 10.0,
               headers: Optional[Dict[str, str]] = None):
    """JSON convenience wrapper used by the structured passive-DNS feeds."""
    return _http(url, timeout=timeout, as_json=True, headers=headers)


def _clean(host: str, domain: str, allow_root: bool = False) -> str:
    """Normalise a hostname and drop anything outside the target's own suffix.

    ``allow_root`` is used by historical-DNS sources: the pre-CDN A record for
    the apex is often the single most valuable observation, while subdomain
    enumeration should not re-add the apex as a new hostname.
    """
    host = str(host).strip().lower().rstrip(".")
    host = host.lstrip("*.")
    if not host or " " in host:
        return ""
    if host == domain:
        return "" if not allow_root else host
    if not host.endswith("." + domain):
        return ""
    if NOISE.search(host):
        return ""
    if not re.fullmatch(r"[a-z0-9.-]+", host):
        return ""
    return host


def _strip_tags(value: str) -> str:
    """Return visible text from a tiny HTML fragment."""
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", value or "")).strip()


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def _iter_ip_literals(text: str) -> Iterator[str]:
    """Yield plausible public IP literals embedded in text.

    Version strings and dotted numbers are rejected by ``ipaddress``; private and
    reserved addresses are still yielded here and dropped by the discovery guard,
    so this function stays a pure parser.
    """
    seen: Set[str] = set()

    ipv4 = re.compile(
        r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)"
        r"(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.])"
    )
    ipv6 = re.compile(r"(?<![0-9a-fA-F:])[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}")

    for match in ipv4.finditer(text or ""):
        value = match.group(0)
        if value not in seen:
            seen.add(value)
            yield value

    for match in ipv6.finditer(text or ""):
        value = match.group(0)
        if ":" not in value or value in seen:
            continue
        try:
            parsed = ipaddress.ip_address(value)
        except ValueError:
            continue
        if parsed.version == 6:
            seen.add(value)
            yield value


# ══════════════════════════════════════════════════════════════════════════════
#  DNS record leaks
# ══════════════════════════════════════════════════════════════════════════════


def from_spf(domain: str) -> Iterator[Hit]:
    """Parse SPF for ``a:``/``mx:``/``ip4:`` entries.

    SPF record bodies are a classic origin leak: they list the addresses that send
    mail for the domain, and mail infrastructure is rarely rehomed behind a CDN
    when a site is.
    """
    for record in _txt(domain):
        if "v=spf1" not in record.lower():
            continue
        for token in record.split():
            lowered = token.lower()
            if lowered.startswith(("ip4:", "ip6:")):
                yield token.split(":", 1)[1], "spf: literal address"
            elif lowered.startswith(("a:", "mx:", "a", "mx")) or ":" in lowered:
                host = token.split(":", 1)[-1].lstrip("=/").rstrip("/")
                host = host.split("~")[0].split("-")[0]
                cleaned = _clean(host, domain)
                if cleaned:
                    yield cleaned, f"spf: {token}"
            elif lowered.startswith(("include:", "redirect=")):
                host = lowered.split(":", 1)[-1].split("=", 1)[-1]
                cleaned = _clean(host, domain)
                if cleaned:
                    yield cleaned, f"spf: {token}"


def from_dmarc(domain: str) -> Iterator[Hit]:
    """DMARC ``rua``/``ruf`` mailboxes often point at internal reporting hosts."""
    for record in _txt(f"_dmarc.{domain}"):
        for match in re.finditer(r"(?:rua|ruf)=mailto:([^;,\s]+)", record, re.I):
            host = match.group(1).split("@")[-1]
            cleaned = _clean(host, domain)
            if cleaned:
                yield cleaned, "dmarc: reporting host"


def from_txt_verification(domain: str) -> Iterator[Hit]:
    """Site-verification TXT records name hosts that may be self-hosted."""
    for record in _txt(domain):
        for match in re.finditer(
                r"(?:verify|verification|domain)[^=]*=\s*([a-z0-9.-]+\." +
                re.escape(domain) + r")", record, re.I):
            cleaned = _clean(match.group(1), domain)
            if cleaned:
                yield cleaned, "txt: verification host"


def _txt(name: str) -> List[str]:
    try:
        from origintrace import probe
        return probe.resolve(name, "TXT")
    except Exception:  # noqa: BLE001
        return []


def from_dns_aaaa(domain: str) -> Iterator[Hit]:
    """Current IPv6 records. An IPv6 origin is still an origin."""
    from origintrace import probe

    for ip in probe.resolve(domain, "AAAA"):
        yield ip, "aaaa: current AAAA record"


def from_nameservers(domain: str) -> Iterator[Hit]:
    """Self-hosted authoritative nameservers often share the origin network.

    A nameserver on a third-party DNS provider is not an origin and is filtered
    out here; a nameserver under the target's own suffix is a useful lead.
    """
    from origintrace import probe

    for record in probe.resolve(domain, "NS"):
        host = _clean(record.rstrip("."), domain)
        if host:
            yield host, "ns: authoritative nameserver"


def from_soa(domain: str) -> Iterator[Hit]:
    """The SOA MNAME is occasionally a self-hosted primary nameserver."""
    from origintrace import probe

    for record in probe.resolve(domain, "SOA"):
        parts = str(record).split()
        if not parts:
            continue
        host = _clean(parts[0].rstrip("."), domain)
        if host:
            yield host, "soa: primary nameserver"


def from_cname_chain(domain: str) -> Iterator[Hit]:
    """Follow the CNAME chain for target-owned hops.

    A CDN CNAME points at the provider and is deliberately ignored. A hop under
    the target's own domain is a real hostname worth resolving.
    """
    from origintrace import probe

    for host in probe.cname_chain(domain):
        cleaned = _clean(host, domain)
        if cleaned:
            yield cleaned, f"cname: {host}"


def from_srv(domain: str) -> Iterator[Hit]:
    """Common SRV records name mail, calendar and chat infrastructure."""
    from origintrace import probe

    services = (
        "_autodiscover._tcp",
        "_sip._tcp",
        "_sips._tcp",
        "_xmpp-server._tcp",
        "_xmpp-client._tcp",
        "_caldavs._tcp",
        "_carddavs._tcp",
        "_imaps._tcp",
        "_submission._tcp",
    )
    for service in services:
        for record in probe.resolve(f"{service}.{domain}", "SRV"):
            parts = str(record).split()
            if len(parts) < 4:
                continue
            host = _clean(parts[-1].rstrip("."), domain)
            if host:
                yield host, f"srv: {service}"


def from_txt_ip(domain: str) -> Iterator[Hit]:
    """TXT records occasionally contain an IP literal or an internal hostname."""
    for record in _txt(domain):
        for ip in _iter_ip_literals(record):
            yield ip, "txt: embedded address"
        for host in re.findall(r"[a-z0-9][a-z0-9.-]*\." + re.escape(domain),
                               record, re.I):
            cleaned = _clean(host, domain)
            if cleaned:
                yield cleaned, "txt: embedded hostname"


def from_ip_literals(body: str, domain: str) -> Iterator[Hit]:
    """IP literals already present in the baseline HTML.

    This adds no traffic: the baseline has already been fetched. It catches
    applications that publish a backend address in a script, a comment or a
    redirect target. The discovery guard and the evidence model still decide
    whether the address is meaningful.
    """
    for index, ip in enumerate(_iter_ip_literals(body or "")):
        if index >= 100:
            break
        yield ip, "baseline: embedded address"


# ══════════════════════════════════════════════════════════════════════════════
#  Published files
# ══════════════════════════════════════════════════════════════════════════════


def from_robots(domain: str) -> Iterator[Hit]:
    """``robots.txt`` frequently lists admin and staging hosts by name."""
    if runtime.current().passive:
        return
    body = _http(f"https://{domain}/robots.txt")
    if not body:
        return
    for line in body.splitlines():
        if ":" not in line:
            continue
        value = line.split(":", 1)[1].strip()
        for candidate in re.findall(r"[a-z0-9][a-z0-9.-]*\." + re.escape(domain),
                                    value, re.I):
            cleaned = _clean(candidate, domain)
            if cleaned:
                yield cleaned, "robots: hostname listed"


def from_sitemap(domain: str) -> Iterator[Hit]:
    """``sitemap.xml`` can reference hosts the marketing site never links."""
    if runtime.current().passive:
        return
    body = _http(f"https://{domain}/sitemap.xml")
    if not body:
        return
    pattern = r"https?://([a-z0-9][a-z0-9.-]*\." + re.escape(domain) + r")"
    for candidate in set(re.findall(pattern, body, re.I)):
        cleaned = _clean(candidate, domain)
        if cleaned:
            yield cleaned, "sitemap: hostname listed"


def from_wayback(domain: str) -> Iterator[Hit]:
    """Archive hostnames from before the CDN was introduced."""
    data = _http("https://web.archive.org/cdx/search/cdx?url=*." + domain
                 + "&output=json&fl=original&collapse=urlkey&limit=400",
                 as_json=True)
    if not isinstance(data, list):
        return
    seen: Set[str] = set()
    for row in data[1:]:
        if not row:
            continue
        match = re.match(r"https?://([^/:]+)", str(row[0]), re.I)
        if not match:
            continue
        cleaned = _clean(match.group(1), domain)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            yield cleaned, "wayback: archived hostname"


# ══════════════════════════════════════════════════════════════════════════════
#  Response header leaks
# ══════════════════════════════════════════════════════════════════════════════


def from_csp(headers: dict, domain: str) -> Iterator[Hit]:
    """A ``Content-Security-Policy`` enumerates every origin the page trusts.

    This is the single most under-used passive leak: the header has to list the
    real backends for the browser to allow them, so it names infrastructure that
    may never appear anywhere else.
    """
    for key, value in (headers or {}).items():
        if key.lower() not in ("content-security-policy",
                               "content-security-policy-report-only"):
            continue
        for directive in str(value).split(";"):
            for token in directive.split():
                match = re.match(r"https?://([^/:]+)", token, re.I)
                host = match.group(1) if match else token
                if _is_ip(host):
                    yield host, "csp: literal address"
                    continue
                cleaned = _clean(host, domain)
                if cleaned:
                    yield cleaned, "csp: trusted origin"
                for ip in _iter_ip_literals(token):
                    yield ip, "csp: embedded address"


def from_headers_generic(headers: dict, domain: str) -> Iterator[Hit]:
    """Any header value that embeds a hostname or IP under the target."""
    pattern = r"([a-z0-9][a-z0-9.-]*\." + re.escape(domain) + r")"
    for key, value in (headers or {}).items():
        text = str(value)
        for candidate in re.findall(pattern, text, re.I):
            cleaned = _clean(candidate, domain)
            if cleaned:
                yield cleaned, f"header: {key.lower()}"
        for ip in _iter_ip_literals(text):
            yield ip, f"header: {key.lower()}"


# ══════════════════════════════════════════════════════════════════════════════
#  Reverse lookups
# ══════════════════════════════════════════════════════════════════════════════


def from_reverse_ip(domain: str) -> Iterator[Hit]:
    """Ask free reverse-IP services what else lives on the target's addresses.

    Sibling hostnames on the same server frequently resolve to an address the
    CDN does not front, which is exactly the leak being hunted.
    """
    from origintrace import probe

    for ip in probe.resolve(domain, "A")[:2]:
        body = _http(f"https://api.hackertarget.com/reverseiplookup/?q={ip}")
        if not body or "error" in body.lower()[:40]:
            continue
        for candidate in body.splitlines()[:60]:
            cleaned = _clean(candidate, domain)
            if cleaned:
                yield cleaned, f"reverse-ip: {ip}"


def from_cert_san_expansion(domain: str, port: int = 443) -> Iterator[Hit]:
    """Read the *baseline's own* certificate for sibling names.

    Cheaper and more precise than crt.sh for the common case: the certificate the
    public site already serves lists everything on the same deployment.
    """
    from origintrace import probe

    if runtime.current().passive:
        return
    for ip in probe.resolve(domain, "A")[:1]:
        if port == 443:
            cert = probe.certificate(ip, domain)
        else:
            cert = probe.certificate(ip, domain, port=port)
        if not cert.ok:
            continue
        for name in cert.sans:
            cleaned = _clean(name, domain)
            if cleaned:
                yield cleaned, f"cert-san: from {ip}"


# ══════════════════════════════════════════════════════════════════════════════
#  Passive-DNS and subdomain indexes
# ══════════════════════════════════════════════════════════════════════════════


def from_certspotter(domain: str) -> Iterator[Hit]:
    """Cert Spotter's keyless CT issuance index.

    crt.sh is comprehensive but frequently rate-limited or slow. Cert Spotter
    answers the same "which names were ever issued a certificate" question from a
    different index, so it is a useful second opinion rather than a duplicate.
    """
    data = _http_json(
        "https://api.certspotter.com/v1/issuances"
        f"?domain={quote(domain, safe='')}&include_subdomains=true"
        "&expand=dns_names"
    )
    if not isinstance(data, list):
        return
    seen: Set[str] = set()
    for cert in data[:MAX_NAMES_PER_SOURCE]:
        for name in (cert.get("dns_names") or [])[:40]:
            cleaned = _clean(name, domain)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                yield cleaned, "certspotter: issued name"


def from_urlscan(domain: str, api_key: str = "") -> Iterator[Hit]:
    """Public urlscan observations, filtered to scans of the target itself.

    urlscan's search is fuzzy; a query for ``domain:example.com`` can return a
    page that merely mentions the domain. Only results whose page host or domain
    is under the target are accepted.
    """
    headers = {"api-key": api_key} if api_key else None
    data = _http_json(
        "https://urlscan.io/api/v1/search/"
        f"?q=domain%3A{quote(domain, safe='')}&size=100",
        headers=headers,
    )
    if not isinstance(data, dict):
        return
    seen: Set[str] = set()
    for result in (data.get("results") or [])[:MAX_NAMES_PER_SOURCE]:
        page = result.get("page") or {}
        page_domain = str(page.get("domain") or "").lower().rstrip(".")
        page_url = str(page.get("url") or "")
        host = (urlparse(page_url).hostname or "").lower().rstrip(".")
        if not _belongs_to(page_domain, domain) and not _belongs_to(host, domain):
            continue
        ip = str(page.get("ip") or "")
        if _is_ip(ip) and ip not in seen:
            seen.add(ip)
            yield ip, f"urlscan: {page_domain or host}"
        for name in (page_domain, host):
            cleaned = _clean(name, domain, allow_root=True)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                yield cleaned, "urlscan: observed host"


def from_hackertarget(domain: str) -> Iterator[Hit]:
    """HackerTarget's keyless host search returns ``hostname,address`` rows."""
    body = _http(
        "https://api.hackertarget.com/hostsearch/"
        f"?q={quote(domain, safe='')}"
    )
    if not body:
        return
    lowered = body.lower()
    if lowered.startswith("error") or "quota" in lowered[:200] or \
            "membership" in lowered[:200]:
        return
    seen: Set[str] = set()
    for line in body.splitlines()[:MAX_NAMES_PER_SOURCE]:
        host, _, address = line.partition(",")
        host = host.strip().lower().rstrip(".")
        address = address.strip()
        if not _clean(host, domain, allow_root=True) or address in seen:
            continue
        if _is_ip(address):
            seen.add(address)
            yield address, f"hackertarget: {host}"


def from_rapiddns(domain: str) -> Iterator[Hit]:
    """RapidDNS publishes a keyless HTML index of A/AAAA/CNAME observations."""
    body = _http(
        f"https://rapiddns.io/subdomain/{quote(domain, safe='')}?full=1"
    )
    if not body:
        return
    seen: Set[str] = set()
    rows = re.findall(r"<tr[^>]*>(.*?)</tr>", body, re.I | re.S)
    for row in rows[:MAX_NAMES_PER_SOURCE * 2]:
        cells = re.findall(r"<td[^>]*>(.*?)</td>", row, re.I | re.S)
        if len(cells) < 3:
            continue
        name = _strip_tags(cells[0]).lower().rstrip(".")
        address = _strip_tags(cells[1]).lower().rstrip(".")
        record_type = _strip_tags(cells[2]).upper()
        if record_type not in ("A", "AAAA", "CNAME"):
            continue
        if not _clean(name, domain, allow_root=True):
            continue
        if _is_ip(address):
            if address not in seen:
                seen.add(address)
                yield address, f"rapiddns: {record_type} for {name}"
            continue
        cleaned = _clean(address, domain, allow_root=True)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            yield cleaned, f"rapiddns: {record_type} for {name}"


def from_subdomain_center(domain: str) -> Iterator[Hit]:
    """The keyless subdomain.center aggregation API."""
    data = _http_json(
        f"https://api.subdomain.center/?domain={quote(domain, safe='')}"
    )
    if not isinstance(data, list):
        return
    seen: Set[str] = set()
    for name in data[:MAX_NAMES_PER_SOURCE]:
        cleaned = _clean(name, domain)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            yield cleaned, "subdomain.center: observed host"


def from_threatminer(domain: str) -> Iterator[Hit]:
    """ThreatMiner passive DNS (best-effort; the public endpoint is flaky)."""
    data = _http_json(
        "https://api.threatminer.org/v2/domain.php"
        f"?q={quote(domain, safe='')}&rt=5"
    )
    if not isinstance(data, dict):
        return
    seen: Set[str] = set()
    for name in (data.get("results") or [])[:MAX_NAMES_PER_SOURCE]:
        cleaned = _clean(name, domain)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            yield cleaned, "threatminer: passive DNS host"


def from_otx(domain: str, api_key: str = "") -> Iterator[Hit]:
    """AlienVault OTX passive DNS; requires a free key for anonymous limits."""
    if not api_key:
        return
    data = _http_json(
        "https://otx.alienvault.com/api/v1/indicators/domain/"
        f"{quote(domain, safe='')}/passive_dns",
        headers={"X-OTX-API-KEY": api_key},
    )
    if not isinstance(data, dict):
        return
    seen: Set[str] = set()
    for record in (data.get("passive_dns") or [])[:MAX_NAMES_PER_SOURCE]:
        address = str(record.get("address") or "").strip()
        hostname = str(record.get("hostname") or "").strip().lower().rstrip(".")
        record_type = str(record.get("record_type") or "").upper()
        if record_type and record_type not in ("A", "AAAA", "CNAME"):
            continue
        if _is_ip(address) and address not in seen:
            seen.add(address)
            yield address, f"otx: {record_type or 'DNS'} {hostname}"
            continue
        cleaned = _clean(hostname, domain, allow_root=True)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            yield cleaned, "otx: passive DNS host"


def from_anubis(domain: str) -> Iterator[Hit]:
    """AnubisDB's free subdomain index (no key, no target traffic)."""
    data = _http_json(f"https://jldc.me/anubis/subdomains/{quote(domain)}")
    if not isinstance(data, list):
        return
    for name in data[:MAX_NAMES_PER_SOURCE]:
        cleaned = _clean(str(name), domain)
        if cleaned:
            yield cleaned, "anubis: indexed subdomain"


def from_commoncrawl(domain: str) -> Iterator[Hit]:
    """Common Crawl's URL index: historical hostnames that rarely stay secret."""
    collections = _http_json("https://index.commoncrawl.org/collinfo.json")
    if not isinstance(collections, list):
        return
    api = ""
    for collection in collections[:3]:
        if isinstance(collection, dict) and collection.get("cdx-api"):
            api = str(collection["cdx-api"])
            break
    if not api:
        return
    url = (f"{api}?url=*.{quote(domain)}&output=json&fl=url"
           f"&collapse=urlkey&limit={MAX_NAMES_PER_SOURCE}")
    body = _http(url)
    if not body:
        return
    for line in body.splitlines()[:MAX_NAMES_PER_SOURCE]:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        value = str(row.get("url") or "")
        parsed = urlparse(value if "://" in value else f"http://{value}")
        cleaned = _clean(parsed.hostname or "", domain)
        if cleaned:
            yield cleaned, "commoncrawl: archived URL"


def from_mnemonic(domain: str) -> Iterator[Hit]:
    """Mnemonic's free passive-DNS API, including historical A/AAAA/CNAME."""
    data = _http_json(
        f"https://api.mnemonic.no/pdns/v3/{quote(domain)}?limit=200")
    if not isinstance(data, dict):
        return
    for row in (data.get("data") or [])[:MAX_NAMES_PER_SOURCE * 2]:
        if not isinstance(row, dict):
            continue
        value = str(row.get("value") or "").strip().rstrip(".")
        record = str(row.get("rrtype") or "").upper()
        if not value or record not in ("A", "AAAA", "CNAME"):
            continue
        if _is_ip(value):
            yield value, f"mnemonic: {record} history"
            continue
        cleaned = _clean(value, domain)
        if cleaned:
            yield cleaned, f"mnemonic: {record} history"


def from_netlas(domain: str, api_key: str = "") -> Iterator[Hit]:
    """Netlas domain search; keyed, but returns historical hostnames."""
    if not api_key:
        return
    url = ("https://app.netlas.io/api/domains/?q="
           f"{quote('domain:' + domain)}&fields=domain&start=0&rows=200")
    data = _http_json(url, headers={"X-API-Key": api_key})
    if not isinstance(data, dict):
        return
    for item in (data.get("items") or [])[:MAX_NAMES_PER_SOURCE]:
        if not isinstance(item, dict):
            continue
        value = item.get("domain") or item.get("name") or ""
        cleaned = _clean(str(value), domain)
        if cleaned:
            yield cleaned, "netlas: indexed domain"


def from_securitytrails(domain: str, api_key: str = "") -> Iterator[Hit]:
    """SecurityTrails historical A/AAAA records and known subdomains.

    This is the strongest keyed source for the original problem: a domain that
    moved behind a CDN keeps its pre-cutover address in the history index long
    after the public DNS answer changed.
    """
    if not api_key:
        return
    headers = {"APIKEY": api_key, "Accept": "application/json"}
    seen: Set[str] = set()

    for record_type in ("a", "aaaa"):
        data = _http_json(
            f"https://api.securitytrails.com/v1/history/"
            f"{quote(domain, safe='')}/dns/{record_type}",
            headers=headers,
        )
        if not isinstance(data, dict):
            continue
        for record in (data.get("records") or [])[:MAX_NAMES_PER_SOURCE]:
            for value in (record.get("values") or [])[:20]:
                if isinstance(value, dict):
                    address = str(value.get("ip") or value.get("value") or "")
                else:
                    address = str(value)
                address = address.strip()
                if _is_ip(address) and address not in seen:
                    seen.add(address)
                    yield address, f"securitytrails: historical {record_type.upper()}"

    data = _http_json(
        "https://api.securitytrails.com/v1/domain/"
        f"{quote(domain, safe='')}/subdomains"
        "?children_only=false&include_inactive=true",
        headers=headers,
    )
    if isinstance(data, dict):
        for name in (data.get("subdomains") or [])[:MAX_NAMES_PER_SOURCE]:
            label = str(name).strip().lower().rstrip(".")
            if not label:
                continue
            candidate = (label if label == domain or label.endswith("." + domain)
                         else f"{label}.{domain}")
            cleaned = _clean(candidate, domain)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                yield cleaned, "securitytrails: known subdomain"


def from_virustotal(domain: str, api_key: str = "") -> Iterator[Hit]:
    """VirusTotal's free-tier resolution history."""
    if not api_key:
        return
    data = _http_json(
        "https://www.virustotal.com/api/v3/domains/"
        f"{quote(domain, safe='')}/resolutions?limit=40",
        headers={"x-apikey": api_key},
    )
    if not isinstance(data, dict):
        return
    seen: Set[str] = set()
    for item in (data.get("data") or [])[:MAX_NAMES_PER_SOURCE]:
        attributes = item.get("attributes") or {}
        address = str(attributes.get("ip_address") or item.get("id") or "").strip()
        if _is_ip(address) and address not in seen:
            seen.add(address)
            yield address, "virustotal: resolution history"
            continue
        hostname = str(attributes.get("host_name") or "").strip().lower().rstrip(".")
        cleaned = _clean(hostname, domain, allow_root=True)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            yield cleaned, "virustotal: resolution host"


def from_shodan_dns(domain: str, api_key: str = "") -> Iterator[Hit]:
    """Shodan's DNS domain endpoint: subdomains and their observed values."""
    if not api_key:
        return
    data = _http_json(
        "https://api.shodan.io/dns/domain/"
        f"{quote(domain, safe='')}?key={quote(api_key, safe='')}"
    )
    if not isinstance(data, dict):
        return
    seen: Set[str] = set()
    for row in (data.get("data") or [])[:MAX_NAMES_PER_SOURCE]:
        value = str(row.get("value") or "").strip()
        subdomain = str(row.get("subdomain") or "").strip().lower().rstrip(".")
        if _is_ip(value):
            if value not in seen:
                seen.add(value)
                yield value, "shodan: DNS observation"
            continue
        name = f"{subdomain}.{domain}" if subdomain else domain
        cleaned = _clean(name, domain, allow_root=True)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            yield cleaned, "shodan: DNS host"


def _belongs_to(host: str, domain: str) -> bool:
    host = (host or "").strip().lower().rstrip(".")
    domain = (domain or "").strip().lower().rstrip(".")
    return bool(host and domain and (host == domain or host.endswith("." + domain)))


# ══════════════════════════════════════════════════════════════════════════════
#  Registry
# ══════════════════════════════════════════════════════════════════════════════


PASSIVE_SOURCES: List[PassiveSource] = [
    PassiveSource("spf", "SPF record entries", from_spf),
    PassiveSource("dmarc", "DMARC reporting hosts", from_dmarc),
    PassiveSource("txt", "TXT verification hosts", from_txt_verification),
    PassiveSource("txt-ip", "IP literals and hosts in TXT records", from_txt_ip),
    PassiveSource("ns", "self-hosted nameservers", from_nameservers),
    PassiveSource("soa", "self-hosted primary nameserver", from_soa),
    PassiveSource("cname", "target-owned CNAME hops", from_cname_chain),
    PassiveSource("srv", "common SRV service hosts", from_srv),
    PassiveSource("robots", "robots.txt hostnames", from_robots, target_facing=True),
    PassiveSource("sitemap", "sitemap.xml hostnames", from_sitemap, target_facing=True),
    PassiveSource("csp", "CSP trusted origins", None),  # needs headers
    PassiveSource("headers", "hostnames and IPs in response headers", None),
    PassiveSource("html-ips", "IP literals in the baseline HTML", None),
    PassiveSource("certspotter", "Cert Spotter issued names", from_certspotter),
    PassiveSource("cert-san", "sibling names on the site certificate",
                 from_cert_san_expansion, target_facing=True),
    PassiveSource("urlscan", "urlscan.io observations", from_urlscan),
    PassiveSource("hackertarget", "HackerTarget host search", from_hackertarget),
    PassiveSource("rapiddns", "RapidDNS A/AAAA/CNAME index", from_rapiddns),
    PassiveSource("subdomain.center", "subdomain.center aggregation",
                 from_subdomain_center),
    PassiveSource("threatminer", "ThreatMiner passive DNS", from_threatminer),
    PassiveSource("reverse-ip", "reverse-IP siblings", from_reverse_ip),
    PassiveSource("wayback", "archived hostnames", from_wayback),
    PassiveSource("anubis", "AnubisDB indexed subdomains", from_anubis),
    PassiveSource("commoncrawl", "Common Crawl archived URLs", from_commoncrawl),
    PassiveSource("mnemonic", "Mnemonic passive-DNS history", from_mnemonic),
    PassiveSource("netlas", "Netlas indexed domains", from_netlas, "netlas"),
    PassiveSource("securitytrails", "historical DNS and subdomains",
                 from_securitytrails, "securitytrails"),
    PassiveSource("virustotal", "resolution history", from_virustotal,
                 "virustotal"),
    PassiveSource("shodan", "DNS domain observations", from_shodan_dns, "shodan"),
    PassiveSource("otx", "AlienVault OTX passive DNS", from_otx, "otx"),
]


def describe() -> List[Tuple[str, str, str]]:
    """``(name, purpose, requires)`` for source listings and documentation."""
    return [(source.name, source.purpose, source.requires)
            for source in PASSIVE_SOURCES]
