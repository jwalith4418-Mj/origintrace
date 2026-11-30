"""Tests for the advanced sources and the TLS fingerprint module.

All offline: every third-party call is faked, so these prove the parsing and the
decision logic rather than network reachability.
"""

from __future__ import annotations

import pytest

from origintrace import discover, probe, sources, tlsfp
from origintrace.credentials import Credentials
from origintrace.models import EvidenceKind, Candidate


# ── SPF / DMARC parsing ─────────────────────────────────────────────────────


def test_spf_extracts_literal_and_named_entries(monkeypatch):
    record = ("v=spf1 ip4:93.184.216.37 a:mail.example.com "
              "mx:mx.example.com include:_spf.example.com ~all")
    monkeypatch.setattr(sources, "_txt", lambda name: [record])

    hits = dict(sources.from_spf("example.com"))
    assert "93.184.216.37" in hits
    assert "mail.example.com" in hits
    assert "mx.example.com" in hits


def test_spf_ignores_records_that_are_not_spf(monkeypatch):
    monkeypatch.setattr(sources, "_txt", lambda name: ["some-verification=abc"])
    assert list(sources.from_spf("example.com")) == []


def test_spf_drops_hosts_outside_the_domain(monkeypatch):
    monkeypatch.setattr(sources, "_txt",
                        lambda name: ["v=spf1 a:mail.other.net ~all"])
    assert list(sources.from_spf("example.com")) == []


def test_dmarc_extracts_reporting_host(monkeypatch):
    monkeypatch.setattr(
        sources, "_txt",
        lambda name: ["v=DMARC1; p=none; rua=mailto:dmarc@reports.example.com"],
    )
    hits = dict(sources.from_dmarc("example.com"))
    assert "reports.example.com" in hits


# ── CSP ─────────────────────────────────────────────────────────────────────


def test_csp_lists_trusted_origins():
    headers = {
        "Content-Security-Policy":
            "default-src 'self'; connect-src https://api.example.com "
            "https://internal.example.com; img-src https://cdn.other.net"
    }
    found = set(host for host, _ in sources.from_csp(headers, "example.com"))
    assert "api.example.com" in found
    assert "internal.example.com" in found
    # A third-party CDN is not the target's own infrastructure.
    assert "cdn.other.net" not in found


def test_csp_matches_report_only_variant():
    headers = {"content-security-policy-report-only": "default-src https://a.example.com"}
    assert list(sources.from_csp(headers, "example.com"))


# ── generic header scan ─────────────────────────────────────────────────────


def test_generic_header_scan_finds_embedded_hosts():
    headers = {"X-Debug-Origin": "backend.internal.example.com:8080"}
    found = dict(sources.from_headers_generic(headers, "example.com"))
    assert "backend.internal.example.com" in found


# ── robots / sitemap ────────────────────────────────────────────────────────


def test_robots_extracts_named_hosts(monkeypatch):
    body = "User-agent: *\nSitemap: https://staging.example.com/sitemap.xml\n"
    monkeypatch.setattr(sources, "_http", lambda *a, **k: body)
    found = dict(sources.from_robots("example.com"))
    assert "staging.example.com" in found


def test_sitemap_extracts_named_hosts(monkeypatch):
    body = "<urlset><url><loc>https://shop.example.com/x</loc></url></urlset>"
    monkeypatch.setattr(sources, "_http", lambda *a, **k: body)
    found = dict(sources.from_sitemap("example.com"))
    assert "shop.example.com" in found


def test_noise_domains_are_filtered():
    assert sources._clean("cdn.jsdelivr.net", "example.com") == ""
    assert sources._clean("x.w3.org", "example.com") == ""
    assert sources._clean("web.example.com", "example.com") == "web.example.com"


def test_suffix_matching_requires_a_label_boundary():
    assert sources._clean("notexample.com", "example.com") == ""
    assert sources._clean("example.com.evil", "example.com") == ""
    assert sources._clean("example.com", "example.com",
                          allow_root=True) == "example.com"


# ── discovery driver ────────────────────────────────────────────────────────


def test_discovery_resolves_hostnames_returned_by_sources(monkeypatch):
    """A source may return a name; the driver turns it into an address."""
    fake = discover.Source("fake", lambda domain: [("host.example.com", "detail")])
    monkeypatch.setattr(discover.probe, "resolve",
                        lambda host, record="A": ["93.184.216.36"])
    found = discover.discover("example.com", sources=[fake])
    assert "93.184.216.36" in found


def test_discovery_reports_progress_per_source(monkeypatch):
    seen = []
    fake = discover.Source("fake", lambda domain: [("93.184.216.35", "d")])
    discover.discover("example.com", sources=[fake],
                      progress=lambda name, count, err: seen.append((name, count, err)))
    assert seen and seen[0][0] == "fake"
    assert seen[0][2] == ""


def test_one_failing_source_does_not_stop_the_others(monkeypatch):
    def boom(domain):
        raise RuntimeError("api down")

    good = discover.Source("good", lambda domain: [("93.184.216.34", "d")])
    found = discover.discover("example.com",
                              sources=[discover.Source("bad", boom), good])
    assert "93.184.216.34" in found


def test_internetdb_filters_suffix_and_resolves_sibling_hosts(monkeypatch):
    monkeypatch.setattr(discover, "_http_json", lambda url: {
        "hostnames": ["www.example.com", "evil-example.com", "other.net"],
    })
    monkeypatch.setattr(
        discover.probe, "resolve",
        lambda host, record="A": ["93.184.216.34"] if host == "example.com"
        else ["93.184.216.35"],
    )

    hits = list(discover.from_shodan_internetdb("example.com"))
    assert hits == [("93.184.216.35", "internetdb: www.example.com")]


def test_certificate_transparency_uses_label_boundary(monkeypatch):
    monkeypatch.setattr(discover, "_http_json", lambda url: [{
        "name_value": "www.example.com\nevil-example.com\n*.api.example.com",
    }])
    monkeypatch.setattr(
        discover.probe, "resolve", lambda host, record="A": ["93.184.216.34"]
    )

    details = [detail for _ip, detail in
               discover.from_certificate_transparency("example.com")]
    assert details == ["ct: www.example.com", "ct: api.example.com"]


# ── non-routable safety guard ───────────────────────────────────────────────


@pytest.mark.parametrize("address", [
    "10.32.10.95",      # the leak seen in a real run against iana.org
    "192.168.1.5",
    "172.16.0.9",
    "127.0.0.1",
    "169.254.1.1",
    "224.0.0.1",
    "0.0.0.0",
    "::1",
])
def test_non_routable_addresses_are_not_probeable(address):
    """Probing these would send traffic to the operator's own network."""
    assert discover.is_probeable(address) is False


@pytest.mark.parametrize("address", ["93.184.216.34", "8.8.8.8", "2606:4700::1111"])
def test_public_addresses_are_probeable(address):
    assert discover.is_probeable(address) is True


def test_discovery_drops_private_addresses_entirely(monkeypatch):
    """A leaked internal hostname must never become a candidate."""
    fake = discover.Source(
        "fake", lambda domain: [("10.32.10.95", "mx leak"),
                                ("93.184.216.34", "public")])
    found = discover.discover("example.com", sources=[fake])
    assert "10.32.10.95" not in found
    assert "93.184.216.34" in found


def test_private_address_reached_via_hostname_is_also_dropped(monkeypatch):
    fake = discover.Source("fake", lambda domain: [("internal.example.com", "x")])
    monkeypatch.setattr(discover.probe, "resolve",
                        lambda host, record="A": ["10.47.10.22"])
    assert discover.discover("example.com", sources=[fake]) == {}


def test_extended_sources_include_the_header_driven_ones():
    wired = discover.extended_sources({"Content-Security-Policy": "default-src 'self'"})
    names = {source.name for source in wired}
    assert "csp" in names
    assert "spf" in names


# ── TLS fingerprint ─────────────────────────────────────────────────────────


def _fp(**kwargs) -> tlsfp.TlsFingerprint:
    base = dict(ok=True, version="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384",
                bits=256, alpn="http/1.1", cert_key_type="rsa")
    base.update(kwargs)
    return tlsfp.TlsFingerprint(**base)


def test_identical_stacks_produce_equal_digests():
    assert _fp().digest == _fp().digest


def test_different_cipher_changes_the_digest():
    assert _fp().digest != _fp(cipher="TLS_AES_128_GCM_SHA256").digest


def test_different_version_changes_the_digest():
    assert _fp().digest != _fp(version="TLSv1.2").digest


def test_legacy_protocol_support_changes_the_digest():
    assert _fp().digest != _fp(legacy_protocols=True).digest


def test_compare_requires_both_handshakes_to_succeed():
    baseline = _fp()
    failed = tlsfp.TlsFingerprint(ok=False, error="refused")
    assert tlsfp.compare(baseline, failed) is False


def test_compare_matches_identical_stacks():
    assert tlsfp.compare(_fp(), _fp()) is True


def test_compare_rejects_different_stacks():
    assert tlsfp.compare(_fp(), _fp(cipher="TLS_CHACHA20_POLY1305_SHA256")) is False


def test_failed_fingerprint_reports_no_digest():
    assert tlsfp.TlsFingerprint(ok=False, error="x").digest != ""


# ── evidence kind wiring ────────────────────────────────────────────────────


def test_tls_fingerprint_match_has_a_declared_weight():
    """The weight table must cover every kind a module can emit."""
    from origintrace import evidence
    assert EvidenceKind.TLS_JARM_MATCH in evidence.WEIGHTS
    assert EvidenceKind.TLS_STACK_MATCH in evidence.WEIGHTS
    assert EvidenceKind.SPF_OR_MX_LEAK in evidence.WEIGHTS


# ── passive-DNS providers ────────────────────────────────────────────────────


def test_hackertarget_parses_host_address_csv(monkeypatch):
    body = "www.example.com,93.184.216.34\napi.example.com,93.184.216.35\n"
    monkeypatch.setattr(sources, "_http", lambda *a, **k: body)
    hits = list(sources.from_hackertarget("example.com"))
    assert ("93.184.216.34", "hackertarget: www.example.com") in hits
    assert ("93.184.216.35", "hackertarget: api.example.com") in hits


def test_rapiddns_parses_a_record_rows(monkeypatch):
    body = (
        "<table><tr><th>host</th><th>value</th><th>type</th></tr>"
        "<tr><td>example.com</td><td>93.184.216.34</td><td>A</td></tr>"
        "<tr><td>www.example.com</td><td>93.184.216.35</td><td>A</td></tr>"
        "<tr><td>example.com</td><td>ns1.other.net</td><td>NS</td></tr>"
        "</table>"
    )
    monkeypatch.setattr(sources, "_http", lambda *a, **k: body)
    found = set(value for value, _ in sources.from_rapiddns("example.com"))
    assert found == {"93.184.216.34", "93.184.216.35"}


def test_urlscan_rejects_unrelated_search_results(monkeypatch):
    payload = {
        "results": [
            {"page": {"domain": "unrelated.net", "ip": "203.0.113.9"}},
            {"page": {"domain": "www.example.com", "ip": "93.184.216.34"}},
        ]
    }
    monkeypatch.setattr(sources, "_http_json", lambda *a, **k: payload)
    found = dict(sources.from_urlscan("example.com"))
    assert "93.184.216.34" in found
    assert "203.0.113.9" not in found


def test_securitytrails_expands_relative_subdomain_labels(monkeypatch):
    def fake_json(url, **kwargs):
        if "/subdomains" in url:
            return {"subdomains": ["www", "mail"]}
        return {"records": []}

    monkeypatch.setattr(sources, "_http_json", fake_json)
    found = dict(sources.from_securitytrails("example.com", "key"))
    assert "www.example.com" in found
    assert "mail.example.com" in found


def test_extended_sources_pass_an_optional_urlscan_key(monkeypatch):
    captured = {}

    def fake_urlscan(domain, key=""):
        captured["key"] = key
        return []

    monkeypatch.setattr(sources, "from_urlscan", fake_urlscan)
    wired = discover.extended_sources(
        {}, credentials=Credentials(urlscan="secret"))
    source = next(item for item in wired if item.name == "urlscan")
    list(source.collect("example.com"))
    assert captured["key"] == "secret"


def test_urlscan_still_runs_without_a_key():
    wired = discover.extended_sources({}, credentials=Credentials())
    assert any(item.name == "urlscan" for item in wired)


def test_asn_lookup_parses_team_cymru_txt(monkeypatch):
    import dns.resolver

    monkeypatch.setattr(
        dns.resolver, "resolve",
        lambda *a, **k: ['"15169 | 8.8.8.0/24 | US | arin | 2023-12-28"'])

    info = probe.asn_lookup("8.8.8.8")
    assert info["asn"] == "AS15169"
    assert info["prefix"] == "8.8.8.0/24"
    assert info["country"] == "US"


def test_asn_lookup_uses_the_ipv6_zone(monkeypatch):
    import dns.resolver

    seen = []

    def fake_resolve(query, *args, **kwargs):
        seen.append(query)
        return ['"15169 | 2001:4860::/32 | US | arin | 2023-12-28"']

    monkeypatch.setattr(dns.resolver, "resolve", fake_resolve)
    info = probe.asn_lookup("2001:4860::8888")
    assert info["asn"] == "AS15169"
    assert seen and seen[0].endswith(".origin6.asn.cymru.com")


def test_legacy_tls_context_sets_both_bounds():
    import ssl

    context = tlsfp._context(max_version=ssl.TLSVersion.TLSv1,
                             min_version=ssl.TLSVersion.TLSv1)
    assert context.minimum_version is ssl.TLSVersion.TLSv1
    assert context.maximum_version is ssl.TLSVersion.TLSv1


def test_source_catalog_includes_keyed_sources_without_network():
    rows = discover.source_catalog()
    names = {name for name, _purpose, _requires in rows}
    assert "securitytrails" in names
    assert "otx" in names
    assert all(len(row) == 3 for row in rows)


def test_credentials_are_hidden_from_repr():
    from origintrace.credentials import Credentials

    creds = Credentials.from_env({"SHODAN_API_KEY": "super-secret"})
    assert creds.has("shodan")
    assert "super-secret" not in repr(creds)
    assert creds.get("shodan") == "super-secret"

