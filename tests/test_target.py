"""Custom target URL/port coverage for 1.3.0."""

from __future__ import annotations

import hashlib

import pytest

from origintrace import cli, pipeline, probe, report, validate
from origintrace.models import (
    Candidate,
    EvidenceKind,
    OriginType,
    ScanContext,
    Verdict,
)
from origintrace.target import Target


def make_response(body: str = "<html><title>Acme</title></html>",
                  status: int = 200, headers: dict | None = None):
    return probe.Response(url="http://x/", status=status,
                          headers=headers or {"Server": "nginx"},
                          body=body)


def test_target_parses_bare_hostname_with_historical_defaults():
    target = Target.parse("Example.com")
    assert target.host == "example.com"
    assert target.scheme == "https"
    assert target.port == 443
    assert target.display == "example.com"
    assert target.url == "https://example.com/"


def test_target_preserves_explicit_scheme_and_non_default_port():
    target = Target.parse("https://Example.com:8443/path?q=1#frag")
    assert target.host == "example.com"
    assert target.scheme == "https"
    assert target.port == 8443
    assert target.display == "https://example.com:8443"
    assert target.url_for("/login") == "https://example.com:8443/login"
    assert target.host_header == "example.com:8443"


def test_target_infers_http_from_port_80():
    target = Target.parse("example.com:80")
    assert target.scheme == "http"
    assert target.port == 80
    assert target.display == "http://example.com"


def test_target_handles_bracketed_ipv6_and_port():
    target = Target.parse("[2001:db8::1]:8443")
    assert target.host == "2001:db8::1"
    assert target.url == "https://[2001:db8::1]:8443/"
    assert target.host_header == "[2001:db8::1]:8443"


@pytest.mark.parametrize("value", [
    "not a host",
    "ftp://example.com",
    "example.com:bad",
    "example.com:0",
    "https://user:pass@example.com",
])
def test_target_rejects_invalid_input(value):
    with pytest.raises(ValueError):
        Target.parse(value)


def test_scan_context_carries_parsed_target_metadata():
    context = ScanContext(target="https://Example.com:8443/path")
    assert context.target == "https://example.com:8443"
    assert context.host == "example.com"
    assert context.vhost == "example.com"
    assert context.scheme == "https"
    assert context.port == 8443
    assert context.base_url == "https://example.com:8443/"
    assert context.host_header == "example.com:8443"
    assert context.url_for("/about") == "https://example.com:8443/about"


def test_cli_normalises_custom_targets():
    assert cli._normalise_target(
        "https://ONE.example:8443/path") == "https://one.example:8443"
    assert cli._normalise_target("example.com:8443") == \
        "https://example.com:8443"
    assert cli._normalise_target("http://example.com") == \
        "http://example.com"
    assert cli._normalise_target("https://example.com:443") == "example.com"
    assert cli._normalise_target("not a host") == ""


def test_probe_vhost_builds_custom_port_url_and_host_header(monkeypatch):
    captured = {}

    def fake_fetch(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return make_response()

    monkeypatch.setattr(probe, "fetch", fake_fetch)
    probe.probe_vhost("203.0.113.9", "example.com", scheme="https",
                      port=8443)

    assert captured["url"] == "https://example.com:8443/"
    assert captured["host_header"] == "example.com:8443"
    assert captured["connect_ip"] == "203.0.113.9"


def test_vhost_validation_uses_the_target_port(monkeypatch):
    context = ScanContext(target="https://example.com:8443")
    calls = []

    def fake_probe(ip, vhost, scheme="http", timeout=8.0, port=0):
        calls.append((scheme, port))
        return make_response()

    monkeypatch.setattr(validate.probe, "probe_vhost", fake_probe)
    monkeypatch.setattr(validate, "_is_catch_all", lambda *a, **k: False)

    candidate = Candidate(ip="203.0.113.9")
    validate.vhost_behaviour(candidate, context)

    assert calls == [("https", 8443)]
    assert candidate.scheme == "https"
    assert candidate.port == 8443


def test_vhost_fallback_keeps_a_custom_port(monkeypatch):
    context = ScanContext(target="https://example.com:8443")
    calls = []

    def fake_probe(ip, vhost, scheme="http", timeout=8.0, port=0):
        calls.append((scheme, port))
        if scheme == "https":
            return probe.Response(url="https://x/", error="SSLError")
        return make_response()

    monkeypatch.setattr(validate.probe, "probe_vhost", fake_probe)
    monkeypatch.setattr(validate, "_is_catch_all", lambda *a, **k: False)

    candidate = Candidate(ip="203.0.113.9")
    validate.vhost_behaviour(candidate, context)

    assert calls == [("https", 8443), ("http", 8443)]
    assert candidate.scheme == "http"
    assert candidate.port == 8443


def test_favicon_uses_the_candidate_port(monkeypatch):
    context = ScanContext(target="https://example.com:8443")
    context.baseline_favicon = hashlib.sha256(b"icon").hexdigest()[:16]
    candidate = Candidate(ip="203.0.113.9", scheme="https", port=8443)
    captured = {}

    def fake_fetch(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return probe.Response(url=url, status=200, content=b"icon")

    monkeypatch.setattr(validate.probe, "fetch", fake_fetch)
    item = validate.favicon(candidate, context)

    assert item is not None
    assert item.kind is EvidenceKind.FAVICON_MATCH
    assert captured["url"] == "https://example.com:8443/favicon.ico"
    assert captured["host_header"] == "example.com:8443"


def test_tls_identity_passes_a_custom_port(monkeypatch):
    captured = {}
    cert = probe.Certificate(ok=True, sans=["example.com"], sha256="abc")

    def fake_certificate(ip, server_name, **kwargs):
        captured.update(kwargs)
        return cert

    monkeypatch.setattr(validate.probe, "certificate", fake_certificate)
    found = validate.tls_identity(Candidate(ip="203.0.113.9"),
                                  "example.com", port=8443)

    assert captured["port"] == 8443
    assert any(item.kind is EvidenceKind.TLS_EXACT_SAN for item in found)


def test_cert_san_expansion_uses_the_target_port(monkeypatch):
    from origintrace import sources

    captured = {}

    def fake_certificate(ip, server_name, **kwargs):
        captured["port"] = kwargs.get("port", 443)
        return probe.Certificate(ok=True, sans=["origin.example.com"],
                                 sha256="abc")

    monkeypatch.setattr(probe, "resolve", lambda *a, **k: ["203.0.113.9"])
    monkeypatch.setattr(probe, "certificate", fake_certificate)

    hits = list(sources.from_cert_san_expansion("example.com", port=8443))

    assert captured["port"] == 8443
    assert hits == [("origin.example.com", "cert-san: from 203.0.113.9")]


def test_pipeline_uses_custom_target_for_baseline_and_discovery(monkeypatch):
    context = ScanContext(target="https://example.com:8443")
    captured = {}

    monkeypatch.setattr(pipeline.probe, "cname_chain", lambda *a, **k: [])

    def fake_baseline(url, **kwargs):
        captured["baseline"] = url
        return make_response()

    def fake_discover(domain, **kwargs):
        captured["domain"] = domain
        return {}

    monkeypatch.setattr(pipeline.probe, "baseline", fake_baseline)
    monkeypatch.setattr(pipeline.discovery, "discover", fake_discover)
    monkeypatch.setattr(pipeline.validate, "validate",
                        lambda cand, ctx, **k: cand)

    pipeline.run(context, pipeline.Options(tls=False, favicon=False))

    assert captured["baseline"] == "https://example.com:8443/"
    assert captured["domain"] == "example.com"


def test_tool_urls_include_a_custom_port():
    context = ScanContext(target="https://example.com:8443")
    candidate = Candidate(ip="203.0.113.9", scheme="https", port=8443)
    context.verdicts = [Verdict(candidate=candidate, score=0.9,
                                origin_type=OriginType.EXPOSED_ORIGIN)]
    assert report.as_httpx(context) == "https://203.0.113.9:8443"
    assert report.as_nuclei(context) == "https://203.0.113.9:8443"
