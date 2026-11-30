"""Pipeline, validation and report tests.

Network is replaced by fakes, so these run in CI and prove the decision logic
rather than the internet connection.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from origintrace import pipeline, probe, report, validate
from origintrace.models import (
    Candidate,
    Evidence,
    EvidenceKind,
    OriginType,
    ScanContext,
)


# ── fakes ───────────────────────────────────────────────────────────────────


def make_response(body: str = "<html><title>Acme</title></html>",
                  status: int = 200, headers: dict | None = None) -> probe.Response:
    return probe.Response(url="http://x/", status=status,
                          headers=headers or {"Server": "nginx"},
                          body=body)


def make_context(target: str = "example.com") -> ScanContext:
    context = ScanContext(target=target)
    context.baseline_title = "Acme"
    context.baseline_status = 200
    context.baseline_body_hash = make_response().body_hash
    setattr(context, "_baseline_body", make_response().body)
    return context


# ── certificate matching (pure logic) ───────────────────────────────────────


@pytest.mark.parametrize("pattern,domain,expected", [
    ("example.com", "example.com", True),
    ("example.com", "www.example.com", False),
    ("*.example.com", "www.example.com", True),
    ("*.example.com", "a.b.example.com", False),
    ("*.example.com", "example.com", False),
    ("EXAMPLE.COM", "example.com", True),
])
def test_domain_matching(pattern, domain, expected):
    hit, _ = validate._domain_matches(pattern, domain)
    assert hit is expected


def test_wildcard_is_reported_as_wildcard_not_exact():
    _, kind = validate._domain_matches("*.example.com", "www.example.com")
    assert kind == "wildcard"


# ── content similarity ──────────────────────────────────────────────────────


def test_identical_pages_score_one():
    a = "<html><title>Acme</title><body>hello</body></html>"
    assert validate._ratio(a, a) > 0.99


def test_different_pages_score_low():
    a = "<html><title>Acme</title>hello world</html>"
    b = "<html><title>Parked</title>domain for sale</html>"
    assert validate._ratio(a, b) < validate.DIFFERENT_THRESHOLD


def test_dynamic_tokens_do_not_reduce_similarity():
    """A nonce must not make two requests to the same server look different."""
    a = "<html>token=deadbeef12345678 ts=2026-01-01T00:00:00Z content</html>"
    b = "<html>token=cafebabe87654321 ts=2026-02-02T11:11:11Z content</html>"
    assert validate._ratio(a, b) > 0.85


def test_similarity_uses_the_retained_baseline_body():
    context = make_context()
    response = make_response()
    assert validate.similarity_to_baseline(response, context) > 0.99


def test_header_fingerprint_compares_against_the_context_field(monkeypatch):
    context = make_context()
    response = make_response()
    context.baseline_hfp = response.header_fingerprint()
    monkeypatch.setattr(validate.probe, "probe_vhost",
                        lambda *a, **k: response)
    monkeypatch.setattr(validate, "_is_catch_all", lambda *a, **k: False)
    found = validate.vhost_behaviour(Candidate(ip="203.0.113.9"), context)
    assert any(item.kind is EvidenceKind.HEADER_FINGERPRINT_MATCH
               for item in found)


def test_vhost_probe_prefers_https_and_records_the_scheme(monkeypatch):
    context = make_context()
    schemes = []

    def fake_probe(ip, vhost, scheme="http", timeout=8.0):
        schemes.append(scheme)
        if scheme == "https":
            return make_response()
        raise AssertionError("HTTP fallback should not run when HTTPS works")

    monkeypatch.setattr(validate.probe, "probe_vhost", fake_probe)
    monkeypatch.setattr(validate, "_is_catch_all", lambda *a, **k: False)

    candidate = Candidate(ip="203.0.113.9")
    validate.vhost_behaviour(candidate, context)

    assert schemes == ["https"]
    assert candidate.scheme == "https"


def test_vhost_probe_falls_back_to_http_on_tls_failure(monkeypatch):
    context = make_context()

    def fake_probe(ip, vhost, scheme="http", timeout=8.0):
        if scheme == "https":
            return probe.Response(url="https://x/", error="SSLError")
        return make_response()

    monkeypatch.setattr(validate.probe, "probe_vhost", fake_probe)
    monkeypatch.setattr(validate, "_is_catch_all", lambda *a, **k: False)

    candidate = Candidate(ip="203.0.113.9")
    validate.vhost_behaviour(candidate, context)

    assert candidate.scheme == "http"
    assert candidate.status_code == 200


def test_favicon_reuses_the_vhost_scheme_without_a_second_probe(monkeypatch):
    context = make_context()
    context.baseline_favicon = hashlib.sha256(b"icon").hexdigest()[:16]
    candidate = Candidate(ip="203.0.113.9", scheme="https")
    captured = {}

    def fake_fetch(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return probe.Response(url=url, status=200, content=b"icon")

    monkeypatch.setattr(validate.probe, "fetch", fake_fetch)
    monkeypatch.setattr(validate.probe, "probe_vhost",
                        lambda *a, **k: pytest.fail("unexpected vhost probe"))

    assert validate.favicon(candidate, context) is not None
    assert captured["url"].startswith("https://")
    assert captured["connect_ip"] == "203.0.113.9"


def test_etag_match_is_recorded(monkeypatch):
    context = make_context()
    context.baseline_headers = {"etag": '"v1"'}
    response = make_response(headers={"etag": '"v1"', "Server": "nginx"})
    monkeypatch.setattr(validate.probe, "probe_vhost", lambda *a, **k: response)
    monkeypatch.setattr(validate, "_is_catch_all", lambda *a, **k: False)

    found = validate.vhost_behaviour(Candidate(ip="203.0.113.9"), context)
    assert any(item.kind is EvidenceKind.ETAG_MATCH for item in found)


def test_redirect_chain_match_is_recorded(monkeypatch):
    context = make_context()
    context.baseline_headers = {"location": "https://example.com/login"}
    response = make_response(
        status=301, body="",
        headers={"location": "https://example.com/login", "Server": "nginx"})
    monkeypatch.setattr(validate.probe, "probe_vhost", lambda *a, **k: response)
    monkeypatch.setattr(validate, "_is_catch_all", lambda *a, **k: False)

    found = validate.vhost_behaviour(Candidate(ip="203.0.113.9"), context)
    assert any(item.kind is EvidenceKind.REDIRECT_CHAIN_MATCH for item in found)


def test_parking_page_is_disqualifying(monkeypatch):
    context = make_context()
    response = make_response(
        body="<html><title>example.com</title>This domain is for sale</html>")
    monkeypatch.setattr(validate.probe, "probe_vhost", lambda *a, **k: response)
    monkeypatch.setattr(validate, "_is_catch_all", lambda *a, **k: False)

    found = validate.vhost_behaviour(Candidate(ip="203.0.113.9"), context)
    kinds = [item.kind for item in found]
    assert EvidenceKind.GENERIC_PARKING_PAGE in kinds
    assert EvidenceKind.VHOST_IDENTICAL not in kinds


def test_vhost_waf_detection_marks_the_candidate(monkeypatch):
    context = make_context()
    response = make_response(headers={"Server": "cloudflare", "cf-ray": "abc"})
    monkeypatch.setattr(validate.probe, "probe_vhost", lambda *a, **k: response)
    monkeypatch.setattr(validate, "_is_catch_all", lambda *a, **k: False)

    candidate = Candidate(ip="203.0.113.9")
    found = validate.vhost_behaviour(candidate, context)

    assert candidate.is_waf is True
    assert candidate.waf_name == "cloudflare"
    assert any(item.kind is EvidenceKind.BEHIND_WAF for item in found)


def test_connect_url_brackets_ipv6_and_preserves_query():
    from urllib.parse import urlparse

    url = probe._connect_url(
        urlparse("https://example.com/path?q=1"), "2606:4700::1111")
    assert url == "https://[2606:4700::1111]:443/path?q=1"


def test_asn_enrichment_attaches_provider_and_shared_hosting(monkeypatch):
    monkeypatch.setattr(pipeline.probe, "asn_lookup",
                        lambda *a, **k: {"asn": "AS16509",
                                         "prefix": "3.0.0.0/8"})
    candidate = Candidate(ip="203.0.113.9")

    pipeline._enrich_asn(candidate, pipeline.Options())

    assert candidate.asn == "AS16509"
    assert candidate.as_org == "Amazon Web Services"
    assert candidate.hosting_type == "cloud"
    assert candidate.has(EvidenceKind.SHARED_HOSTING)


def test_certificate_identical_default_page_is_demoted_to_edge():
    context = make_context()
    context.baseline_cert_sha256 = "cert-sha"
    candidate = Candidate(ip="203.0.113.9")
    candidate.add(Evidence(kind=EvidenceKind.TLS_EXACT_SAN, source="tls",
                           details={"sha256": "cert-sha"}))
    candidate.add(Evidence(kind=EvidenceKind.DEFAULT_PAGE, source="vhost"))
    pipeline._demote_cdn_edge(candidate, context)
    assert candidate.is_cdn is True


def test_certificate_demotion_requires_a_baseline_body():
    context = make_context()
    context.baseline_cert_sha256 = "cert-sha"
    delattr(context, "_baseline_body")
    candidate = Candidate(ip="203.0.113.9")
    candidate.add(Evidence(kind=EvidenceKind.TLS_EXACT_SAN, source="tls",
                           details={"sha256": "cert-sha"}))
    candidate.add(Evidence(kind=EvidenceKind.DEFAULT_PAGE, source="vhost"))
    pipeline._demote_cdn_edge(candidate, context)
    assert candidate.is_cdn is not True


def test_priority_prefers_the_current_dns_record():
    current = Candidate(ip="192.0.43.8")
    current.discovered_by = ["discovery: dns: current A record"]
    passive = Candidate(ip="192.0.46.72")
    passive.discovered_by = ["discovery: rapiddns: A for example.com"]
    ordered = pipeline._prioritise([passive, current])
    assert ordered[0] is current


def test_challenge_page_is_detected():
    response = probe.Response(
        status=403,
        headers={"Server": "cloudflare"},
        body="<html>Just a moment... checking your browser</html>",
    )
    assert validate._is_challenge(response)


def test_ordinary_403_is_not_a_challenge_page():
    response = probe.Response(status=403, headers={"Server": "nginx"},
                              body="<html>Forbidden</html>")
    assert not validate._is_challenge(response)


# ── classification via pipeline ─────────────────────────────────────────────


def test_pipeline_marks_cdn_addresses_and_skips_probing(monkeypatch):
    """An edge node must not be probed: it answers for thousands of sites."""
    context = make_context()

    monkeypatch.setattr(pipeline.probe, "baseline",
                        lambda *a, **k: make_response())
    # Discovery is faked to return a known Cloudflare address.
    monkeypatch.setattr(pipeline.discovery, "discover",
                        lambda *a, **k: {"104.16.1.1": ["dns: current A record"]})

    probed: list[str] = []
    monkeypatch.setattr(pipeline.validate, "validate",
                        lambda cand, ctx, **k: probed.append(cand.ip) or cand)

    pipeline.run(context, pipeline.Options(favicon=False))

    candidate = context.candidates["104.16.1.1"]
    assert candidate.is_cdn is True
    assert probed == [], "a CDN address must not be probed"


def test_pipeline_validates_a_non_cdn_address(monkeypatch):
    context = make_context()
    monkeypatch.setattr(pipeline.probe, "baseline",
                        lambda *a, **k: make_response())
    monkeypatch.setattr(pipeline.discovery, "discover",
                        lambda *a, **k: {"203.0.113.9": ["ct: x"]})

    probed: list[str] = []
    monkeypatch.setattr(pipeline.validate, "validate",
                        lambda cand, ctx, **k: probed.append(cand.ip) or cand)

    pipeline.run(context, pipeline.Options(favicon=False))
    assert probed == ["203.0.113.9"]


def test_failed_baseline_becomes_a_warning_not_a_crash(monkeypatch):
    context = ScanContext(target="example.com")
    monkeypatch.setattr(pipeline.probe, "baseline",
                        lambda *a, **k: probe.Response(error="boom"))
    monkeypatch.setattr(pipeline.discovery, "discover", lambda *a, **k: {})

    pipeline.run(context, pipeline.Options(favicon=False))
    assert any("baseline" in warning for warning in context.warnings)


def test_pipeline_reports_hints_source_count_and_passes_hints(monkeypatch):
    """The progress line and the discover() call must agree about hints."""
    context = make_context()
    monkeypatch.setattr(pipeline.probe, "baseline",
                        lambda *a, **k: make_response())

    calls: list[dict] = []

    def fake_discover(domain, **kwargs):
        calls.append(kwargs)
        return {}

    monkeypatch.setattr(pipeline.discovery, "discover", fake_discover)

    emitted: list[tuple[str, str]] = []
    options = pipeline.Options(
        extended=True,
        use_hints=True,
        favicon=False,
        progress=lambda stage, msg: emitted.append((stage, msg)),
    )

    pipeline.run(context, options)

    planned = (
        len(pipeline.discovery.DEFAULT_SOURCES)
        + len(pipeline.discovery.extended_sources(
            context.baseline_headers,
            body=getattr(context, "_baseline_body", ""),
        ))
        + 1
    )
    discovery_messages = [msg for stage, msg in emitted if stage == "discovery"]
    assert any(f"{planned} sources" in msg for msg in discovery_messages)
    assert calls
    assert calls[0]["subdomains"] == list(pipeline.discovery.COMMON_HINTS)

    emitted_no_hints: list[tuple[str, str]] = []
    pipeline.run(make_context(), pipeline.Options(
        extended=True,
        favicon=False,
        progress=lambda stage, msg: emitted_no_hints.append((stage, msg)),
    ))
    no_hints_messages = [msg for stage, msg in emitted_no_hints
                         if stage == "discovery"]
    assert any(f"{planned - 1} sources" in msg for msg in no_hints_messages)


# ── reporting ───────────────────────────────────────────────────────────────


def _scanned_context() -> ScanContext:
    context = make_context()
    good = context.candidate("203.0.113.9")
    good.add(Evidence(kind=EvidenceKind.TLS_EXACT_SAN, source="tls",
                      confidence=1.0))
    verdicts = __import__("origintrace.evidence", fromlist=["score_all"])
    context.verdicts = verdicts.score_all(list(context.candidates.values()))
    return context


def test_console_shows_the_verdict_and_ip():
    text = report.console(_scanned_context())
    assert "203.0.113.9" in text
    assert "ORIGIN" in text
    assert "confidence" in text


def test_console_says_so_when_nothing_was_found():
    context = make_context()
    text = report.console(context)
    assert "not identified" in text


def test_json_report_is_valid_and_complete():
    payload = json.loads(report.as_json(_scanned_context()))
    assert payload["target"] == "example.com"
    assert payload["verdicts"]
    assert payload["verdicts"][0]["origin_type"] == "EXPOSED_ORIGIN"


def test_markdown_report_has_a_verdict_section():
    text = report.as_markdown(_scanned_context())
    assert "# Origin report" in text
    assert "## Verdict" in text
    assert "| + tls_exact_san | 0.92 |" in text


def test_save_writes_both_artefacts(tmp_path):
    written = report.save(_scanned_context(), tmp_path)
    assert (tmp_path / "origintrace_example.com.json").is_file()
    assert (tmp_path / "origintrace_example.com.md").is_file()
    assert written["json"].endswith(".json")


def test_save_keeps_report_names_inside_the_target_directory(tmp_path):
    written = report.save(_scanned_context(), tmp_path, stem="../../escape")
    json_path = Path(written["json"])
    assert json_path.parent == tmp_path
    assert json_path.name == "escape.json"


# ── CLI surface ─────────────────────────────────────────────────────────────


def test_cli_parser_exposes_the_documented_flags():
    from origintrace import cli
    parser = cli.build_parser()
    options = parser.parse_args(["example.com", "--json", "--hints",
                                 "--no-tls", "--probe-rules"])
    assert options.target == "example.com"
    assert options.json is True
    assert options.hints is True
    assert options.no_tls is True
    assert options.probe_rules is True


def test_cli_requires_a_target():
    from origintrace import cli
    parser = cli.build_parser()
    assert parser.parse_args([]).target is None


def test_cli_lists_sources_without_a_target(capsys):
    from origintrace import cli
    assert cli.main(["--list-sources"]) == 0
    output = capsys.readouterr().out
    assert "securitytrails" in output
    assert "keyless" in output


def test_all_does_not_enable_the_active_jarm_probe(monkeypatch):
    from origintrace import cli

    captured = {}
    monkeypatch.setattr(cli.pipeline, "run",
                        lambda context, options: captured.update(options=options))
    monkeypatch.setattr(cli.report, "console", lambda *a, **k: "")

    assert cli.main(["example.com", "--all"]) == 1
    options = captured["options"]
    assert options.extended is True
    assert options.use_hints is True
    assert options.jarm is False


def test_rule_detection_honours_the_timeout(monkeypatch):
    from origintrace import cli

    captured = {}
    monkeypatch.setattr(cli.rules, "load_rules", lambda: [object()])
    monkeypatch.setattr(cli.rules, "detect", lambda *a, **k: [])
    monkeypatch.setattr(probe, "baseline",
                        lambda *a, **k: captured.update(timeout=k.get("timeout"))
                        or make_response())

    cli._apply_rules(ScanContext(target="example.com"), allow_probes=False,
                     timeout=3.5)
    assert captured["timeout"] == 3.5


def test_no_asn_disables_enrichment(monkeypatch):
    from origintrace import cli

    captured = {}
    monkeypatch.setattr(cli.pipeline, "run",
                        lambda context, options: captured.update(options=options))
    monkeypatch.setattr(cli.report, "console", lambda *a, **k: "")

    assert cli.main(["example.com", "--no-asn"]) == 1
    assert captured["options"].asn is False


def test_banner_uses_the_package_version():
    from origintrace import __version__, cli
    assert cli.BANNER.startswith(f"origintrace {__version__}")

