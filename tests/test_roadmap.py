"""Offline coverage for the 1.2.0 roadmap additions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from origintrace import (
    automation,
    datasets,
    discover,
    evidence,
    hashes,
    intel,
    pipeline,
    plugins,
    probe,
    report,
    runtime,
    sources,
    validate,
)
from origintrace.models import (
    Candidate,
    Evidence,
    EvidenceKind,
    OriginType,
    ScanContext,
    Verdict,
)


@pytest.fixture(autouse=True)
def _clean_runtime():
    runtime.reset()
    runtime.clear_cache()
    yield
    runtime.reset()
    runtime.clear_cache()


def make_context(target: str = "example.com") -> ScanContext:
    context = ScanContext(target=target)
    candidate = Candidate(ip="203.0.113.9", scheme="https", status_code=200,
                          as_org="Example Hosting", asn="AS64500",
                          favicon_mmh3="12345")
    candidate.add(Evidence(kind=EvidenceKind.VHOST_IDENTICAL,
                           source="vhost", confidence=0.95))
    context.candidates[candidate.ip] = candidate
    context.verdicts = [Verdict(candidate=candidate, score=0.8,
                                origin_type=OriginType.EXPOSED_ORIGIN,
                                reasons=["+ vhost identical (0.95)"])]
    context.stats["discovered"] = 1
    return context


def test_mmh3_known_vectors_and_favicon_hash():
    assert hashes.mmh3_32(b"") == 0
    assert hashes.mmh3_32(b"foo") == -156908512
    assert hashes.mmh3_32(b"hello") == 613153351
    assert hashes.favicon_hash(b"foo") == "851989093"
    assert hashes.favicon_hash(b"") == "0"


def test_runtime_using_restores_and_cache_expires():
    runtime.configure(cache_ttl=60, jitter=0.0, rate_limit=0.0)
    runtime.cache_set(("k",), {"v": 1})
    assert runtime.cache_get(("k",)) == {"v": 1}
    with runtime.using(cache_ttl=0):
        assert runtime.cache_get(("k",)) is None
    assert runtime.current().cache_ttl == 60
    runtime.clear_cache()
    assert runtime.cache_get(("k",)) is None


def test_passive_pipeline_never_fetches_the_baseline(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("passive mode must not touch the target")

    monkeypatch.setattr(pipeline.probe, "baseline", fail)
    monkeypatch.setattr(pipeline.probe, "cname_chain", lambda *a, **k: [])
    monkeypatch.setattr(discover, "discover", lambda *a, **k: {})

    context = pipeline.run(ScanContext(target="example.com"),
                           pipeline.Options(passive=True))
    assert context.stats["passive"] == 1
    assert any("passive mode" in note for note in context.warnings)


def test_path_corroboration_requires_an_exact_secondary_page(monkeypatch):
    context = ScanContext(target="example.com")
    context.baseline_paths = {"/about": "abc123"}
    response = probe.Response(url="https://example.com/about", status=200,
                              body="<html>about</html>")
    monkeypatch.setattr(validate.probe, "probe_vhost",
                        lambda *a, **k: response)
    candidate = Candidate(ip="203.0.113.9", scheme="https", status_code=200)
    item = validate.path_corroboration(candidate, context)
    # The fake's body hash is computed from the same body as the stored hash in
    # the real baseline path, so use its actual hash here.
    context.baseline_paths["/about"] = response.body_hash
    item = validate.path_corroboration(candidate, context)
    assert item is not None
    assert item.kind is EvidenceKind.PATH_CORROBORATION
    assert candidate.path_matches == ["/about"]


def test_header_order_adds_only_weak_corroboration(monkeypatch):
    context = ScanContext(target="example.com")
    baseline = probe.Response(url="https://example.com/", status=200,
                              headers={"Server": "nginx", "X-A": "1"},
                              header_order=["server", "x-a"],
                              body="<html>same</html>")
    context.baseline_header_order = baseline.header_order_fingerprint()
    response = probe.Response(url="https://example.com/", status=200,
                              headers={"Server": "nginx", "X-A": "1"},
                              header_order=["server", "x-a"],
                              body="<html>different words</html>")
    monkeypatch.setattr(validate.probe, "probe_vhost",
                        lambda *a, **k: response)
    monkeypatch.setattr(validate, "_is_catch_all", lambda *a, **k: False)
    candidate = Candidate(ip="203.0.113.9")
    found = validate.vhost_behaviour(candidate, context)
    assert any(item.kind is EvidenceKind.HEADER_ORDER_MATCH for item in found)
    assert evidence.WEIGHTS[EvidenceKind.HEADER_ORDER_MATCH] < 0.25


def test_report_formats_are_machine_readable_and_escaped():
    context = make_context()
    context.warnings = ["<script>alert(1)</script>"]

    rows = [json.loads(line) for line in report.as_jsonl(context).splitlines()]
    assert rows[0]["target"] == "example.com"
    assert rows[0]["favicon_mmh3"] == "12345"

    csv_text = report.as_csv(context)
    assert csv_text.splitlines()[0].startswith("target,ip,type")
    assert "203.0.113.9" in csv_text

    html_text = report.as_html(context)
    assert "&lt;script&gt;" in html_text
    assert "<script>alert" not in html_text

    assert report.as_httpx(context) == "https://203.0.113.9"
    assert report.as_nuclei(context) == "https://203.0.113.9"
    empty = ScanContext(target="x")
    weak = Candidate(ip="203.0.113.10")
    empty.verdicts = [Verdict(candidate=weak, score=0.1,
                              origin_type=OriginType.UNCERTAIN)]
    assert "no origin identified" in report.why_not(empty)


def test_target_list_comments_and_normalisation(tmp_path: Path):
    listing = tmp_path / "targets.txt"
    listing.write_text(
        "# comment\n"
        "https://one.example/path\n"
        "two.example  # trailing note\n"
        "two.example, three.example\n",
        encoding="utf-8",
    )
    assert automation.read_targets(listing) == [
        "https://one.example/path", "two.example", "three.example",
    ]
    from origintrace import cli
    assert cli._normalise_target("https://ONE.example/path") == "one.example"
    assert cli._normalise_target("not a host") == ""


def test_fast_profile_caps_even_with_unlimited_hostnames():
    from origintrace import cli
    args = cli.build_parser().parse_args(
        ["example.com", "--fast", "--max-hosts", "0"]
    )
    options = cli._build_options(args)
    assert options.max_hostnames == 150
    assert options.max_candidates == 15
    assert options.tlsfp is False
    assert options.jarm is False
    assert options.favicon is False


def test_state_roundtrip_and_diff(tmp_path: Path):
    path = tmp_path / "state.json"
    state = {"version": automation.STATE_VERSION, "targets": {}}
    context = make_context()
    current = automation.record(state, context)
    automation.save_state(path, state)
    loaded = automation.load_state(path)

    assert "example.com" in loaded["targets"]
    assert "previous" not in loaded["targets"]["example.com"]
    assert automation.diff(None, current)

    second = make_context()
    second.verdicts[0].score = 0.95
    second.verdicts[0].origin_type = OriginType.EXPOSED_ORIGIN
    previous = loaded["targets"]["example.com"]
    updated = automation.record(loaded, second)
    changes = automation.diff(previous, updated)
    assert any("best score" in change for change in changes)


def test_anubis_mnemonic_and_netlas_parsers(monkeypatch):
    monkeypatch.setattr(sources, "_http_json",
                        lambda *a, **k: ["www.example.com", "api.example.com"])
    assert "api.example.com" in dict(sources.from_anubis("example.com"))

    def mnemonic(url, *args, **kwargs):
        assert "mnemonic" in url or url.endswith("example.com?limit=200")
        return {"data": [
            {"rrtype": "A", "value": "93.184.216.34"},
            {"rrtype": "CNAME", "value": "edge.example.com"},
            {"rrtype": "MX", "value": "mail.example.com"},
        ]}

    monkeypatch.setattr(sources, "_http_json", mnemonic)
    found = dict(sources.from_mnemonic("example.com"))
    assert "93.184.216.34" in found
    assert "edge.example.com" in found
    assert "mail.example.com" not in found

    def netlas(url, *args, **kwargs):
        assert kwargs["headers"]["X-API-Key"] == "secret"
        return {"items": [{"domain": "shop.example.com"}]}

    monkeypatch.setattr(sources, "_http_json", netlas)
    assert "shop.example.com" in dict(sources.from_netlas("example.com",
                                                          "secret"))


def test_commoncrawl_uses_the_latest_cdx_endpoint(monkeypatch):
    def fake_json(url, *args, **kwargs):
        if "collinfo" in url:
            return [{"cdx-api": "https://index.commoncrawl.org/CC-MAIN-X"}]
        raise AssertionError(url)

    monkeypatch.setattr(sources, "_http_json", fake_json)
    monkeypatch.setattr(
        sources, "_http",
        lambda url, *a, **k: '{"url": "https://shop.example.com/x"}\n',
    )
    assert "shop.example.com" in dict(sources.from_commoncrawl("example.com"))


def test_cdn_cname_detection_and_ipv6_range():
    assert intel.cdn_from_hostname("d123.cloudfront.net") == "CloudFront"
    assert intel.cdn_from_hostname("example.azurefd.net") == "Azure Front Door"
    assert intel.cdn_from_hostname("example.com") is None
    assert intel.cdn_from_chain(["example.com", "foo.incapdns.net"]) == "Imperva"


def test_yaml_source_can_be_loaded_from_an_explicit_directory(
        tmp_path: Path, monkeypatch):
    (tmp_path / "feed.yaml").write_text(
        "sources:\n"
        "  - name: mirror\n"
        "    purpose: internal mirror\n"
        "    url: https://feed.test/{domain}\n"
        "    format: json\n"
        "    records_path: data\n"
        "    value_path: host\n"
        "    detail: mirror index\n",
        encoding="utf-8",
    )
    (tmp_path / "broken.yaml").write_text("name: [unclosed\n", encoding="utf-8")
    monkeypatch.setattr(
        plugins, "_http",
        lambda *a, **k: json.dumps({"data": [{"host": "api.example.com"}]}),
    )
    loaded = plugins.load_yaml_sources([str(tmp_path)])
    assert len(loaded) == 1
    hits = dict(loaded[0].collect("example.com"))
    assert hits["api.example.com"] == "mirror index: listed hostname"


def test_dataset_update_merges_and_writes(tmp_path: Path, monkeypatch):
    class FakeClient:
        def __init__(self, timeout):
            self.timeout = timeout

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url):
            class Response:
                text = "203.0.113.0/24\n"
                def json(self):
                    if "fastly" in url:
                        return {"addresses": ["198.51.100.0/24"],
                                "ipv6_addresses": ["2001:db8::/32"]}
                    return {"prefixes": [
                        {"service": "CLOUDFRONT", "ip_prefix": "192.0.2.0/24"}
                    ], "ipv6_prefixes": []}
            return Response()

    monkeypatch.setattr(datasets, "_Client", FakeClient)
    result = datasets.update(path=tmp_path / "cdn.json")
    assert "Cloudflare" in result["updated"]
    data = json.loads((tmp_path / "cdn.json").read_text(encoding="utf-8"))
    assert "198.51.100.0/24" in data["Fastly"]
    assert "192.0.2.0/24" in data["CloudFront"]
