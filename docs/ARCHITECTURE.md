# Architecture

Five stages, one direction of data flow. Each stage is independently testable and
the pipeline holds no hidden state.

```
                 ScanContext
                      │
   ┌──────────────────┼──────────────────┐
   │                  │                  │
baseline ──> discovery ──> classification ──> validation ──> scoring
   │                  │                  │
   └─ probe.baseline  └─ discover.*      └─ intel.*
                                          └─ validate.*
```

## Stage 1 — baseline

`pipeline._baseline()` fetches the public page and stores:

| Field | Used by | Why |
|---|---|---|
| `baseline_title` | validation | title equality is a cheap corroboration |
| `baseline_body_hash` | validation | detects "identical" without keeping the body twice |
| `_baseline_body` (attribute) | validation | similarity needs the text |
| `baseline_favicon` / `baseline_favicon_mmh3` | validation | exact and Shodan-compatible favicon pivots |
| `baseline_hfp` | validation | header shape, volatile values stripped |
| `baseline_header_order` | validation | header sequence as weak stack corroboration |
| `baseline_paths` | validation | up to two secondary pages for `--deep` |
| `cdn_provider` | classification | provider named by the target CNAME chain |
| `baseline_cert_sha256` | validation | recognises an undisclosed CDN edge by certificate reuse |

A failed baseline is **not** fatal. It becomes a warning and the run continues
with weaker signals; reporting nothing would hide a real origin behind a flaky
TLS handshake.

> The raw body lives in an attribute rather than `stats` on purpose: `stats` is
> serialised into the JSON report, and dumping a 250 KB page into it would make
> every report useless.

## Stage 2 — discovery (passive only)

The five default sources send no packets to the target. Extended sources are
plain callables returning
`(ip, detail)` pairs:

| Source | What it asks | Failure behaviour |
|---|---|---|
| `dns`, `aaaa` | current address records | empty list |
| `mx` | mail exchangers, which usually bypass the CDN | empty list |
| `ct` | crt.sh for hostnames under the target | empty list |
| `internetdb` | Shodan InternetDB for *sibling* hostnames on the same IPs | empty list |
| extended DNS | SPF, DMARC, TXT, NS, SOA, CNAME, SRV, and header/HTML literals | empty list |
| passive indexes | Cert Spotter, urlscan, HackerTarget, RapidDNS, subdomain.center, ThreatMiner, Wayback, AnubisDB, Common Crawl, Mnemonic | empty list |
| keyed indexes | SecurityTrails, VirusTotal, Shodan DNS, OTX, Netlas | skipped when no key |
| target-facing | robots.txt, sitemap.xml, and certificate SAN expansion | empty list; skipped entirely in `--passive` |

Sources run concurrently, fail independently, and are bounded by
`max_hostnames`; one dead API adds a warning and the scan continues. That is
tested explicitly (`test_pipeline.py`).

`httpx.Client(trust_env=False)` is mandatory here — an operator behind a
corporate proxy would otherwise receive the proxy's answer for every host and
report the proxy's IP as an origin.

## Stage 3 — classification

`intel.cdn_owner()` against 3,132 CIDR ranges, with the CNAME chain checked
for a known provider suffix when the address is not in the file. The result is stamped on the
candidate and **edge nodes are never probed**: a CDN answers for thousands of
sites, so a content match there is meaningless and the request is wasted. This is
the single biggest runtime saving on a CDN-protected target.

## Stage 4 — validation

Per candidate, in this order (cheap context first, then short-circuiting checks):

1. **ASN / hosting context** — `probe.asn_lookup()` queries Team Cymru's public
   DNS service for the announcing ASN. Known cloud and hosting ASNs add
   `SHARED_HOSTING` evidence, with higher confidence for multi-tenant hosting
   than for cloud ranges. `--no-asn` disables the lookup.
2. **Certificate identity** — `probe.certificate()` reads the SAN list. TLS
   verification is off (`CERT_NONE`) because origin servers commonly present
   expired or self-signed certificates; the *contents* are still authoritative
   about which names the server serves. This is documented at the call site, not
   hidden.
3. **Vhost behaviour** — `probe.probe_vhost()` connects to the IP while sending
   `Host: target` and SNI for the target. Three outcomes:
   * challenge page → `CHALLENGE_PAGE`, stop (we never reached the site)
   * catch-all → `CATCH_ALL_VHOST`, stop (similarity is meaningless)
   * otherwise → similarity, title, header and WAF-marker comparisons
4. **Catch-all canary** — ask the same IP for `origintrace-canary.invalid`. If it
   answers with the same content, the server serves everything.
5. **Favicon** — one extra request, skipped when the candidate is already
   disqualified. The MurmurHash3 value is also recorded for comparison.
6. **Header order** — the declared header sequence is compared with the
   baseline. It is a cheap corroborator, not an identity proof.
7. **Deep path corroboration** — with `--deep`, the candidate must serve the
   same hashed content on up to two secondary paths that were fetched from the
   public site.
8. **Certificate SAN pivot** — a certificate that names sibling hosts but not
   the exact target is recorded as `CERT_SAN_PIVOT`, never as an exact match.

Candidates are validated concurrently (`--workers`, default 6) and every network
check honours `--timeout`. A certificate-identical default page is demoted to an
edge node, which catches CDN prefixes missing from the static range file without
letting a baseline failure turn a real origin into a CDN edge.

### Why the catch-all check exists

This is the most common false positive in origin tooling. A shared host or a
misconfigured nginx default server returns the same page for *every* Host
header. Without the canary, such a server scores `VHOST_IDENTICAL` for any domain
you point at it.

## Stage 5 — scoring

`evidence.score_all()` sorts descending. The model is described in
[`EVIDENCE-MODEL.md`](EVIDENCE-MODEL.md).

## Rule engine (optional)

Two separate risk profiles, deliberately separated:

* **`detection`** inspects the baseline response — headers, cookies, body
  markers. Read-only, always safe, evaluates when `--rules` is passed.
* **`probes`** sends the rule's paths. Some are attack-shaped (an SSRF parameter,
  an auth-bypass header). Off unless `--probe-rules` is passed, because firing
  them blindly gets researchers banned.

A probe hit is only `confirmed` when the status matched **and** a soft-404 guard
saw different content for a random path — otherwise every SPA router's `200 OK`
becomes a finding.

## Runtime policy

`runtime.py` owns one process-wide policy shared by every HTTP source, probe,
rule check, and plugin: passive mode, proxy, jitter, rate limit, cache TTL,
source timeout, and user agent. Helpers use `runtime.using(...)` for temporary
overrides and `runtime.wait()` before outbound work, including raw TLS and DNS.
Raw TLS sockets cannot use an HTTP proxy, so certificate, TLSFP, and JARM checks
are skipped under `--proxy` with a warning instead of silently bypassing it.
`--passive` also skips raw TLS and all target-facing sources.

## Error handling philosophy

| Situation | Behaviour | Rationale |
|---|---|---|
| Baseline fails | warn, continue | weaker signals still work |
| One discovery source fails | warn, continue | sources are independent |
| TLS handshake fails | emit nothing for that kind | absence of a certificate is normal |
| Candidate unreachable | `UNREACHABLE` evidence → `REJECTED` | recorded, not silently dropped |
| Malformed rule file | skip that rule, log | one bad YAML must not stop the scan |
| Dataset missing/malformed | log, feature degrades | offline use must not crash |
| Proxy configured | skip raw TLS/JARM, warn | raw sockets would leak outside the proxy |
| Passive mode | skip target-facing work, warn | a read-only mode must not imply target traffic |

Nothing is swallowed silently: every degraded path produces either a warning on
the context (visible in the report) or a named evidence kind.

## Testing strategy

All 229 tests run offline. The network layer is replaced at the module boundary:

```python
monkeypatch.setattr(pipeline.probe, "baseline", lambda *a, **k: fake_response)
monkeypatch.setattr(pipeline.discovery, "discover", lambda *a, **k: {"203.0.113.9": [...]})
```

This means CI proves the *decision logic* rather than internet reachability. The
scoring weights are pinned by tests, so an accidental change to the model fails
the build.

## Extension points

| Want to add | Where | Contract |
|---|---|---|
| A discovery source | `discover.py` | return `(ip, detail)` pairs; empty on failure |
| A plugin source | `plugins.py` | `plugin_source` decorator or YAML feed; see `PLUGINS.md` |
| A new signal | `models.EvidenceKind` + `evidence.WEIGHTS` + a module that emits it | add to `EVIDENCE-MODEL.md` too |
| A detection rule | `rules/<category>/*.yaml` | `name`, `detection`, optional `probes` |
| A report format | `report.py` | return `str` from a `ScanContext` |
| State/diff behaviour | `automation.py` | JSON-safe snapshots, non-fatal webhooks |
