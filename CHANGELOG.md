# Changelog

All notable changes to origintrace are documented here.

## [1.3.0] - 2026-12-01

### Added

- Custom target URLs and ports: `origintrace https://example.com:8443` and
  `origintrace example.com:8443` now drive the baseline, vhost probes, canary,
  favicon, certificate, TLS-stack, JARM, path corroboration, and tool-output
  URLs on the selected scheme and port.
- Explicit HTTP targets (`http://example.com`, `example.com:80`) and bracketed
  IPv6 targets with non-default ports.
- Candidate and report metadata now records the validated scheme and port.
- 19 new offline tests (229 total).

### Changed

- HTTPS remains the default for bare hostnames; default 443/80 ports are
  omitted from report targets while non-default ports are preserved in state
  keys and output.
- Certificate SAN expansion uses the target port when `--extended` is enabled.

### Fixed

- SNI is derived from the URL hostname instead of the Host header, so a Host
  header carrying a non-default port cannot break the TLS handshake.

## [1.2.0] - 2026-11-30

### Added

- Passive/OPSEC mode (`--passive` / `--no-probe`): no baseline, candidate, TLS,
  favicon, or rule traffic; target-facing sources are skipped explicitly.
- Network policy shared by every HTTP client: proxy, jitter, rate limit, response
  cache, source timeout, and user agent; raw TLS/JARM checks are skipped under a
  proxy with warnings.
- `--deep` path corroboration, favicon MurmurHash3 matching, header-order
  matching, and certificate SAN pivot evidence.
- Machine-readable outputs: `--jsonl`, `--csv`, `--html`, `--httpx`, `--nuclei`,
  `--why-not`, `--quiet`, and `--fail-on`.
- Automation: `-l/--list`, `--state`, `--resume`, `--watch`, `--diff`,
  `--webhook`, and `--webhook-on-change` with atomic JSON state.
- Four new passive sources: AnubisDB, Common Crawl, Mnemonic, and Netlas (keyed);
  35 sources total, 30 keyless.
- Provider-aware CDN detection from CNAME suffixes, refreshable supplemental
  ranges via `--update-datasets` and `ORIGINTRACE_CDN_DATASET`.
- `--fast` budgets, `--jarm-timeout`, adaptive source workers, and cached DNS /
  HTTP answers.
- Explicit plugin system: decorated Python sources, `ORIGINTRACE_PLUGINS`, the
  `origintrace.sources` entry-point group, and declarative YAML feeds.
- `Dockerfile`, `.dockerignore`, composite `action.yml`, and a GHCR multi-arch
  publish workflow.
- `docs/PLUGINS.md`; 14 new offline tests (210 total).

### Changed

- CDN range loading merges bundled and supplemental data and deduplicates
  entries; the current bundled dataset reports 3,132 networks.
- Validation, rule checks, discovery, and favicon fetches all use `runtime`
  policy instead of ad-hoc timeouts and clients.
- JARM probes are bounded by both the main timeout and `--jarm-timeout`.
- Batch JSON mode now still honours `--save` and `--why-not`.
- Dataset updates inherit proxy settings from the command line.

### Fixed

- Webhook/state snapshots no longer recurse through the previous record.
- `why_not` no longer calls an `UNCERTAIN` candidate an identified origin.
- Mnemonic A/AAAA records are no longer discarded as non-hostnames.
- YAML sources support the documented `sources` list, `value_path`, and custom
  `detail` text.

## [1.1.0] - 2026-11-29

### Added

- Passive-DNS and certificate-index sources: Cert Spotter, urlscan.io,
  HackerTarget, RapidDNS, subdomain.center, ThreatMiner, SecurityTrails,
  VirusTotal, Shodan DNS, and AlienVault OTX.
- DNS leak sources: AAAA, nameservers, SOA, CNAME chain, SRV, TXT addresses, and
  IP literals already present in the baseline HTML or response headers.
- Optional keyed-source support through `origintrace.credentials`; keys are read
  from the environment and hidden from reports and `repr()`.
- `--list-sources`, `--max-hosts`, and `--workers` CLI flags.
- ASN and shared-hosting enrichment through Team Cymru DNS, with `--no-asn` to
  disable the third-party lookup.
- WAF-marker detection during vhost validation, including `BEHIND_WAF` evidence.
- HTTPS-first vhost probing with HTTP fallback, plus ETag, redirect-chain, reused
  certificate, and parking-page evidence.
- Concurrent source collection and candidate validation, plus a bounded DNS
  resolution stage, so large passive indexes cannot make a scan appear hung.
- `TLS_STACK_MATCH` as a distinct, lower-weight signal from a real JARM match.
- Certificate-reuse demotion for CDN edges that are missing from the static range
  dataset but present the baseline certificate while serving a default page.
- Troubleshooting guide covering DNS failures, deliberate proxy isolation,
  CDN classification, no-origin verdicts, untrusted certificate reading, and
  supported Python versions.
- GitHub Actions CI for Python 3.9 through 3.13 and wheel packaging.
- Contributor guide, code of conduct, security policy, issue forms, pull request
  template, Dependabot configuration, and a community launch kit.
- README quick-start verification and contributor call-to-action.

### Changed

- Candidate classification now happens before the candidate cap, and candidates
  are prioritised by current DNS, independent provenance, and non-CDN status.
- README, architecture notes, evidence model, and dataset counts updated.
- Moved the authorised-use notice from `LICENSE` to `NOTICE` so the repository
  license is detected as MIT while the notice remains part of the project.
- Expanded repository metadata and contributor entry points.
- Corrected the README source count and documented that `--all` does not enable
  JARM.
- Modernised package license metadata and included `NOTICE` in distributions.
- CI uses Ubuntu 22.04 for the Python 3.9 job and current action majors.

### Fixed

- Baseline body similarity now reads the retained body from the context instead
  of an empty stats entry.
- Header-fingerprint evidence now compares against the stored string fingerprint.
- Validation honours `--timeout` for certificate, vhost, canary, and favicon
  checks.
- Unknown CDN ranges can no longer turn a certificate-identical default page into
  an origin claim.
- The discovery progress line now counts the optional subdomain-hint source when
  hints are enabled.
- Evidence JSON now reports the declared weight and contribution instead of zero.
- Rule probes are no longer confirmed when the soft-404 baseline is unavailable.
- Passive-source suffix matching now requires a DNS label boundary, and relative
  SecurityTrails subdomains are expanded to FQDNs. InternetDB and certificate
  transparency now use the same normaliser, fixing a runtime error in both.
- urlscan now receives its optional API key when configured.
- Candidate JARM probes send the target SNI while connecting to the candidate IP.
- IPv6 vhost probes use a bracketed URL and preserve the target query string.
- Legacy TLS probes set both the minimum and maximum protocol version.
- Markdown reports show per-signal contributions, and saved report names cannot
  escape the selected directory.

## [1.0.0] - 2026-10-31

### Added

- Evidence-first origin discovery with weighted, inspectable signals.
- Up to 15 passive sources plus active validation and a non-routable target
  guard.
- CDN, WAF, and hosting-ASN datasets shipped inside the package.
- JARM-style TLS fingerprinting and TLS stack comparison.
- YAML rule library, JSON and Markdown reports, and an offline test suite.
