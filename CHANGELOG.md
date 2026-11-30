# Changelog

All notable changes to origintrace are documented here.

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
