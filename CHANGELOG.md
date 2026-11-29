# Changelog

All notable changes to origintrace are documented here.

## [Unreleased]

### Added

- GitHub Actions CI for Python 3.9 through 3.13 and wheel packaging.
- Contributor guide, code of conduct, security policy, issue forms, pull request
  template, Dependabot configuration, and a community launch kit.
- README quick-start verification and contributor call-to-action.

### Changed

- Moved the authorised-use notice from `LICENSE` to `NOTICE` so the repository
  license is detected as MIT while the notice remains part of the project.
- Expanded repository metadata and contributor entry points.
- Corrected the README source count and documented that `--all` does not enable
  JARM.
- Modernised package license metadata and included `NOTICE` in distributions.
- CI uses Ubuntu 22.04 for the Python 3.9 job and current action majors.

### Fixed

- The discovery progress line now counts the optional subdomain-hint source when
  hints are enabled.

## [1.0.0] - 2026-10-31

### Added

- Evidence-first origin discovery with weighted, inspectable signals.
- Up to 15 passive sources plus active validation and a non-routable target
  guard.
- CDN, WAF, and hosting-ASN datasets shipped inside the package.
- JARM-style TLS fingerprinting and TLS stack comparison.
- YAML rule library, JSON and Markdown reports, and an offline test suite.
