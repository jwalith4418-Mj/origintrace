# Community launch kit

origintrace is public, MIT-licensed, and looking for contributors, independent
testers, and reproducible field reports. This kit keeps launch messaging accurate
across GitHub, social platforms, forums, and local communities.

Use the canonical links below, adapt the drafts to the audience, and follow each
community's rules. Do not post the same text everywhere without context, and
disclose your affiliation with the project.

The first GitHub announcement is live at
https://github.com/vulnquest58/origintrace/discussions/10.

## Project facts

| Field | Value |
| :--- | :--- |
| Project | origintrace |
| Version | 1.2.0 |
| Language | Python 3.9+ |
| Runtime dependencies | `httpx`, `dnspython`, `PyYAML` |
| License | MIT, with an authorised-use notice in `NOTICE` |
| Repository | https://github.com/vulnquest58/origintrace |
| Release | https://github.com/vulnquest58/origintrace/releases/latest |
| Tests | 210 offline tests |
| Datasets | 3,132 CDN networks, 45 WAF vendors, 66 hosting ASNs |
| Rule library | 25 YAML rules |
| API keys | None required |
| Status | Public source release; no independent security audit; no live test against a target with a genuinely leaked origin |

## Canonical links

| Asset | URL |
| :--- | :--- |
| Repository | https://github.com/vulnquest58/origintrace |
| v1.2.0 release | https://github.com/vulnquest58/origintrace/releases/latest |
| Contributing guide | https://github.com/vulnquest58/origintrace/blob/main/CONTRIBUTING.md |
| Code of conduct | https://github.com/vulnquest58/origintrace/blob/main/CODE_OF_CONDUCT.md |
| Security policy | https://github.com/vulnquest58/origintrace/blob/main/SECURITY.md |
| Discussions | https://github.com/vulnquest58/origintrace/discussions |
| Launch discussion | https://github.com/vulnquest58/origintrace/discussions/10 |
| Welcome issue | https://github.com/vulnquest58/origintrace/issues/3 |
| Good first issues | https://github.com/vulnquest58/origintrace/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22 |
| Help wanted issues | https://github.com/vulnquest58/origintrace/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22 |
| Evidence model | https://github.com/vulnquest58/origintrace/blob/main/docs/EVIDENCE-MODEL.md |
| Architecture | https://github.com/vulnquest58/origintrace/blob/main/docs/ARCHITECTURE.md |

## Canonical copy

### One-liner

origintrace is an evidence-first origin discovery tool: it finds candidate servers
behind a CDN and shows the weighted evidence behind every verdict.

### Short description

origintrace is an open-source Python tool for authorised origin discovery. It
combines passive DNS, certificate transparency, Cert Spotter, urlscan,
HackerTarget, RapidDNS, MX, SPF, DMARC, robots.txt, sitemap, CSP, Wayback,
reverse-IP, and certificate-SAN sources with active validation of certificates,
virtual hosts, page similarity, favicons, TLS stacks, and JARM-style fingerprints.
Optional API keys unlock additional indexes. Every signal is named and weighted,
so the tool can say "origin not identified" instead of guessing.

### Longer description

Most origin-discovery tools return a long list of IP addresses and leave the hard
part to the operator. origintrace is built around the opposite idea: every claim
about an IP must be backed by inspectable evidence.

The pipeline starts with a baseline fetch, discovers candidates without sending
traffic to the target, classifies CDN, WAF, and hosting infrastructure, validates
the remaining candidates, and combines the evidence with saturating weights. A
catch-all virtual host is negative evidence, not a finding. CDN edge nodes are
classified before probing, and non-routable addresses are dropped at discovery
time so a leaked internal hostname never causes traffic to the operator's own
network.

origintrace ships its CDN, WAF, and hosting datasets plus a 25-rule YAML library
inside the package. It needs no API keys for the default path, runs on Python
3.9+, and has 210 offline tests that pin the scoring model, parsers, safety guard,
and report formats.

## What to emphasize

- **Evidence over IP lists.** Every verdict carries named signals and weights.
- **Refusing to guess is a feature.** Well-configured CDNs should produce
  "origin not identified", not a false positive.
- **Quiet and automatable.** `--passive` keeps every request away from the target;
  `--proxy`, `--jitter`, and `--rate-limit` apply one network policy; `--state`,
  `--resume`, `--diff`, and `--webhook` cover scheduled runs.
- **Fits existing toolchains.** JSONL, CSV, HTML, httpx, and nuclei outputs are
  built in, and the repository ships a Dockerfile, a GitHub Action, and a
  documented source-plugin contract.
- **Safety defaults.** The non-routable guard is always on, the scope reminder is
  always printed, and `--probe-rules` is off by default.
- **Offline-testable logic.** The network is faked at module boundaries; the test
  suite does not depend on live targets.
- **Contributor-friendly surface.** Passive sources, datasets, parsers, reports,
  documentation, and false-positive analysis are all scoped entry points.

## What not to claim

origintrace is a public source release, not an audited or guaranteed service.

Do not describe origintrace as:

- able to bypass every CDN or WAF;
- guaranteed to find an origin for any target;
- byte-compatible with Salesforce JARM;
- production-certified, independently audited, or free of false positives;
- a replacement for an authorised penetration test or human review;
- approved for any target without checking the programme's scope.

Also:

- Say "JARM-style" and link the limitation in the README when discussing TLS
  fingerprints. The values are not comparable with public JARM databases.
- State that origin discovery is probabilistic and that "not identified" is a
  valid result.
- Do not cite the old "19 passive sources" figure. The accurate description is a
  catalogue of 35 sources (30 keyless); five run by default, `--extended` adds
  the rest, and `--hints` adds a subdomain resolver.
- Do not claim a live leaked-origin validation that is not documented in the
  repository.
- Include the authorised-use warning.
- Disclose your affiliation with the project.
- Do not manipulate stars, votes, or comments, and do not send unsolicited bulk
  messages.

## Ready-to-post drafts

### GitHub announcement or Discussion

**Title:** origintrace 1.2.0: evidence-first origin discovery for automation and OPSEC

**Body:**

> origintrace is an open-source Python tool for authorised origin discovery, and
> version 1.2.0 is now public.
>
> Most origin tools return a list of candidate IPs and leave the operator to
> decide which one is real. origintrace starts with passive discovery, classifies
> CDN, WAF, and hosting infrastructure, validates the remaining candidates, and
> shows the weighted evidence behind every verdict. If the evidence is not strong
> enough, it reports that instead of inventing an origin.
>
> The project is looking for contributors and independent testers:
>
> - Python developers: passive sources, parsers, reports, packaging, and CLI.
> - Network and security researchers: false-positive analysis, evidence weights,
>   and authorised lab validation.
> - Dataset curators: CDN ranges, WAF signatures, and hosting ASNs with
>   provenance.
> - Technical writers: quick starts, verdict triage, and reproducible workflows.
> - Independent testers: platform checks and sanitised field reports.
>
> The test suite has 210 offline tests, and the safety defaults are documented in
> the README. origintrace is MIT-licensed. Use it only against systems you own or
> have explicit written authorisation to test.
>
> Repository: https://github.com/vulnquest58/origintrace
> Release: https://github.com/vulnquest58/origintrace/releases/latest
> Contributing: https://github.com/vulnquest58/origintrace/blob/main/CONTRIBUTING.md
> Good first issues: https://github.com/vulnquest58/origintrace/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22

### Show HN

**Title:** Show HN: origintrace – evidence-first origin discovery for authorised testing

**Body:**

> I built origintrace because origin-discovery output was hard to defend. A list
> of IPs is not useful if you cannot explain why one of them is the origin.
>
> origintrace runs passive discovery first, classifies CDN/WAF/hosting
> infrastructure, then validates candidates with certificate identity, virtual
> host behaviour, page similarity, favicon hashes, TLS stack comparison, and
> JARM-style fingerprints. Each signal has a declared weight, and the tool reports
> "origin not identified" when the evidence is weak.
>
> It is Python 3.9+, MIT-licensed, needs no API keys for the default path, and has
> 210 offline tests. It ships its datasets and a 25-rule YAML library inside the
> package.
>
> I am looking for Python developers, security researchers, dataset curators,
> writers, and independent testers. The contributing guide and good first issues
> are linked from the repository.
>
> Repository: https://github.com/vulnquest58/origintrace
> Release: https://github.com/vulnquest58/origintrace/releases/latest
>
> Authorised testing only. Do not use it outside a scope you can document.

### Reddit r/netsec

**Title:** origintrace 1.0.0 – evidence-first origin discovery with weighted signals

**Body:**

> Author here. origintrace is an open-source Python tool for authorised origin
> discovery. The design goal is not "more candidate IPs"; it is defensible
> verdicts.
>
> The pipeline performs passive discovery, classifies CDN/WAF/hosting
> infrastructure, validates candidates, and combines named evidence with
> saturating weights. A catch-all vhost is treated as negative evidence. CDN
> edges are skipped before probing. Non-routable addresses are dropped at
> discovery time so a leaked internal hostname cannot send traffic to the
> operator's own network.
>
> It supports SPF, DMARC, robots.txt, sitemap, CSP, Wayback, reverse-IP, and
> certificate-SAN discovery, plus certificate identity, vhost, similarity,
> favicon, TLS stack, and JARM-style validation. JARM-style fingerprints are not
> byte-compatible with Salesforce JARM and are documented as a corroborating
> signal, not proof.
>
> The repository has 210 offline tests and a 25-rule YAML library. I am looking
> for contributors and independent testers, especially people who can contribute
> false-positive analysis, dataset provenance, or sanitised authorised field
> reports.
>
> Repository: https://github.com/vulnquest58/origintrace
> Evidence model: https://github.com/vulnquest58/origintrace/blob/main/docs/EVIDENCE-MODEL.md
>
> Authorised testing only.

### Reddit r/Python

**Title:** origintrace: an evidence-first origin discovery CLI with 210 offline tests

**Body:**

> Author here. origintrace is a Python 3.9+ CLI that finds candidate servers
> behind a CDN and scores them with named evidence.
>
> The engineering problem I found interesting is separating "looks similar" from
> "is the same deployment". The tool classifies CDN, WAF, and hosting
> infrastructure first, then validates candidates with certificate SANs, vhost
> behaviour, page similarity, favicon hashes, TLS stack fingerprints, and
> JARM-style fingerprints. Evidence combines by saturation, not addition, so ten
> weak hints cannot outvote one certificate.
>
> It uses `httpx`, `dnspython`, and `PyYAML`; ships its datasets and YAML rules
> inside the package; and has no API-key requirement for the default path. The
> suite has 210 offline tests with the network faked at module boundaries.
>
> I am looking for Python contributors for parsers, sources, reports, packaging,
> and tests, plus writers and independent testers. MIT-licensed; authorised
> testing only.
>
> Repository: https://github.com/vulnquest58/origintrace
> Contributing: https://github.com/vulnquest58/origintrace/blob/main/CONTRIBUTING.md

### X / Mastodon thread

**Post 1:**

> origintrace 1.0.0 is public: evidence-first origin discovery for authorised
> testing.
>
> It finds candidates behind a CDN, classifies CDN/WAF/hosting infrastructure,
> validates them, and shows the weighted evidence behind every verdict.
>
> https://github.com/vulnquest58/origintrace

**Post 2:**

> The important design choice: "origin not identified" is a valid result.
>
> A catch-all vhost is negative evidence. CDN edges are skipped before probing.
> Non-routable addresses are dropped at discovery time.
>
> 210 offline tests pin the scoring model and safety guard.

**Post 3:**

> Looking for contributors: Python developers, network/security researchers,
> dataset curators, writers, and independent testers.
>
> Good first issues:
> https://github.com/vulnquest58/origintrace/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22
>
> MIT-licensed. Authorised testing only.

### LinkedIn

**Body:**

> I have published origintrace 1.0.0, an open-source Python tool for authorised
> origin discovery.
>
> The project focuses on evidence quality rather than candidate volume. It
> combines passive sources with active validation, classifies CDN/WAF/hosting
> infrastructure, and reports the weighted evidence behind each verdict. When the
> evidence is weak, it says so.
>
> I am looking for contributors and independent testers in Python development,
> network security, OSINT, technical writing, and dataset curation. The repository
> includes a contributor guide, good first issues, a security policy, and 210
> offline tests.
>
> Repository: https://github.com/vulnquest58/origintrace
>
> origintrace is MIT-licensed and intended only for systems you own or have
> explicit written authorisation to test.

### Dev.to or personal blog

**Title:** Designing an origin-discovery tool that refuses to guess

**Body:**

> Origin discovery is usually presented as a list of IP addresses. That framing
> hides the hard part: deciding which candidate is actually the same deployment.
>
> origintrace approaches the problem as evidence collection. Passive sources
> produce candidates without touching the target. CDN, WAF, and hosting
> classification removes infrastructure that should never be probed. Validation
> adds identity, behaviour, and fingerprint signals. Scoring combines those
> signals by saturation and produces a verdict class.
>
> The most useful design decision was making "origin not identified" a first-class
> result. A catch-all virtual host is not weak positive evidence; it is negative
> evidence. A CDN edge is not a candidate; it is infrastructure. Those distinctions
> are pinned by offline tests.
>
> The project is MIT-licensed and looking for contributors. Repository:
> https://github.com/vulnquest58/origintrace

### Mailing list or community forum

**Subject:** origintrace 1.0.0: open-source, evidence-first origin discovery

**Body:**

> Hello,
>
> I have released origintrace 1.0.0, an MIT-licensed Python tool for authorised
> origin discovery. It combines passive discovery with active validation and
> reports the weighted evidence behind each verdict instead of returning an
> unexplained IP list.
>
> The project is looking for Python developers, network and security researchers,
> dataset curators, technical writers, and independent testers. The contributing
> guide and good first issues are linked from the repository:
> https://github.com/vulnquest58/origintrace
>
> The tool is intended only for systems you own or have explicit written
> authorisation to test. Please check your programme's scope before running it.
>
> Thanks.

## Posting checklist

- [ ] Use the canonical repository link.
- [ ] Include the authorised-use warning.
- [ ] Disclose affiliation.
- [ ] Match the draft to the community and remove irrelevant bullets.
- [ ] Check the target community's self-promotion rules before posting.
- [ ] Do not post the same text to multiple communities in one burst.
- [ ] Respond to technical questions with links to the evidence model or tests.
- [ ] Record corrections in the repository when a claim no longer matches the
      code.
