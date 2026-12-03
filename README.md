<div align="center">

<img src="docs/images/terminal-verdict.png" alt="origintrace identifying the origin of iana.org with a scored evidence trail" width="880">

# origintrace

**Find the server behind a CDN — and know why you believe it.**

[![CI](https://github.com/vulnquest58/origintrace/actions/workflows/ci.yml/badge.svg)](https://github.com/vulnquest58/origintrace/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/vulnquest58/origintrace?style=flat-square)](https://github.com/vulnquest58/origintrace/releases/latest)
[![Tests](https://img.shields.io/badge/tests-229%20passing-4de4a4?style=flat-square)](tests)
[![Python](https://img.shields.io/badge/python-3.9%2B-45e3ff?style=flat-square)](pyproject.toml)
[![License](https://img.shields.io/badge/license-MIT-8d6bff?style=flat-square)](LICENSE)
[![Dependencies](https://img.shields.io/badge/runtime%20deps-3-ffc557?style=flat-square)](pyproject.toml)
[![API keys](https://img.shields.io/badge/API%20keys-optional-45e3ff?style=flat-square)](#passive-discovery)
[![Contributions](https://img.shields.io/badge/contributions-welcome-4de4a4?style=flat-square)](CONTRIBUTING.md)

</div>

---

Most origin-discovery tools hand you forty IP addresses and leave the hard part
to you. `origintrace` is built around the opposite idea: **every claim about an IP
has to be backed by named, weighted evidence**, and the tool shows its work.

```
  target    example.com
  baseline  200 · Example Domain
  found     49 address(es), 41 behind a CDN

  ORIGIN  not identified
          candidates found but none matched strongly enough to call an origin
```

That is a correct answer, not a failure. `example.com` sits behind Cloudflare and
does not leak an origin. A tool that printed an IP here would be guessing.

---

## Why another origin tool

The existing options stop at *discovery* and never answer *"is this really the
site?"* — which is precisely where false positives come from.

| Failure mode | What most tools do | What origintrace does |
| :--- | :--- | :--- |
| **Catch-all vhost**<br>A server answering *any* hostname with the real page | Reports it as the origin | Probes a canary hostname; a match **disqualifies** the candidate |
| **CDN edge node**<br>The proxy itself matching on content | Reports the CDN IP | Classifies against **3,132 CIDR ranges** first, then never probes an edge |
| **Parked / mirror page**<br>Looks similar, is not the site | Scores it as a match | Blended sequence + token similarity, threshold tuned on real pages |

---

## Install

Download the wheel or source archive from the
[latest release](https://github.com/vulnquest58/origintrace/releases/latest),
or install from a checkout:

```bash
pip install .              # from a checkout
pip install -e ".[dev]"    # development
```

Python 3.9+, three runtime dependencies (`httpx`, `dnspython`, `PyYAML`).
Datasets and the YAML rule library ship **inside** the package, so an installed
copy works offline and needs **no API keys**. Optional keys unlock additional
passive indexes; without them the keyless sources still run.

```console
$ origintrace --datasets
cdn_networks     3132
waf_signatures   45
hosting_asns     66
```

---

## Quickstart

```bash
origintrace iana.org
```

<img src="docs/images/terminal-verdict.png" alt="origintrace verdict showing an exposed origin candidate and its weighted evidence" width="820">

Every line under the verdict is a signal with its contribution. Nothing is a
black box: `tls_exact_san` weighs 0.92 because a public CA issued a certificate
for that exact name to whoever controls that IP.

### A target that does not leak

```bash
origintrace cloudflare.com
```

<img src="docs/images/terminal-no-origin.png" alt="origintrace returns no origin because every candidate is classified as a CDN edge" width="820">

All discovered addresses are classified as CDN edge nodes, **no origin
claimed**. This is the behaviour that matters — the tool refuses to guess.

---

## What it can do

```bash
origintrace example.com                 # the basics
origintrace https://example.com:8443    # custom URL and port
origintrace example.com:8443            # bare host:port (HTTPS assumed)
origintrace http://example.com          # explicit HTTP
origintrace example.com --all           # extended sources + hints
origintrace example.com --extended      # advanced passive sources
origintrace example.com --jarm          # active JARM-style TLS fingerprint
origintrace example.com --save reports  # JSON + Markdown artefacts
origintrace example.com --json          # for pipelines
origintrace --explain 203.0.113.9 -d example.com\norigintrace --list-sources             # offline source catalogue; no target needed
```

<details>
<summary><b>All flags</b></summary>

| Flag | Meaning |
| :--- | :--- |
| `TARGET` | hostname, `host:port`, or `http(s)://host:port` |
| `-d, --domain NAME` | target domain or URL when the positional argument is an IP |
| `--all` | enable `--extended` and `--hints` (JARM remains opt-in) |
| `--extended` | advanced passive sources |
| `--jarm` | active JARM-style TLS fingerprint (ten `ClientHello`s per host) |
| `--progress` | stream each source's result to stderr as it completes |
| `--passive`, `--no-probe` | DNS and third-party sources only; no target traffic |
| `--proxy URL` | route HTTP through a proxy; raw TLS/JARM is skipped |
| `--jitter SECONDS` | random delay before each HTTP request |
| `--rate-limit RPS` | cap outbound requests per second |
| `--cache-ttl SECONDS` | reuse DNS/HTTP answers within a run |
| `--source-timeout SECONDS` | per-source timeout override |
| `--fast` | lighter profile: no favicon/TLS-stack/JARM checks, smaller caps |
| `--deep` | corroborate on up to two secondary site paths |
| `--plugins` | load Python sources from env and entry points |
| `--source-dir DIR` | load declarative YAML sources (repeatable) |
| `--jarm-timeout SECONDS` | per-connection timeout for JARM (default 4) |
| `--explain IP` | explain one IP from a previous run |
| `--json` / `--markdown` | output format |
| `--jsonl` / `--csv` | machine-readable candidate rows |
| `--html` | self-contained HTML report |
| `--httpx` / `--nuclei` | candidate URLs for `httpx` / `nuclei -l` |
| `--save DIR` | write JSON and Markdown artefacts |
| `--quiet` | suppress console output (pipeline mode) |
| `--why-not` | name the missing signals when no origin is found |
| `--fail-on MODE` | exit 2 on `origin` / `candidate`; `auto` keeps 0/1 |
| `-v, --verbose` | list every candidate, not just the top few |
| `--sub NAME` | extra subdomain hint (repeatable) |
| `--hints` | try the built-in hint wordlist |
| `--no-tls` | skip certificate identity checks |
| `--no-tlsfp` | skip TLS stack fingerprint comparison |
| `--no-favicon` | skip favicon comparison |
| `--no-asn` | skip ASN/hosting enrichment through Team Cymru DNS |
| `--timeout N` | per-request timeout (default 8s) |
| `--max N` | cap candidates to validate (default 40) |
| `--max-hosts N` | cap hostnames collected from passive sources (default 300) |
| `--workers N` | concurrent candidate validations (default 6) |
| `--list-sources` | list default, extended, and baseline-derived sources offline, including credential needs |
| `--rules` | detect the stack from the rule library |
| `--probe-rules` | **send** the rules' probe paths (off by default) |
| `--datasets` | print dataset counts |
| `--update-datasets` | refresh CDN ranges into the user data directory |
| `--list-rules` | print the rule library |
| `-l, --list FILE` | batch targets from a file |
| `--state FILE` | JSON state for resume/diff (default `origintrace-state.json`) |
| `--resume` | skip targets already completed in state |
| `--watch [SECONDS]` | repeat the batch every N seconds (default 300) |
| `--diff` | report changes since the previous state entry |
| `--webhook URL` | POST a JSON event after each target |
| `--webhook-on-change` | only POST after a diff change |
| `--version` | print the version and exit |

</details>

### Live progress

Passive sources complete at different speeds; `--progress` prints each result the
moment it lands instead of waiting for the slowest one.

```console
$ origintrace iana.org --extended --hints --progress
  [baseline    ] fetching https://iana.org/
  [baseline    ] 301 · 301 Moved Permanently
  [discovery   ] 31 sources (25 advanced)
  [source:dns  ] 1 new address(es)
  [source:mx   ] 2 new address(es)
  ...
  [source:subdomains] 0 new address(es)
  [discovery   ] 5 candidate address(es)
  [classify    ] 2 behind a CDN, 3 direct
  [tlsfp       ] baseline TLSv1.3/TLS_AES_256_GCM_SHA384
  [validate    ] 192.0.43.8  5 signal(s)

  ORIGIN  192.0.43.8   confidence 100/100   [ORIGIN]
```

Exact counts vary with DNS answers and upstream source availability.

### Passive mode and operator safety

`--passive` (alias `--no-probe`) removes every packet to the target and every
candidate: no baseline fetch, no vhost/certificate probe, no favicon, no JARM.
Only DNS and third-party indexes run, and target-facing sources (`robots.txt`,
`sitemap.xml`, certificate SAN expansion) are skipped with a warning so the
report cannot imply otherwise.

```bash
origintrace example.com --extended --passive
```

`--proxy URL` routes HTTP source and validation traffic through a proxy but raw
TLS/JARM sockets bypass it, so those checks are explicitly skipped. Use
`--jitter` and `--rate-limit` to spread requests, and `--cache-ttl` to reuse DNS
and HTTP answers within a scan.

### Pipeline outputs and automation

```bash
origintrace example.com --jsonl > candidates.jsonl
origintrace example.com --csv   > candidates.csv
origintrace example.com --html  > report.html
origintrace example.com --httpx | httpx -silent
origintrace -l targets.txt --state state.json --resume --diff --json
origintrace -l targets.txt --watch 900 --webhook "$WEBHOOK_URL" --webhook-on-change
```

`--fail-on origin` exits `2` when an origin is claimed (`candidate` covers any
validated candidate; `never` always exits `0`). `--resume` skips every target
already recorded, `--diff` emits a human summary, and webhook failures never
discard a scan.

### Performance controls

```bash
origintrace example.com --fast --workers 12
origintrace example.com --extended --cache-ttl 300 --rate-limit 5 --jitter 0.5
```

`--fast` disables favicon, TLS-stack, and JARM checks, caps candidates and hostnames, and
shortens source timeouts. JARM is bounded by `--jarm-timeout` (default 4s per
connection) because a black-holed probe should not multiply into a minute.

### Plugins

Plugins are explicit opt-in. Python sources can register themselves through the
`origintrace.sources` entry-point group or the `ORIGINTRACE_PLUGINS`
comma/semicolon/newline-separated module list; YAML feeds can be loaded with `--source-dir`.
See [`docs/PLUGINS.md`](docs/PLUGINS.md) for the schema, network policy, and
security rules.

### Docker and GitHub Actions

```bash
docker run --rm ghcr.io/vulnquest58/origintrace:latest example.com --extended
```

```yaml
- uses: vulnquest58/origintrace@v1.3.0
  with:
    target: example.com
    args: "--extended --deep"
    fail-on: never
```

The container runs as an unprivileged user. The action writes JSON and Markdown
reports to `origintrace-report/` by default.

---

## How it works

```
   ┌──────────┐   ┌───────────┐   ┌──────────────┐   ┌────────────┐   ┌─────────┐
   │ baseline │──▶│ discovery │──▶│classification│──▶│ validation │──▶│ scoring │
   └──────────┘   └───────────┘   └──────────────┘   └────────────┘   └─────────┘
        │              │                  │                  │              │
   public page    up to 35          CDN lookup         cert SAN,      saturating
   = reference    passive sources,  (skip edges)       ASN, WAF,      evidence
   for compare    no target traffic                     vhost, JARM    → verdict
```

| Stage | What happens | Why it is ordered this way |
| :--- | :--- | :--- |
| **Baseline** | Fetch the public page | Without a reference, there is nothing to compare against — comparing against nothing is how a parking page gets reported as an origin |
| **Discovery** | Up to 35 passive sources (30 keyless), zero packets to the target | Keeps the scan quiet and inside programs that forbid active scanning of ancillary hosts |
| **Classification** | CDN lookup and candidate prioritisation | A Cloudflare edge never needs a vhost probe; skipping it saves most of the runtime |
| **Validation** | Per candidate: ASN/hosting, certificate, vhost/WAF, favicon, TLS/JARM | Each check answers one narrow question and returns *evidence*, not a boolean |
| **Scoring** | Saturating combination → verdict | Scoring reads evidence, so it must run last |

---

## The evidence model

Each observation is an `Evidence` with a **kind**, a **declared weight** and its
own **confidence**. Weights live in one table; no module does arithmetic.

Signals are grouped by how hard they are to fake:

| Group | Examples | Max weight |
| :--- | :--- | ---: |
| **Identity** | certificate SAN names the domain, TLS stack match | `0.92` |
| **Behaviour** | vhost returns the same page, same favicon | `0.75` |
| **Provenance** | certificate transparency, MX leak, SPF | `0.30` |

They combine by **saturation**, not addition:

```math
score = 1 - Π(1 - wᵢ)
```

Three signals at `0.5` give **`0.875`**, not `1.5`. That is why ten weak hints can
never outvote one certificate, and why a single strong signal cannot be inflated
past `1.0` by noise.

**Negative evidence subtracts and is named.** A catch-all vhost is not "the
absence of proof" — it is *disproof*, worth `0.85`, and the report says so.

### Verdict classes

| Class | Meaning |
| :--- | :--- |
| `EXPOSED_ORIGIN` | Serves the site and is not a CDN — the finding most hunters want |
| `PROTECTED_ORIGIN` | Serves the site but is still behind a WAF |
| `SHADOW_ORIGIN` | Serves the site but is shared hosting (`score < 0.80`) |
| `EDGE_NODE` | A CDN address — the thing you are trying to bypass |
| `HOSTING_ORIGIN` | Confirmed origin on a shared hosting provider (`score >= 0.80`) |
| `UNCERTAIN` | Some evidence, below the `0.60` threshold |
| `REJECTED` | Disqualified: unreachable, catch-all, or a default page |

Full reasoning for every weight is in [`docs/EVIDENCE-MODEL.md`](docs/EVIDENCE-MODEL.md).

---

## Techniques

### Passive discovery — no traffic to the target

| Source | What it leaks | Flag |
| :--- | :--- | :--- |
| DNS `A` / `AAAA` | current address records, the reference point | always |
| `MX`, `NS`, `SOA`, `SRV` | mail and service infrastructure that often bypasses the CDN | always / `--extended` |
| `CNAME` chain | the hostname the target is really served by | `--extended` |
| Certificate Transparency | hostnames that were issued certificates | always |
| Cert Spotter | a second certificate-transparency index | `--extended` |
| Shodan InternetDB | sibling hostnames on the same address | always |
| Subdomain hints | `direct`, `origin`, `staging`, `internal`, … | `--hints` |
| **SPF / DMARC** | `ip4:` / `a:` / `include:` and reporting hosts | `--extended` |
| **TXT verification** | hosts that claimed the domain, plus embedded IPs | `--extended` |
| **robots.txt / sitemap.xml** | admin, staging, and marketing hosts | `--extended` |
| **CSP / generic headers** | origins the page talks to, and hostnames in any header | `--extended` |
| **HTML IP literals** | addresses already present in the baseline page | `--extended` |
| **Certificate SAN expansion** | siblings on the site's own certificate | `--extended` |
| **urlscan / HackerTarget / RapidDNS** | public observations and DNS indexes | `--extended` |
| **subdomain.center / ThreatMiner** | aggregated subdomain and passive-DNS feeds | `--extended` |
| **Reverse-IP / Wayback** | neighbours on the same address and pre-CDN hostnames | `--extended` |
| **AnubisDB / Common Crawl / Mnemonic** | additional keyless passive indexes | `--extended` |
| **Netlas** | a keyed index for indexed domains | `--extended` |
| **SecurityTrails / VirusTotal / Shodan / OTX** | larger commercial indexes when a key is present | `--extended` |

### Active validation — one `GET /` per candidate

| Check | Question it answers |
| :--- | :--- |
| Certificate SAN | Does this IP hold a certificate naming the domain? |
| Vhost behaviour | Does it serve the site when asked for this `Host`? |
| **Catch-all canary** | Does it serve *anything* for any hostname? *(disqualifies)* |
| Content similarity | Is the page the same, after stripping nonces? |
| Favicon hash | Same icon? Survives CDNs and content edits. |
| Header fingerprint | Same stack, after removing volatile headers? |
| Header order | Same header ordering, a cheap stack corroborator? |
| Path corroboration | Same content on two secondary paths? (`--deep` only) |
| Certificate SAN pivot | Sibling names but no exact target match? |
| Title match | Same `<title>`? |
| **TLS stack fingerprint** | Same negotiated version / cipher / ALPN? |
| **JARM-style fingerprint** | Same answer to ten deliberately unusual `ClientHello`s? |
| Challenge detection | Is a WAF interstitial refusing us? *(disqualifies)* |

### Safety guard

Non-routable addresses — private, loopback, link-local, multicast, reserved and
documentation ranges — are **dropped at discovery time**. A leaked internal
hostname (an MX pointing at `10.32.10.95`) must never cause a probe of the
operator's own network. Parametrised tests pin this.

---

## TLS fingerprinting: two layers, one honest limit

| Layer | Cost | What it sees | Module |
| :--- | :--- | :--- | :--- |
| **Stack fingerprint** | 1 handshake | negotiated version, cipher, ALPN, legacy-protocol support | `tlsfp.py` |
| **JARM-style** | ~20 connections | the server's answer to ten *deliberately unusual* `ClientHello`s | `jarm.py` |

The second layer exists because the first cannot separate stacks that agree on
TLS 1.3 + AES-256-GCM. Varying cipher order, extension set and ALPN makes the
server reveal its preferences.

```console
$ origintrace iana.org --jarm
  [jarm        ] baseline ca5af2537d91b0fe92851875…
```

<img src="docs/images/terminal-jarm.png" alt="JARM-style fingerprint computed for iana.org before validation" width="820">

> [!IMPORTANT]
> This is **JARM-style, not byte-compatible with Salesforce JARM.** The probe
> table follows the published ten probes and the output uses the 62-character
> form, but the packets are built here rather than replayed from the reference
> implementation. Fingerprints **discriminate stacks correctly**; they are
> **not comparable** with values in public JARM databases. The weight
> (`TLS_JARM_MATCH`, `0.60`) reflects a strong but non-proof signal. A single
> ordinary handshake uses the separate, cheaper `TLS_STACK_MATCH` (`0.35`).

Measured against live hosts:

| Host | Fingerprint |
| :--- | :--- |
| `iana.org` | `ca5af2537d91b0fe928518750e5d74.e3b0c44298fc1c149afbf4c8996fb924` |
| `badssl.com` | `701ddd16c7048ce02e4ae52ef32004.7d0228bedcaf78899179f2cb20b900cb` |
| Cloudflare-fronted | `3ceab2c84328909c80395d2c67ed21.4f349fb90db45cb71fc292fd804d3488` |

---

## Rule library

25 YAML rules across frameworks, web servers, databases, DevOps tooling, mail
servers and monitoring. A rule has a `detection` block (always safe, read-only)
and a `probes` block (**only** with `--probe-rules`).

<img src="docs/images/terminal-rules.png" alt="the bundled rule library listing 25 rules by category" width="440">

```yaml
name: nextjs
category: Framework
detection:
  body_patterns:
    - pattern: "__NEXT_DATA__"
      confidence: 95
probes:
  - path: "/__nextjs_build_id"
    method: GET
    risk: LOW
```

A probe hit is only marked `confirmed` when the status matched **and** a
soft-404 guard saw different content for a random path — otherwise every SPA
router's `200 OK` becomes a finding.

---

## Safety and scope

- **Only plain `GET /` requests.** No exploitation, no fuzzing, no payloads.
- `--probe-rules` is the **single exception** and is off by default, because some
  bundled probe paths are real attacks and will get you banned if fired blindly.
- TLS verification is disabled when reading certificates. This is deliberate:
  origin servers routinely present expired or self-signed certificates and the
  SAN entries are still the strongest identity signal available. The certificate
  is read and **not trusted**.
- ASN enrichment sends candidate IPs to Team Cymru's public DNS service; use
  `--no-asn` to keep the scan between you and your resolver.
- The tool will not police your scope — **you** are responsible for holding
  authorisation. The scope reminder prints on every run and cannot be suppressed.

---

## Datasets

| Dataset | Entries | Source |
| :--- | ---: | :--- |
| CDN CIDR ranges | 3,132 networks / 15 providers | published provider ranges |
| WAF signatures | 45 vendors | header names, header **values**, cookies, body markers |
| Hosting ASNs | 66 providers | shared-hosting / cloud ASNs; live ASN lookup via Team Cymru DNS |

Two WAF files ship: `waf_signatures.json` matches header *names*;
`waf_signatures_extra.json` layers header *value* rules on top, because most
vendors identify themselves in `server` or `via`. Keeping them separate makes the
provenance of every added rule obvious.

CDN detection uses both the merged ranges and the CNAME chain. A hostname ending
in `cloudfront.net`, `fastly.net`, `akamaiedge.net`, or another known provider
suffix is classified even when its address is missing from the static ranges.
Refresh the address data without upgrading the package:

```bash
origintrace --update-datasets
```

The update writes `~/.origintrace/cdn_ip_ranges.json` atomically; set
`ORIGINTRACE_CDN_DATASET` to choose another path. Invalid ranges are skipped and
logged rather than taking the scan down.

---

## Testing

```bash
pytest
```

**229 tests, all offline.** The network is faked at the module boundary, so the
suite proves *decision logic* rather than your internet connection — and the
weights are pinned, so an accidental change to the scoring model fails the build.

| Area | Tests | What is pinned |
| :--- | ---: | :--- |
| Evidence & scoring | 16 | saturation bounds, thresholds, disqualifiers, order independence |
| Certificate parsing | 19 | SAN extraction, wildcard coverage, the `getpeercert()` trap |
| JARM | 20 | packet lengths, mandatory 1.3 extensions, ServerHello parsing |
| Pipeline & CLI | 43 | stage order, CDN skip, baseline comparisons, report formats, flags |
| Sources & safety | 50 | passive parsers, keyed credentials, ASN lookup, non-routable guard |
| Roadmap features | 14 | passive mode, runtime policy, outputs, state/diff, plugins |
| WAF & rules | 48 | 20 vendors, 6 CDN ranges, rule-library detection |

---

## Project layout

```
origintrace/
├── models.py      data model: Candidate, Evidence, Verdict, ScanContext
├── evidence.py    weights, saturation, classification
├── runtime.py     network policy: passive, proxy, jitter, rate limit, cache
├── hashes.py      MurmurHash3 / favicon hashing
├── intel.py       CDN / WAF / hosting datasets and CNAME providers
├── discover.py    passive source driver + non-routable guard
├── sources.py     passive sources (SPF, CSP, robots, Anubis, Common Crawl, …)
├── probe.py       HTTP, TLS, DNS primitives
├── target.py      host/scheme/port parser and URL builders
├── tlsfp.py       TLS stack fingerprinting (negotiated parameters)
├── jarm.py        JARM-style active fingerprint (ten crafted ClientHellos)
├── validate.py    certificate identity, vhost behaviour, path corroboration
├── rules.py       YAML detection engine
├── pipeline.py    stage orchestration + live progress
├── report.py      console / JSON / JSONL / CSV / HTML / tool output
├── automation.py  batch state, resume, diff, webhooks
├── datasets.py    refreshable CDN range updater
├── plugins.py     Python / YAML source extensions
├── cli.py         argument parsing and batch orchestration
├── data/          shipped datasets
└── rules/         25 YAML rules
tests/             229 offline tests
docs/              architecture, evidence model, plugins, troubleshooting, launch kit
```

---

## Known limits

- **Bypass of a real, well-configured edge is not guaranteed.** Cloudflare's
  best-configured zones do not leak an origin, and the tool reports that instead
  of inventing one.
- **JARM is not byte-compatible** with the reference implementation — see above.
- **No live test against a target with a genuinely leaked origin.** Those require
  a target you are authorised on; the logic is pinned by 229 offline tests and
  validated against hosts that *do* and *do not* leak.
- **Wildcard DNS** targets resolve everything to one address, and `--max` caps
  the work but cannot tell which candidate is real.

---

## Community and contributing

Contributions are welcome from Python developers, network and security
researchers, OSINT practitioners, technical writers, dataset curators, and
independent testers.

- Start with the [contributor welcome issue](https://github.com/vulnquest58/origintrace/issues/3).
- Read the [Troubleshooting Guide](docs/TROUBLESHOOTING.md) for DNS, proxy,
  CDN-classification, and no-origin diagnostics.
- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) for setup, source rules, dataset
  provenance, evidence-weight changes, and pull request expectations.
- Follow the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
- Report vulnerabilities privately through [GitHub Security Advisories](https://github.com/vulnquest58/origintrace/security/advisories/new),
  never in a public issue. See [`SECURITY.md`](SECURITY.md).
- Ask usage questions, share workflows, and propose larger changes in
  [GitHub Discussions](https://github.com/vulnquest58/origintrace/discussions),
  or join the [launch discussion](https://github.com/vulnquest58/origintrace/discussions/10).
- Browse the [good first issues](https://github.com/vulnquest58/origintrace/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
  and [help wanted issues](https://github.com/vulnquest58/origintrace/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22).
- Share the [latest release](https://github.com/vulnquest58/origintrace/releases/latest)
  with your team or community.
- Use the [community launch kit](docs/launch-kit.md) when sharing the project;
  it contains accurate descriptions and claim guardrails.

If origintrace saves you time, star the repository and tell one person who does
authorised reconnaissance. Please disclose your affiliation when posting and
follow each community's rules.

---

## Licence

MIT — see [`LICENSE`](LICENSE). The authorised-use notice is in
[`NOTICE`](NOTICE) and remains part of the project.

> [!WARNING]
> **Authorised use only.** Use this exclusively against systems for which you
> hold explicit, documented authorisation: an engagement contract, a bug bounty
> scope that permits the activity, or systems you own. Enumerating infrastructure
> outside an authorised scope can violate computer-misuse law and the terms of
> the program you are working under.
