# Troubleshooting Guide

This guide covers common operational questions, expected behaviour, and safe
diagnostic commands. For how scores and classifications are derived, see the
[Evidence Model](EVIDENCE-MODEL.md) and [Architecture](ARCHITECTURE.md).

> [!IMPORTANT]
> Only run `origintrace` against systems you are authorised to test. Discovery
> is passive, but validation sends plain `GET /` requests to selected candidates.
> Use `--passive` / `--no-probe` to guarantee zero target traffic. Raw TLS and
> JARM sockets cannot use an HTTP proxy and are skipped under `--proxy`.

---

## Quick diagnostics

Gather sanitised details before opening a bug report:

```bash
origintrace --version
origintrace --datasets
origintrace --list-sources

# Reduced validation; still sends GET requests to selected candidates.
origintrace <target> --json --max 5 --save reports
```

Redact the target, candidate IPs, and any customer identifiers before sharing
`reports/`, console output, or JSON. Do not paste API keys into an issue.

Useful flags:

| Flag | Use |
| :--- | :--- |
| `--json` | machine-readable output |
| `--jsonl` / `--csv` | per-candidate rows for scripts |
| `--markdown` | Markdown report |
| `--passive` | no target or candidate traffic |
| `--why-not` | explain missing signals |
| `--save DIR` | write JSON and Markdown artefacts |
| `--max N` | limit candidates validated |
| `--max-hosts N` | limit hostnames resolved from passive sources |
| `--timeout N` | per-request timeout |
| `--progress` | show each source result as it completes |
| `--list-sources` | list sources and credential requirements |
| `--no-asn` | skip Team Cymru ASN/hosting enrichment |

---

## 1. DNS resolution failures

**Symptoms**

- Warnings for one or more passive sources, or an empty direct-discovery result.
- The scan continues but has fewer candidates than expected.

**Expected behaviour**

- A failed DNS lookup is not fatal. Sources fail independently and the run
  continues with other sources, such as Certificate Transparency or InternetDB.
- An unresolvable or typo'd target can legitimately produce no candidates.

**A bug is more likely if**

- the process crashes with an unhandled traceback;
- every source fails with the same resolver error;
- a target that resolves normally with system tools produces zero candidates
  without a warning.

**Checks**

```bash
# Linux/macOS
dig +short A <target>
nslookup <target>

# Windows PowerShell
Resolve-DnsName <target>
```

If the system resolver is unreachable or filtered, run the scan from a network
with working recursive DNS. `origintrace` does not provide a custom resolver
override.

---

## 2. Corporate proxies and TLS interception

`origintrace` deliberately ignores implicit proxy and CA environment variables
for discovery and probing (`httpx.Client(trust_env=False)`). This prevents a
corporate proxy from silently answering for every host and causing the proxy's
IP to be reported as an origin.

Use the explicit proxy flag instead:

```bash
origintrace <target> --proxy http://proxy.example:8080
```

HTTP source and validation traffic then goes through the proxy. Raw TLS
certificate, TLSFP, and JARM probes use sockets that cannot be proxied, so they
are skipped with warnings. `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`,
and `SSL_CERT_FILE` remain ignored; set `--proxy` explicitly.

The baseline fetch uses `verify_tls=False` (`origintrace/probe.py`), so SSL
certificate-verification warnings during baseline fetch are not expected. If
third-party passive sources fail behind a TLS-intercepting proxy, that is a
proxy limitation, not evidence that the target is misconfigured. Use
`--passive` if the only safe path is third-party DNS/index access.

Do not use `--no-tls` as a workaround. It skips certificate identity checks and
removes evidence the tool is designed to collect.

---

## 3. CDN edge classification

**Symptoms**

- Candidates are marked `HOSTED_ON_CDN` and treated as edge nodes.
- Validation reports a candidate as skipped because it is a CDN edge.

**Why this happens**

A CDN edge answers for thousands of domains, so a content match there is not
evidence of an origin. `origintrace` classifies known CDN ranges before probing
and skips edge nodes. Static CDN datasets can lag behind provider changes, so
the pipeline also demotes a certificate-identical default page to an edge node.

**What to check**

- Inspect the candidate details in the JSON or Markdown report.
- If you believe a real origin is inside a published CDN range, report the range
  with the provider and evidence rather than forcing a probe.
- Do not expect every CDN-fronted target to leak an origin.

---

## 4. “Origin not identified”

**Symptoms**

- The scan completes and lists candidates, but none reaches the origin threshold.
- The report shows `ORIGIN not identified`.

**Expected behaviour**

This is a valid result. A correctly configured CDN, an origin that only accepts
CDN traffic, a default virtual host, or decommissioned historical addresses can
all produce no verifiable origin. The tool does not guess when evidence is below
threshold.

**Checks**

- Re-run with `--extended` to enable additional passive sources.
- Use `--list-sources` to see which optional keyed sources are available.
- Inspect the score breakdown in the Markdown or JSON report.
- Check whether `--max` or `--max-hosts` is hiding a relevant candidate.
- Confirm the baseline page loaded successfully; a failed baseline weakens all
  comparisons.

---

## 5. Third-party requests and `--extended`

The default discovery set queries DNS A/AAAA, MX, crt.sh Certificate
Transparency, and Shodan InternetDB. `--extended` adds sources such as SPF,
DMARC, TXT, NS, SOA, CNAME, SRV, robots.txt, sitemap.xml, CSP, Cert Spotter,
urlscan, HackerTarget, RapidDNS, subdomain.center, ThreatMiner, reverse-IP,
Wayback, and certificate-SAN expansion.

Some sources are optional and require API keys. Without keys, the keyless
sources still run. Use `--list-sources` to see credential requirements.

Only enable `--extended` when outbound requests to third-party services are
permitted by the target programme and your network policy. `--all` enables
`--extended` and `--hints`; it does not enable the active JARM probe.

---

## 6. TLS certificate reading is deliberately untrusted

Origin servers often present expired, self-signed, or mismatched certificates.
`origintrace` therefore reads certificate contents without trusting them. A SAN
entry is evidence about which names a server answers for; it is not proof that
the connection is secure or that the certificate is valid.

This is intentional and is not a bug:

- certificate verification is disabled for identity reads;
- the certificate is parsed for names, not treated as a trust anchor;
- validation still compares the certificate against the target and the baseline.

Do not use `--no-tls` to silence certificate-related output. It disables
certificate identity checks and weakens the evidence model. Do not use the tool
as a substitute for normal TLS validation of a production service.

---

## 7. Supported Python environments

`origintrace` requires Python 3.9+. CI covers Python 3.9 through 3.13.

Verify the runtime with:

```bash
python --version
python -m pip show origintrace
```

If an older Python is installed, upgrade it before running the tool.

---

## Reporting a problem

Include:

- `origintrace --version`;
- the exact command, with the target redacted;
- whether `--extended`, `--all`, `--jarm`, or keyed sources were used;
- the warning text and the relevant score breakdown;
- the Python version and operating system.

Do not include API keys, customer data, or unredacted scan results. Report
security issues privately through the repository's security policy.
