# Security policy

origintrace is authorised-use security tooling. It discovers candidate origin
infrastructure and shows the evidence behind each verdict. It does not exploit
services, but it does send requests to systems you ask it to investigate.

Only use it against systems you own or have explicit, documented authorisation
to test. The maintainer cannot grant permission for third-party targets.

## Supported versions

| Version | Supported |
|---:|---|
| 1.0.x | Yes |
| 0.x and unreleased snapshots | No |

Security fixes are issued on the latest supported release line. Pre-release,
forked, or locally modified builds are not supported.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting:

https://github.com/vulnquest58/origintrace/security/advisories/new

Do not open a public issue, discussion, or pull request for a suspected
vulnerability. Include:

- the affected version or commit;
- the smallest reproducible command, input, or test case;
- the impact, including whether it can cause unintended requests, leak local
  data, corrupt reports, or bypass a documented safety check;
- sanitized logs or traces;
- whether you intend to publish, and any requested coordinated-disclosure date.

Remove credentials, private keys, customer data, and third-party target details
before sending. Maintainers will acknowledge a complete report, investigate, and
coordinate disclosure through the advisory. No bug bounty or payment is promised.

Response targets:

- acknowledge a complete report within 3 business days;
- complete initial triage within 10 business days;
- target a fix or mitigation within 30 days for critical issues and 60 days for
  high-severity issues, with progress updates through the advisory.

These are targets, not warranties. Complex issues or issues requiring an
upstream fix may take longer; the revised timeline will be documented in the
private advisory.

## Scope

Reports are in scope when they affect:

- unintended network requests or a bypass of the non-routable target guard;
- command, path, template, or report injection;
- credential, token, key, or local-file leakage;
- certificate, TLS, JARM, DNS, or HTTP parsing that can crash or misclassify;
- evidence scoring that can be trivially manipulated into a false origin claim;
- packaged datasets, YAML rules, or report formats that can execute code or
  escape their intended boundaries;
- dependency vulnerabilities that affect the shipped package.

Out of scope:

- vulnerabilities in third-party services you choose to scan;
- findings produced by origintrace against a target (report those to the target
  owner);
- misuse, unauthorised scanning, or terms-of-service violations;
- a user deliberately running modified code, disabling checks, or enabling
  intrusive rule probes without authorisation;
- missing hardening that does not cross a documented security boundary;
- social engineering or physical access.

## Safety model and limitations

- The default path sends plain `GET /` requests. `--probe-rules` is the single
  exception and is off by default because some bundled probe paths are real
  attacks.
- TLS certificate verification is disabled when reading certificates. This is
  deliberate: origin servers often present expired or self-signed certificates,
  and the SAN entries are still useful identity evidence. The certificate is read
  and not trusted.
- origintrace does not enforce an authorisation scope. The operator is
  responsible for holding permission and for keeping targets in scope.
- A well-configured CDN edge may not leak an origin. origintrace reports that
  result instead of inventing a candidate.
- The JARM-style fingerprint is not byte-compatible with the reference JARM
  implementation.
- Reports can contain target hostnames, IP addresses, certificate metadata, and
  page content. Treat them as engagement data and store them accordingly.

See [NOTICE](NOTICE) for the authorised-use notice and [LICENSE](LICENSE) for the
MIT license terms.
