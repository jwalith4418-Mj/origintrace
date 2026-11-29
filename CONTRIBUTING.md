# Contributing to origintrace

origintrace is an open-source, evidence-first origin discovery tool. Contributions
are welcome from Python developers, network and security researchers, OSINT
practitioners, technical writers, data curators, and independent testers.

This guide covers the fastest path from interest to a merged contribution. By
participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Where help is most useful

You do not need to be a security researcher to make a meaningful contribution.

| Area | Examples | Start here |
| :--- | :--- | :--- |
| Evidence and scoring | New signals, saturation behaviour, false-positive analysis | [Evidence model](docs/EVIDENCE-MODEL.md) |
| Passive sources | DNS, MX, CT, SPF, CSP, robots, sitemap, Wayback, reverse-IP | [Architecture](docs/ARCHITECTURE.md) |
| Datasets | CDN ranges, WAF signatures, hosting ASNs, with provenance | `origintrace/data/` |
| TLS and JARM | Certificate parsing, stack fingerprints, ClientHello edge cases | `origintrace/jarm.py`, `origintrace/tlsfp.py` |
| CLI and reports | JSON, Markdown, console output, pipeline behaviour | `origintrace/report.py`, `origintrace/cli.py` |
| Documentation | Quick starts, verdict triage, source guides, demos | [Good first issues](https://github.com/vulnquest58/origintrace/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) |
| Testing | Offline fixtures, parser edge cases, packaging checks | `tests/` |
| Independent validation | Authorised live targets, false-positive reports, platform checks | Open a discussion first |

If you are unsure where to begin, open a
[discussion](https://github.com/vulnquest58/origintrace/discussions) or comment on
the [contributor welcome issue](https://github.com/vulnquest58/origintrace/issues/1).

## Before you start

- **Check for an existing issue or discussion.** Duplicate reports are closed
  with a link to the canonical thread.
- **Open an issue before a large change.** New sources, evidence weights,
  datasets, output formats, and safety defaults need agreement before
  implementation.
- **Keep changes focused.** Separate refactors, behaviour changes, and formatting
  into different pull requests.
- **Use only authorised targets.** Do not include customer data, private keys,
  credentials, or third-party scan results in issues, pull requests, fixtures, or
  demos.
- **Do not weaken safety defaults.** `--probe-rules` stays off by default, the
  non-routable guard stays in place, and the scope reminder stays visible.
- **Report vulnerabilities privately.** Follow [SECURITY.md](SECURITY.md). Do not
  open a public issue or pull request for a suspected vulnerability.

## Development setup

Requirements:

- Python 3.9 or newer.
- Three runtime dependencies: `httpx`, `dnspython`, and `PyYAML`.
- No API keys and no live network access for the test suite.

```bash
python -m venv .venv
# Linux / macOS
source .venv/bin/activate
# Windows PowerShell
# .venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
python -m pytest
origintrace --datasets
origintrace --version
```

The tests are offline: the network is faked at the module boundary. Do not add a
test that depends on internet access, a live target, or a third-party API.

A useful smoke test after packaging changes:

```bash
python -m build
python -m pip install --force-reinstall dist/*.whl
origintrace --version
origintrace --datasets
```

## Pull requests

A good pull request:

1. Links the issue or discussion it resolves.
2. Explains the behaviour change and the evidence that it works.
3. Adds or updates offline tests for the changed behaviour.
4. Updates user-facing documentation and `CHANGELOG.md` under `Unreleased`.
5. Keeps unrelated formatting and dependency changes out of the diff.
6. Passes `python -m pytest` and the package smoke test when packaging changes.
7. Contains no secrets, credentials, private keys, or third-party target data.

Use a concise imperative subject. Prefixes such as `feat:`, `fix:`, `docs:`,
`test:`, and `release:` are welcome but not required.

Maintainers may ask for a smaller diff, additional fixtures, or a false-positive
analysis. Changes to the evidence model must update
[docs/EVIDENCE-MODEL.md](docs/EVIDENCE-MODEL.md) in the same commit.

## Adding a passive source

A passive source is a function that returns candidate `(ip, detail)` pairs
without sending traffic to the target. When adding one:

- Keep it independent: a failure or timeout must not abort the scan.
- Do not require an API key or a paid account for the default path.
- Document the upstream service, its terms, rate limits, and failure behaviour.
- Parse defensively and return an empty list on malformed data.
- Add offline tests for the happy path, empty response, timeout, and malformed
  response.
- Explain the signal in the evidence model if it contributes to scoring.
- Never add a source that scans the target or bypasses the non-routable guard.

## Adding or changing datasets

CDN ranges, WAF signatures, and hosting ASNs are evidence inputs, not decoration.

- Include the source URL, retrieval date, and transformation notes.
- Prefer published provider ranges and vendor documentation over guesses.
- Add a test that pins the count and at least one representative match.
- Do not remove an existing entry without explaining the false-positive or
  false-negative trade-off.
- Keep generated data deterministic so reviewers can diff it.

## Adding or changing evidence weights

The weights are the core of the tool. Before changing one:

- Explain the failure mode it fixes and the false positives it may introduce.
- Update [docs/EVIDENCE-MODEL.md](docs/EVIDENCE-MODEL.md) in the same commit.
- Add or update a test that pins the new threshold or saturation behaviour.
- Check order independence and saturation bounds.
- Include a before/after example from a synthetic fixture, not a live target.

## Reporting bugs and requesting features

Use the repository issue templates. Include the version, Python version, platform,
install method, the smallest reproducible command, expected behaviour, actual
behaviour, and sanitized output. For origin-discovery accuracy reports, include
the verdict class, the signals that fired, and whether the target was authorised.

## Security reports

Do not open a public issue for a suspected vulnerability. Use GitHub's private
vulnerability reporting:

https://github.com/vulnquest58/origintrace/security/advisories/new

See [SECURITY.md](SECURITY.md) for scope, response targets, and what to include.

## Help spread the word

If origintrace is useful to you:

- Star the repository.
- Share the release with your team, community, or a relevant mailing list.
- Write a reproducible workflow, benchmark, or false-positive analysis.
- Present it at a meetup or conference with a link back to the repository.
- Cite the project and the evidence you used in writeups.
- Send corrections when a claim or dataset no longer matches reality.

The [community launch kit](docs/launch-kit.md) contains short descriptions,
channel-specific drafts, and claim guardrails. Please follow each community's
rules and disclose your affiliation when you post.

## Recognition

Contributors are credited in release notes and pull request history. There is no
CLA. Contributions are accepted under the repository's MIT license.

## Questions

Use [GitHub Discussions](https://github.com/vulnquest58/origintrace/discussions)
for usage questions, design ideas, workflows, and show-and-tell posts. Use issues
for reproducible bugs and scoped feature requests.
