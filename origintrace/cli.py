"""Command line interface.

Three verbs, no more:

    origintrace example.com              # find the origin
    origintrace example.com --json       # machine-readable
    origintrace --explain 203.0.113.9 -d example.com

The scope warning is printed to stderr once per run and is not suppressible.
This tool is used against production systems; making that reminder optional
would be the wrong default.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from origintrace import (__version__, automation, datasets, discover, intel,
                       pipeline, report, rules, runtime, sources)
from origintrace.models import ScanContext
from origintrace.target import Target

BANNER = f"origintrace {__version__} - evidence-first origin intelligence"

SCOPE_NOTICE = (
    "Only use this against systems you are authorised to test. "
    "Every request is a plain GET; nothing is exploited."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="origintrace",
        description=BANNER,
        epilog=SCOPE_NOTICE,
    )
    parser.add_argument("target", nargs="?",
                        help="domain or URL to investigate (e.g. example.com, "
                             "https://example.com:8443)")
    parser.add_argument("-d", "--domain", default="",
                        help="target domain or URL when the positional is an IP")

    mode = parser.add_argument_group("output")
    mode.add_argument("--json", action="store_true",
                      help="emit JSON instead of the console view")
    mode.add_argument("--jsonl", action="store_true",
                      help="emit one JSON object per candidate")
    mode.add_argument("--csv", action="store_true", dest="csv_output",
                      help="emit a CSV candidate table")
    mode.add_argument("--html", action="store_true", dest="html_output",
                      help="emit a self-contained HTML report")
    mode.add_argument("--markdown", action="store_true",
                      help="emit a Markdown report")
    mode.add_argument("--httpx", action="store_true", dest="httpx_output",
                      help="emit candidate URLs for httpx")
    mode.add_argument("--nuclei", action="store_true", dest="nuclei_output",
                      help="emit candidate URLs for nuclei -l")
    mode.add_argument("--save", metavar="DIR",
                      help="write JSON and Markdown into DIR")
    mode.add_argument("--quiet", action="store_true",
                      help="suppress the console report and progress lines")
    mode.add_argument("--why-not", action="store_true", dest="why_not",
                      help="explain the missing signals when no origin is found")
    mode.add_argument("--fail-on", choices=("auto", "never", "origin",
                                            "candidate"),
                      default="auto",
                      help="exit 2 when the chosen condition is present; auto "
                           "keeps the historical 0/1 result")
    mode.add_argument("-v", "--verbose", action="store_true",
                      help="show every candidate and note")
    mode.add_argument("--explain", metavar="IP",
                      help="explain the score of one IP from a previous run")

    behaviour = parser.add_argument_group("behaviour")
    behaviour.add_argument("--sub", action="append", default=[],
                           metavar="NAME", help="extra subdomain hint (repeatable)")
    behaviour.add_argument("--hints", action="store_true",
                           help="also try the built-in subdomain hints")
    behaviour.add_argument("--no-tls", action="store_true",
                           help="skip certificate identity checks")
    behaviour.add_argument("--no-tlsfp", action="store_true",
                           help="skip TLS stack fingerprint comparison")
    behaviour.add_argument("--jarm", action="store_true",
                           help="run the active JARM-style TLS fingerprint "
                                "(ten crafted ClientHellos per host)")
    behaviour.add_argument("--no-favicon", action="store_true",
                           help="skip favicon comparison")
    behaviour.add_argument("--no-asn", action="store_true",
                           help="skip ASN/hosting enrichment through Team "
                                "Cymru DNS")
    behaviour.add_argument("--extended", action="store_true",
                           help="also run the advanced passive sources "
                                "(SPF, DMARC, robots, sitemap, CSP, wayback, "
                                "reverse-IP, certificate SAN expansion)")
    behaviour.add_argument("--all", action="store_true", dest="all_techniques",
                           help="enable every technique: --extended and --hints")
    behaviour.add_argument("--passive", "--no-probe", action="store_true",
                           dest="passive",
                           help="never send requests to the target or candidates; "
                                "use DNS and third-party passive sources only")
    behaviour.add_argument("--proxy", default="",
                           metavar="URL",
                           help="send HTTP source and validation traffic through "
                                "this proxy (raw JARM/TLS probes are skipped)")
    behaviour.add_argument("--jitter", type=float, default=0.0,
                           metavar="SECONDS",
                           help="add up to this random delay before each request")
    behaviour.add_argument("--rate-limit", type=float, default=0.0,
                           metavar="RPS",
                           help="cap outbound requests per second (0 disables)")
    behaviour.add_argument("--cache-ttl", type=float, default=0.0,
                           metavar="SECONDS",
                           help="reuse HTTP and DNS answers for this long in one run")
    behaviour.add_argument("--source-timeout", type=float, default=0.0,
                           metavar="SECONDS",
                           help="override the timeout for third-party sources")
    behaviour.add_argument("--fast", action="store_true",
                           help="use a lighter profile: fewer candidates, "
                                "shorter source timeout, no favicon/TLS-stack/JARM")
    behaviour.add_argument("--deep", action="store_true",
                           help="corroborate matches on up to two secondary "
                                "paths from the public site")
    behaviour.add_argument("--plugins", action="store_true",
                           help="load Python sources from ORIGINTRACE_PLUGINS "
                                "and the origintrace.sources entry point")
    behaviour.add_argument("--source-dir", action="append", default=[],
                           metavar="DIR",
                           help="load declarative YAML sources from DIR "
                                "(repeatable)")
    behaviour.add_argument("--jarm-timeout", type=float, default=4.0,
                           metavar="SECONDS",
                           help="per-connection timeout for active JARM probes "
                                "(default 4)")
    behaviour.add_argument("--progress", action="store_true",
                           help="stream each source's result as it completes")
    behaviour.add_argument("--timeout", type=float, default=8.0,
                           help="per-request timeout in seconds (default 8)")
    behaviour.add_argument("--max", type=int, default=40, dest="max_candidates",
                           help="cap on candidates to validate (default 40)")
    behaviour.add_argument("--max-hosts", type=int, default=300,
                           dest="max_hostnames",
                           help="cap on discovered hostnames to resolve "
                                "(default 300; 0 disables the cap)")
    behaviour.add_argument("--workers", type=int, default=6,
                           help="concurrent candidate validation workers "
                                "(default 6)")

    automation_group = parser.add_argument_group("automation")
    automation_group.add_argument("-l", "--list", metavar="FILE", dest="target_list",
                            help="scan targets from FILE (one per line; "
                                 "blank lines and # comments are ignored)")
    automation_group.add_argument("--state", metavar="FILE",
                            help="JSON state file (default: "
                                 f"{automation.DEFAULT_STATE})")
    automation_group.add_argument("--resume", action="store_true",
                            help="skip targets already completed in the state")
    automation_group.add_argument("--watch", nargs="?", type=float, const=300.0,
                            metavar="SECONDS",
                            help="repeat the scan every SECONDS (default 300); "
                                 "Ctrl-C stops cleanly")
    automation_group.add_argument("--diff", action="store_true",
                            help="show changes since the previous state entry")
    automation_group.add_argument("--webhook", metavar="URL",
                            help="POST a JSON event after each target")
    automation_group.add_argument("--webhook-on-change", action="store_true",
                            help="only POST when --diff found a change")

    extra = parser.add_argument_group("extras")
    extra.add_argument("--rules", action="store_true",
                       help="identify the stack from the rule library")
    extra.add_argument("--probe-rules", action="store_true",
                       help="REQUEST the rules' probe paths (sends traffic; off "
                            "by default)")
    extra.add_argument("--list-rules", action="store_true",
                       help="print the loaded rule library and exit")
    extra.add_argument("--datasets", action="store_true",
                       help="print dataset counts and exit")
    extra.add_argument("--update-datasets", action="store_true",
                       help="refresh Cloudflare/Fastly/CloudFront ranges into "
                            "the user data directory and exit")
    extra.add_argument("--list-sources", action="store_true",
                       help="print passive sources and their credential needs")
    extra.add_argument("--version", action="version", version=BANNER)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.datasets:
        info = intel.dataset_info()
        for name, count in info.items():
            print(f"{name:<16} {count}")
        return 0

    if args.update_datasets:
        _configure_runtime(args)
        result = datasets.update()
        for name in result["updated"]:
            print(f"updated {name:<14} {result['counts'][name]} range(s)")
        for failure in result["failed"]:
            print(f"failed  {failure}", file=sys.stderr)
        print(f"dataset {result['path']}")
        return 0 if result["updated"] else 1

    if args.list_rules:
        loaded = rules.load_rules()
        print(f"{len(loaded)} rule(s)")
        for rule in sorted(loaded, key=lambda r: (r.category, r.name)):
            print(f"  {rule.category:<14} {rule.name:<24} "
                  f"{len(rule.probes)} probe(s)")
        return 0

    if args.list_sources:
        catalog = discover.source_catalog()
        default_names = {source.name for source in discover.DEFAULT_SOURCES}
        baseline_names = {
            source.name for source in sources.PASSIVE_SOURCES
            if source.collect is None
        }
        sections = (
            (
                "Default passive sources",
                [row for row in catalog if row[0] in default_names],
            ),
            (
                "Extended passive sources (--extended)",
                [row for row in catalog
                 if row[0] not in default_names and row[0] not in baseline_names],
            ),
            (
                "Baseline-derived sources (headers / HTML)",
                [row for row in catalog if row[0] in baseline_names],
            ),
        )
        print(f"{len(catalog)} passive source(s)")
        for heading, entries in sections:
            print(f"\n{heading} ({len(entries)}):")
            for name, purpose, requires in entries:
                access = f"key: {requires}" if requires else "keyless"
                print(f"  {name:<18} {access:<22} {purpose}")
        print("\nOptional subdomain hints: --sub NAME or --hints "
              "(not counted as passive sources).")
        return 0

    targets: list[str] = []
    if args.target_list:
        listing = Path(args.target_list)
        if not listing.is_file():
            print(f"cannot read {args.target_list}: not a file", file=sys.stderr)
            return 2
        try:
            targets.extend(automation.read_targets(listing))
        except (OSError, UnicodeError) as exc:
            print(f"cannot read {args.target_list}: {exc}", file=sys.stderr)
            return 2
    raw = (args.domain or args.target or "").strip()
    if raw:
        targets.insert(0, raw)
    normalised: list[str] = []
    for value in targets:
        target = _normalise_target(value)
        if target and target not in normalised:
            normalised.append(target)
    if not normalised:
        parser.print_help()
        return 2

    print(SCOPE_NOTICE, file=sys.stderr)
    _configure_runtime(args)
    options = _build_options(args)

    use_state = bool(
        args.state or args.resume or args.diff or args.watch
        or args.webhook_on_change
    )
    state_path = Path(args.state or automation.DEFAULT_STATE)
    state = automation.load_state(state_path) \
        if use_state else {"version": automation.STATE_VERSION, "targets": {}}

    any_origin = False
    any_auto_origin = False
    any_candidate = False
    batch_json: list = []
    collect_json = args.json and len(normalised) > 1 and args.watch is None
    first_pass = True

    try:
        while True:
            for target in normalised:
                if args.resume and first_pass and target in state.get(
                        "targets", {}):
                    previous = state["targets"][target]
                    stored_best = (previous or {}).get("best") or {}
                    if not isinstance(stored_best, dict):
                        stored_best = {}
                    stored_type = stored_best.get("type")
                    any_origin = any_origin or stored_type in (
                        "EXPOSED_ORIGIN", "PROTECTED_ORIGIN",
                        "HOSTING_ORIGIN", "SHADOW_ORIGIN",
                    )
                    any_auto_origin = any_auto_origin or stored_type in (
                        "EXPOSED_ORIGIN", "PROTECTED_ORIGIN",
                        "HOSTING_ORIGIN",
                    )
                    any_candidate = any_candidate or any(
                        row.get("type") != "REJECTED"
                        for row in (previous or {}).get("verdicts", [])
                        if isinstance(row, dict)
                    )
                    if not args.quiet:
                        print(f"{target}: resumed (already scanned)",
                              file=sys.stderr)
                    continue

                context = _scan_target(target, args, options)
                best = context.best
                best_type = best.origin_type.value if best else ""
                origin_found = best_type in (
                    "EXPOSED_ORIGIN", "PROTECTED_ORIGIN",
                    "HOSTING_ORIGIN", "SHADOW_ORIGIN",
                )
                any_origin = any_origin or origin_found
                any_auto_origin = any_auto_origin or best_type in (
                    "EXPOSED_ORIGIN", "PROTECTED_ORIGIN", "HOSTING_ORIGIN",
                )
                any_candidate = any_candidate or any(
                    verdict.origin_type.value != "REJECTED"
                    for verdict in context.verdicts
                )

                previous = state.get("targets", {}).get(target)
                if use_state:
                    current = automation.record(state, context)
                    automation.save_state(state_path, state)
                else:
                    current = {**automation.snapshot(context),
                               "previous": previous}
                changes = automation.diff(previous, current)

                if args.diff or args.watch is not None:
                    if changes:
                        print(f"[{target}] changes since last scan:",
                              file=sys.stderr)
                        for change in changes:
                            print(f"  {change}", file=sys.stderr)
                    elif previous:
                        print(f"[{target}] no changes since last scan",
                              file=sys.stderr)

                if args.webhook:
                    if not args.webhook_on_change or changes:
                        payload = automation.event(
                            context, current, changes, report.as_json(context))
                        delivered = automation.post_webhook(
                            args.webhook, payload,
                            timeout=args.source_timeout or 10.0)
                        print(
                            f"[{target}] webhook "
                            f"{'delivered' if delivered else 'failed'}",
                            file=sys.stderr,
                        )

                if collect_json:
                    batch_json.append(context.to_dict())
                    if args.save:
                        written = report.save(context, Path(args.save))
                        if not args.quiet:
                            print(f"saved: {written['json']}", file=sys.stderr)
                            print(f"saved: {written['markdown']}",
                                  file=sys.stderr)
                    if args.why_not:
                        print(report.why_not(context), file=sys.stderr)
                else:
                    _render(context, args, options)

                if args.explain:
                    destination = (sys.stderr if collect_json
                                   or _machine_output(args) else sys.stdout)
                    print(pipeline.explain_candidate(context, args.explain),
                          file=destination)

            first_pass = False
            if args.watch is None:
                break
            if not args.quiet:
                print(f"watching every {args.watch:g}s; Ctrl-C stops",
                      file=sys.stderr)
            time.sleep(max(5.0, args.watch))
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)

    if collect_json:
        print(json.dumps(batch_json, indent=2, ensure_ascii=False))

    return _exit_code(args.fail_on, any_origin, any_auto_origin,
                      any_candidate)

def _normalise_target(value: str) -> str:
    try:
        return Target.parse(value).display
    except ValueError:
        return ""


def _configure_runtime(args) -> None:
    source_timeout = args.source_timeout or (4.0 if args.fast else 0.0)
    runtime.configure(
        passive=args.passive,
        proxy=args.proxy,
        jitter=args.jitter,
        rate_limit=args.rate_limit,
        cache_ttl=args.cache_ttl,
        source_timeout=source_timeout,
    )


def _build_options(args) -> pipeline.Options:
    timeout = min(args.timeout, 6.0) if args.fast else args.timeout
    max_candidates = min(args.max_candidates, 15) if args.fast \
        else args.max_candidates
    if args.fast:
        max_hostnames = (min(args.max_hostnames, 150)
                         if args.max_hostnames > 0 else 150)
    else:
        max_hostnames = args.max_hostnames
    validate_workers = max(args.workers, 10) if args.fast else args.workers
    return pipeline.Options(
        tls=not args.no_tls,
        tlsfp=not args.no_tlsfp and not args.fast,
        jarm=args.jarm and not args.fast,
        jarm_timeout=args.jarm_timeout,
        favicon=not args.no_favicon and not args.fast,
        asn=not args.no_asn,
        extended=args.extended or args.all_techniques,
        passive=args.passive,
        corroborate=args.deep,
        plugins=args.plugins,
        source_dirs=list(args.source_dir or []),
        subdomains=list(args.sub or []),
        use_hints=args.hints or args.all_techniques,
        timeout=timeout,
        max_candidates=max_candidates,
        max_hostnames=max_hostnames,
        validate_workers=validate_workers,
        progress=(_progress_printer()
                  if args.progress and not args.quiet else None),
    )


def _scan_target(target: str, args, options: pipeline.Options) -> ScanContext:
    context = ScanContext(target=target)
    pipeline.run(context, options)
    if args.rules or args.probe_rules:
        if args.passive:
            context.warn("rules skipped: passive mode forbids target requests")
        else:
            _apply_rules(context, allow_probes=args.probe_rules,
                         timeout=options.timeout)
    return context


def _machine_output(args) -> bool:
    return any((
        args.json, args.jsonl, args.csv_output, args.html_output,
        args.httpx_output, args.nuclei_output, args.markdown,
    ))


def _render(context: ScanContext, args, options=None) -> None:
    machine = _machine_output(args)
    if args.jsonl:
        text = report.as_jsonl(context)
        if text:
            print(text)
    elif args.csv_output:
        sys.stdout.write(report.as_csv(context))
    elif args.html_output:
        print(report.as_html(context))
    elif args.httpx_output:
        text = report.as_httpx(context)
        if text:
            print(text)
    elif args.nuclei_output:
        text = report.as_nuclei(context)
        if text:
            print(text)
    elif args.json:
        print(report.as_json(context))
    elif args.markdown:
        print(report.as_markdown(context))
    elif not args.quiet:
        print(report.console(context, verbose=args.verbose))

    if args.why_not:
        destination = sys.stderr if machine else sys.stdout
        print(report.why_not(context), file=destination)

    if args.save:
        written = report.save(context, Path(args.save))
        if not args.quiet:
            destination = sys.stderr if machine else sys.stdout
            print(f"saved: {written['json']}", file=destination)
            print(f"saved: {written['markdown']}", file=destination)


def _exit_code(mode: str, any_origin: bool, any_auto_origin: bool,
               any_candidate: bool) -> int:
    if mode == "never":
        return 0
    if mode == "origin":
        return 2 if any_origin else 0
    if mode == "candidate":
        return 2 if any_candidate else 0
    return 0 if any_auto_origin else 1


def _progress_printer():
    """Stream one line per completed step to stderr.

    stderr keeps stdout clean for ``--json``, so a pipeline can consume the
    report while a human still sees progress.
    """
    def reporter(stage: str, message: str) -> None:
        print(f"  [{stage:<12}] {message}", file=sys.stderr, flush=True)
    return reporter


def _apply_rules(context: ScanContext, allow_probes: bool,
                 timeout: float = 8.0) -> None:
    """Identify the stack from the baseline, optionally probing endpoints."""
    loaded = rules.load_rules()
    if not loaded:
        context.warn("no rules loaded")
        return

    base = context.base_url
    from origintrace import probe

    response = probe.baseline(base, timeout=timeout)
    detections = rules.detect(loaded, response.headers, response.body)
    context.stats["stack_detected"] = len(detections)

    for detection in detections[:6]:
        context.warn(
            f"stack: {detection.rule} "
            f"({detection.confidence * 100:.0f}% - {', '.join(detection.signals[:2])})"
        )

    if not allow_probes:
        if detections:
            context.warn(
                "probe rules not sent (use --probe-rules to request known paths)"
            )
        return

    by_name = {rule.name: rule for rule in loaded}
    for detection in detections[:4]:
        rule = by_name.get(detection.rule)
        if rule is None:
            continue
        for finding in rules.probe_rules(rule, base):
            context.add_finding(finding)


if __name__ == "__main__":
    raise SystemExit(main())
