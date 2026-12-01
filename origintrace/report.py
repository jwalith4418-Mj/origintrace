"""Report rendering: console, JSON, Markdown, CSV, HTML and tool lists.

The console view is the product. A hunter should be able to read the verdict and
the reason for it without scrolling, so the layout puts the decision on the left
and the evidence underneath, and never prints more than a handful of candidate
rows — the rest are reachable with ``--verbose``.
"""

from __future__ import annotations

import csv
import html
import io
import json
import re
from pathlib import Path
from typing import Iterable, List, Optional

from origintrace.models import OriginType, ScanContext, Verdict
from origintrace.target import default_port

#: Order matters: the first type found wins the headline.
_HEADLINE_ORDER = [
    OriginType.EXPOSED_ORIGIN,
    OriginType.PROTECTED_ORIGIN,
    OriginType.SHADOW_ORIGIN,
    OriginType.HOSTING_ORIGIN,
]


def _badge(verdict: Verdict) -> str:
    mapping = {
        OriginType.EXPOSED_ORIGIN: "ORIGIN",
        OriginType.PROTECTED_ORIGIN: "PROTECTED",
        OriginType.SHADOW_ORIGIN: "SHADOW",
        OriginType.HOSTING_ORIGIN: "HOSTING",
        OriginType.EDGE_NODE: "CDN",
        OriginType.REJECTED: "rejected",
        OriginType.UNCERTAIN: "uncertain",
    }
    return mapping.get(verdict.origin_type, "?")


def console(context: ScanContext, verbose: bool = False,
            limit: int = 8) -> str:
    """Render the human view."""
    lines: List[str] = []
    best = context.best

    lines.append("")
    lines.append(f"  target    {context.target}")
    if context.baseline_title:
        lines.append(f"  baseline  {context.baseline_status} · "
                     f"{context.baseline_title[:60]}")
    elif context.baseline_status:
        lines.append(f"  baseline  {context.baseline_status}")

    discovered = context.stats.get("discovered", 0)
    edges = context.stats.get("edge_nodes", 0)
    lines.append(f"  found     {discovered} address(es), {edges} behind a CDN")

    if discovered and not edges:
        # No CDN in front means there is nothing to bypass. Saying "ORIGIN" here
        # would imply a bypass that did not happen, which is exactly the kind of
        # overclaim this tool exists to avoid.
        lines.append("            no CDN detected — these are the serving "
                     "addresses, not a bypass")

    if best and best.origin_type in _HEADLINE_ORDER:
        lines.append("")
        lines.append(f"  ORIGIN  {best.candidate.ip}   "
                     f"confidence {best.confidence:.0f}/100   "
                     f"[{_badge(best)}]")
        if best.candidate.asn:
            provider = best.candidate.as_org
            label = (f"{best.candidate.asn} · {provider}"
                     if provider and provider != best.candidate.asn
                     else best.candidate.asn)
            if best.candidate.hosting_type:
                label += f" ({best.candidate.hosting_type})"
            lines.append(f"          {label}")
        elif best.candidate.as_org:
            lines.append(f"          {best.candidate.as_org}")
        for reason in _top_reasons(best):
            lines.append(f"          {reason}")
    else:
        lines.append("")
        lines.append("  ORIGIN  not identified")
        if not discovered:
            lines.append("          no candidate addresses were discovered")
            lines.append("          try --extended for passive DNS and "
                         "certificate indexes")
        elif edges and edges >= discovered:
            lines.append("          only CDN edge addresses were discovered; "
                         "the origin is not exposed directly")
            lines.append("          try --extended, --jarm, or --hints; a keyed "
                         "passive-DNS source can help")
        else:
            lines.append("          candidates found but none matched strongly "
                         "enough to call an origin")
            if context.stats.get("candidate_cap_skipped"):
                lines.append("          raise --max to validate more candidates")
            elif context.stats.get("source_errors"):
                lines.append("          some sources failed; rerun with "
                             "--progress for details")
            else:
                lines.append("          try --extended or --jarm for more "
                             "evidence")

    rows = [v for v in context.verdicts
            if v.origin_type is not OriginType.REJECTED]
    if rows:
        lines.append("")
        lines.append("  candidates")
        for verdict in rows[:limit]:
            lines.append(
                f"    {verdict.candidate.ip:<16} {_badge(verdict):<10} "
                f"{verdict.confidence:5.0f}   "
                f"{_summary(verdict.candidate)}"
            )
        if len(rows) > limit and not verbose:
            lines.append(f"    … {len(rows) - limit} more (--verbose)")

    if context.findings:
        lines.append("")
        lines.append("  findings")
        for finding in context.findings[:limit]:
            mark = "!" if finding.confirmed else "?"
            lines.append(f"    {mark} [{finding.risk:<8}] {finding.path} "
                         f"({finding.status_code}) {finding.rule}")

    if context.warnings:
        lines.append("")
        for warning in context.warnings:
            lines.append(f"  note: {warning}")

    lines.append("")
    return "\n".join(lines)


def _top_reasons(verdict: Verdict, limit: int = 4) -> List[str]:
    """Only the strongest few reasons: a wall of evidence is not a reason."""
    positives = [r for r in verdict.reasons if r.startswith("+")]
    negatives = [r for r in verdict.reasons if r.startswith("-")]
    return (positives[:limit] + negatives[:2])


def _summary(candidate) -> str:
    bits = []
    kinds = [k for k in candidate.kinds()]
    for kind in kinds[:3]:
        bits.append(kind.value)
    if candidate.cdn_name:
        bits.insert(0, f"cdn:{candidate.cdn_name}")
    return " · ".join(bits)


def as_json(context: ScanContext) -> str:
    return json.dumps(context.to_dict(), indent=2, ensure_ascii=False)


def _row(verdict: Verdict, target: str = "") -> dict:
    candidate = verdict.candidate
    return {
        "target": target,
        "ip": candidate.ip,
        "type": verdict.origin_type.value,
        "score": round(verdict.score, 4),
        "confidence": round(verdict.confidence, 1),
        "asn": candidate.asn,
        "as_org": candidate.as_org,
        "hosting_type": candidate.hosting_type,
        "cdn": candidate.cdn_name,
        "waf": candidate.waf_name,
        "scheme": candidate.scheme,
        "port": candidate.port,
        "title": candidate.title,
        "cert_sans": list(candidate.cert_sans),
        "favicon_mmh3": candidate.favicon_mmh3,
        "header_order": candidate.header_order,
        "path_matches": list(candidate.path_matches),
        "evidence": [item.kind.value for item in candidate.evidence],
        "reasons": list(verdict.reasons),
    }


def as_jsonl(context: ScanContext, include_empty: bool = False) -> str:
    """One JSON object per verdict, suitable for streaming into other tools."""
    rows = [v for v in context.verdicts
            if include_empty or v.origin_type is not OriginType.REJECTED]
    return "\n".join(json.dumps(_row(verdict, context.target),
                                 ensure_ascii=False)
                     for verdict in rows)


def as_csv(context: ScanContext) -> str:
    """Spreadsheet-friendly summary, one row per non-rejected candidate."""
    output = io.StringIO()
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow([
        "target", "ip", "type", "confidence", "score", "asn", "as_org",
        "hosting_type", "cdn", "waf", "scheme", "port", "favicon_mmh3",
        "evidence",
    ])
    for verdict in context.verdicts:
        if verdict.origin_type is OriginType.REJECTED:
            continue
        candidate = verdict.candidate
        writer.writerow([
            context.target, candidate.ip, verdict.origin_type.value,
            f"{verdict.confidence:.1f}", f"{verdict.score:.4f}",
            candidate.asn, candidate.as_org, candidate.hosting_type,
            candidate.cdn_name, candidate.waf_name, candidate.scheme,
            candidate.port, candidate.favicon_mmh3,
            " ".join(item.kind.value for item in candidate.evidence),
        ])
    return output.getvalue()


def as_html(context: ScanContext) -> str:
    """A self-contained HTML report with no external assets."""
    best = context.best
    rows = []
    for verdict in context.verdicts:
        if verdict.origin_type is OriginType.REJECTED:
            continue
        candidate = verdict.candidate
        rows.append(
            "<tr>"
            f"<td><code>{html.escape(candidate.ip)}</code></td>"
            f"<td>{html.escape(_badge(verdict))}</td>"
            f"<td>{verdict.confidence:.0f}</td>"
            f"<td>{html.escape(candidate.as_org or candidate.asn or '')}</td>"
            f"<td>{html.escape(candidate.cdn_name or '')}</td>"
            f"<td>{html.escape(candidate.favicon_mmh3 or '')}</td>"
            "</tr>"
        )
    findings = "".join(
        f"<li><strong>{html.escape(item.risk)}</strong> "
        f"<code>{html.escape(item.path)}</code> "
        f"({html.escape(item.rule)}, {item.status_code})</li>"
        for item in context.findings
    )
    warnings = "".join(
        f"<li>{html.escape(note)}</li>" for note in context.warnings
    )
    verdict_line = "No origin identified."
    if best is not None and best.origin_type in _HEADLINE_ORDER:
        verdict_line = (
            f"{html.escape(best.origin_type.value)} at "
            f"<code>{html.escape(best.candidate.ip)}</code> "
            f"({best.confidence:.0f}/100)"
        )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>origintrace - {html.escape(context.target)}</title>
<style>
body{{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;max-width:960px;margin:2rem auto;padding:0 1rem;color:#1b1f24}}
h1{{font-size:1.35rem}} h2{{font-size:1rem;margin-top:2rem;border-bottom:1px solid #d0d7de}}
table{{border-collapse:collapse;width:100%}} th,td{{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #eaeef2}}
th{{background:#f6f8fa}} code{{background:#f6f8fa;padding:.1rem .25rem;border-radius:3px}}
.note{{color:#57606a}} ul{{padding-left:1.2rem}}
</style></head><body>
<h1>Origin report - {html.escape(context.target)}</h1>
<p class="note">Started {html.escape(context.started)} · {context.stats.get('discovered', 0)} address(es) · {context.stats.get('edge_nodes', 0)} CDN edge(s)</p>
<h2>Verdict</h2><p>{verdict_line}</p>
<h2>Candidates</h2>
<table><thead><tr><th>IP</th><th>Type</th><th>Confidence</th><th>ASN / org</th><th>CDN</th><th>Favicon mmh3</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="6">No candidates</td></tr>'}</tbody></table>
<h2>Findings</h2><ul>{findings or '<li>None</li>'}</ul>
<h2>Notes</h2><ul>{warnings or '<li>None</li>'}</ul>
</body></html>"""


def why_not(context: ScanContext, limit: int = 8) -> str:
    """Explain the gaps for the strongest candidates when no origin was found."""
    best = context.best
    if best is not None and best.origin_type in (
            OriginType.EXPOSED_ORIGIN, OriginType.PROTECTED_ORIGIN,
            OriginType.SHADOW_ORIGIN, OriginType.HOSTING_ORIGIN):
        return (f"origin identified: {best.candidate.ip} "
                f"[{best.origin_type.value}] {best.confidence:.0f}/100")
    rows = [verdict for verdict in context.verdicts
            if verdict.origin_type is not OriginType.REJECTED]
    if not rows:
        return "no candidate verdicts to explain"
    lines = [f"no origin identified; {len(rows)} candidate(s) explained"]
    for verdict in rows[:limit]:
        candidate = verdict.candidate
        kinds = {item.kind.value for item in candidate.evidence}
        content = {
            "vhost_identical", "content_similar", "title_match", "etag_match",
            "header_fingerprint_match", "header_order_match",
            "redirect_chain_match", "path_corroboration",
        }
        missing = []
        if not kinds & content:
            missing.append("no matching vhost content")
        if not any(kind.startswith("tls_") for kind in kinds):
            missing.append("no matching certificate")
        if not any(kind.startswith("favicon") for kind in kinds):
            missing.append("no favicon match")
        if candidate.cdn_name:
            missing.append(f"classified as CDN ({candidate.cdn_name})")
        if candidate.status_code == 0:
            missing.append("vhost unreachable")
        detail = "; ".join(missing) or "signals present but below threshold"
        lines.append(
            f"  {candidate.ip:<16} {verdict.confidence:5.0f}/100 "
            f"[{verdict.origin_type.value}] {detail}"
        )
    if len(rows) > limit:
        lines.append(f"  ... {len(rows) - limit} more candidate(s) omitted")
    return "\n".join(lines)


def as_httpx(context: ScanContext) -> str:
    """Newline-separated URLs for httpx, restricted to useful verdicts."""
    return "\n".join(_tool_urls(context))


def as_nuclei(context: ScanContext) -> str:
    """Newline-separated URLs accepted by nuclei's ``-l`` input."""
    return "\n".join(_tool_urls(context))


def _tool_urls(context: ScanContext) -> List[str]:
    urls = []
    for verdict in context.verdicts:
        if verdict.origin_type in (OriginType.REJECTED, OriginType.EDGE_NODE):
            continue
        candidate = verdict.candidate
        scheme = candidate.scheme or "https"
        port = candidate.port or default_port(scheme)
        host = f"[{candidate.ip}]" if ":" in candidate.ip else candidate.ip
        if port != default_port(scheme):
            host = f"{host}:{port}"
        urls.append(f"{scheme}://{host}")
    return urls


def as_markdown(context: ScanContext) -> str:
    """A report suitable for pasting into a ticket or a write-up."""
    best = context.best
    lines = [
        f"# Origin report — {context.target}",
        "",
        f"- Started: `{context.started}`",
        f"- Candidates: {context.stats.get('discovered', 0)}",
        f"- Behind CDN: {context.stats.get('edge_nodes', 0)}",
        "",
    ]

    if best and best.origin_type in _HEADLINE_ORDER:
        lines += [
            "## Verdict",
            "",
            f"**{best.origin_type.value}** at `{best.candidate.ip}` "
            f"(confidence {best.confidence:.0f}/100)",
            "",
            "| Signal | Contribution |",
            "| --- | --- |",
        ]
        for reason in best.reasons:
            text = reason.strip()
            if text.startswith(("+", "-")):
                mark = text[0]
                detail = text[1:].strip()
                match = re.match(r"(.+?) \(([\d.]+)\)$", detail)
                if match:
                    name, contribution = match.group(1), match.group(2)
                else:
                    name, contribution = detail, ""
                lines.append(f"| {mark} {name} | {contribution} |")
    else:
        lines += ["## Verdict", "", "No origin identified.", ""]
        if not context.stats.get("discovered", 0):
            lines.append("No candidate addresses were discovered. Try "
                         "`--extended` for passive DNS and certificate indexes.")
        elif context.stats.get("edge_nodes", 0) >= context.stats.get("discovered", 0):
            lines.append("Only CDN edge addresses were discovered; the origin "
                         "is not exposed directly. Try `--extended`, `--jarm`, "
                         "or a keyed passive-DNS source.")
        else:
            lines.append("Candidates were found but none matched strongly "
                         "enough. Try `--extended`, `--jarm`, or a higher `--max`.")
        lines.append("")

    lines += ["", "## Candidates", "",
              "| IP | Type | Confidence | CDN |", "| --- | --- | --- | --- |"]
    for verdict in context.verdicts:
        if verdict.origin_type is OriginType.REJECTED:
            continue
        lines.append(
            f"| `{verdict.candidate.ip}` | {verdict.origin_type.value} | "
            f"{verdict.confidence:.0f} | {verdict.candidate.cdn_name or '—'} |"
        )

    if context.findings:
        lines += ["", "## Findings", ""]
        for finding in context.findings:
            confidence = "confirmed" if finding.confirmed else "unconfirmed"
            lines.append(
                f"- **{finding.risk}** `{finding.path}` — {finding.rule} "
                f"({confidence}, {finding.status_code})"
            )

    if context.warnings:
        lines += ["", "## Notes", ""]
        lines += [f"- {warning}" for warning in context.warnings]

    return "\n".join(lines) + "\n"


def _safe_filename(value: str) -> str:
    """Keep report names inside the chosen directory on every platform."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value)).strip("._-")
    return (cleaned or "origintrace_report")[:120]


def save(context: ScanContext, directory: Path, stem: Optional[str] = None) -> dict:
    """Write both machine and human artefacts; returns the paths written."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    stem = _safe_filename(stem or f"origintrace_{context.target}")
    json_path = directory / f"{stem}.json"
    md_path = directory / f"{stem}.md"
    json_path.write_bytes(as_json(context).encode("utf-8"))
    md_path.write_bytes(as_markdown(context).encode("utf-8"))
    return {"json": str(json_path), "markdown": str(md_path)}
