"""Batch runs, resumable state, change detection and webhooks.

The scanner itself is intentionally single-target: one scan is one network
story. This module adds the boring, reliable layer around it so a bug-bounty
hunter can run a list overnight, resume after a crash, see what changed, and
send the result to a chat hook without writing a wrapper script.

State is a small JSON document keyed by target. It stores only the conclusions,
not every response body: the file stays reviewable, shareable and cheap to
commit to a private repo.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from origintrace import runtime
from origintrace.models import ScanContext

STATE_VERSION = 1
DEFAULT_STATE = "origintrace-state.json"


def load_state(path: Path) -> Dict:
    """Load a state file, returning an empty document on any problem.

    A corrupt state file must not stop a scan. It is renamed out of the way so
    the next write starts clean and the old evidence is still recoverable.
    """
    if not path.exists():
        return {"version": STATE_VERSION, "targets": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        backup = path.with_suffix(path.suffix + ".corrupt")
        try:
            path.replace(backup)
        except OSError:
            pass
        return {"version": STATE_VERSION, "targets": {}}
    if not isinstance(data, dict) or not isinstance(data.get("targets"), dict):
        return {"version": STATE_VERSION, "targets": {}}
    targets = {
        str(name): snapshot for name, snapshot in data["targets"].items()
        if isinstance(snapshot, dict)
    }
    for snapshot in targets.values():
        if not isinstance(snapshot.get("best"), dict):
            snapshot["best"] = None
        snapshot["verdicts"] = [
            row for row in (snapshot.get("verdicts") or [])
            if isinstance(row, dict)
        ]
    data["targets"] = targets
    data.setdefault("version", STATE_VERSION)
    return data


def save_state(path: Path, state: Dict) -> None:
    """Write state atomically with LF endings."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".origintrace-", suffix=".tmp",
                                     dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(state, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def snapshot(context: ScanContext) -> Dict:
    """Condense a finished scan into the part worth remembering."""
    best = context.best
    best_row = None
    if best is not None:
        best_row = {
            "ip": best.candidate.ip,
            "type": best.origin_type.value,
            "score": round(best.score, 4),
            "confidence": round(best.confidence, 1),
            "reasons": list(best.reasons[:6]),
        }
    verdicts = sorted(
        (
            {
                "ip": verdict.candidate.ip,
                "type": verdict.origin_type.value,
                "score": round(verdict.score, 4),
                "confidence": round(verdict.confidence, 1),
            }
            for verdict in context.verdicts
        ),
        key=lambda row: (-row["score"], row["ip"]),
    )
    return {
        "target": context.target,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "best": best_row,
        "verdicts": verdicts,
        "discovered": int(context.stats.get("discovered", 0)),
        "edges": int(context.stats.get("edge_nodes", 0)),
        "source_errors": int(context.stats.get("source_errors", 0)),
    }


def record(state: Dict, context: ScanContext) -> Dict:
    """Store a new snapshot and return it."""
    current = snapshot(context)
    targets = state.setdefault("targets", {})
    previous = targets.get(context.target)
    current["scan_count"] = int((previous or {}).get("scan_count", 0)) + 1
    targets[context.target] = current
    state["version"] = STATE_VERSION
    state["updated"] = current["scanned_at"]
    return {**current, "previous": previous}


def diff(previous: Optional[Dict], current: Dict) -> List[str]:
    """Human-readable changes between two snapshots.

    Scores are noisy, so a small delta is not reported; a type change, a new
    address, or a moved best candidate always is.
    """
    if not previous:
        best = current.get("best")
        if best:
            return [f"initial scan: {best['ip']} [{best['type']}] "
                    f"{best['confidence']:.0f}/100"]
        return [f"initial scan: {current.get('discovered', 0)} address(es), "
                "no origin verdict"]

    changes: List[str] = []
    old_best = previous.get("best") or {}
    new_best = current.get("best") or {}
    if old_best.get("ip") != new_best.get("ip"):
        changes.append(
            f"best candidate: {old_best.get('ip', 'none')} -> "
            f"{new_best.get('ip', 'none')}"
        )
    elif old_best.get("type") != new_best.get("type"):
        changes.append(
            f"verdict type: {old_best.get('type', 'none')} -> "
            f"{new_best.get('type', 'none')}"
        )
    elif old_best and new_best and \
            abs(float(new_best.get("score", 0)) -
                float(old_best.get("score", 0))) >= 0.05:
        changes.append(
            f"best score: {float(old_best.get('score', 0)):.2f} -> "
            f"{float(new_best.get('score', 0)):.2f}"
        )

    old_rows = {row["ip"]: row for row in previous.get("verdicts", [])}
    new_rows = {row["ip"]: row for row in current.get("verdicts", [])}
    for ip in sorted(set(new_rows) - set(old_rows)):
        row = new_rows[ip]
        changes.append(f"+ {ip} [{row['type']}] {row['confidence']:.0f}/100")
    for ip in sorted(set(old_rows) - set(new_rows)):
        changes.append(f"- {ip} (no longer observed)")
    for ip in sorted(set(old_rows) & set(new_rows)):
        old_row, new_row = old_rows[ip], new_rows[ip]
        if old_row.get("type") != new_row.get("type"):
            changes.append(
                f"~ {ip} type: {old_row.get('type')} -> {new_row.get('type')}"
            )
        elif abs(float(new_row.get("score", 0)) -
                 float(old_row.get("score", 0))) >= 0.05:
            changes.append(
                f"~ {ip} score: {float(old_row.get('score', 0)):.2f} -> "
                f"{float(new_row.get('score', 0)):.2f}"
            )

    old_edges = int(previous.get("edges", 0))
    new_edges = int(current.get("edges", 0))
    if old_edges != new_edges:
        changes.append(f"CDN edges: {old_edges} -> {new_edges}")

    return changes


def read_targets(path: Path) -> List[str]:
    """Read targets from a list file, one per line, ignoring blanks/comments."""
    targets: List[str] = []
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError:
        return targets
    for line in text.splitlines():
        value = line.split("#", 1)[0].strip()
        if not value:
            continue
        for part in value.replace(",", " ").split():
            if part not in targets:
                targets.append(part)
    return targets


def post_webhook(url: str, payload: Dict, timeout: float = 10.0) -> bool:
    """POST a JSON event. Returns False instead of failing the scan."""
    if not url:
        return False
    try:
        import httpx

        policy = runtime.current()
        runtime.wait()
        with httpx.Client(
                timeout=policy.source_timeout or timeout,
                trust_env=False,
                proxy=policy.proxy or None,
                headers={"User-Agent": policy.user_agent
                         or "origintrace-webhook/1"},
        ) as client:
            response = client.post(url, json=payload)
            return 200 <= response.status_code < 300
    except Exception:  # noqa: BLE001 - a hook must never break a scan
        return False


def event(context: ScanContext, current: Dict, changes: Iterable[str],
          report_json: str) -> Dict:
    """Build a stable webhook envelope."""
    return {
        "event": "scan.completed",
        "target": context.target,
        "snapshot": current,
        "changes": list(changes),
        "report": json.loads(report_json),
    }
