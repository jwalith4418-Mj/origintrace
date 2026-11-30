"""Refresh the small, high-value CDN ranges from public feeds.

The bundled dataset is deliberately conservative and static. This updater adds
the ranges that change often (Cloudflare, Fastly, CloudFront) without making a
normal scan depend on the network. Output goes to a user-level file, never into
the installed package.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

from origintrace import intel, runtime

CLOUDFLARE_V4 = "https://www.cloudflare.com/ips-v4"
CLOUDFLARE_V6 = "https://www.cloudflare.com/ips-v6"
FASTLY = "https://api.fastly.com/public-ip-list"
CLOUDFRONT = "https://ip-ranges.amazonaws.com/ip-ranges.json"


class _Client:
    def __init__(self, timeout: float) -> None:
        self.timeout = timeout

    def __enter__(self):
        import httpx

        policy = runtime.current()
        self._client = httpx.Client(
            timeout=policy.source_timeout or self.timeout,
            trust_env=False,
            proxy=policy.proxy or None,
            headers={"User-Agent": policy.user_agent
                     or "origintrace-dataset-updater/1"},
        )
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._client.close()

    def get(self, url: str):
        runtime.wait()
        response = self._client.get(url)
        response.raise_for_status()
        return response


def _cloudflare(client: _Client) -> List[str]:
    values: List[str] = []
    for url in (CLOUDFLARE_V4, CLOUDFLARE_V6):
        for line in client.get(url).text.splitlines():
            line = line.strip()
            if line:
                values.append(line)
    return values


def _fastly(client: _Client) -> List[str]:
    data = client.get(FASTLY).json()
    values = list(data.get("addresses") or [])
    values.extend(data.get("ipv6_addresses") or [])
    return [str(value) for value in values if value]


def _cloudfront(client: _Client) -> List[str]:
    data = client.get(CLOUDFRONT).json()
    values: List[str] = []
    for row in data.get("prefixes") or []:
        if row.get("service") == "CLOUDFRONT" and row.get("ip_prefix"):
            values.append(str(row["ip_prefix"]))
    for row in data.get("ipv6_prefixes") or []:
        if row.get("service") == "CLOUDFRONT" and row.get("ipv6_prefix"):
            values.append(str(row["ipv6_prefix"]))
    return values


_FETCHERS = {
    "Cloudflare": _cloudflare,
    "Fastly": _fastly,
    "CloudFront": _cloudfront,
}


def _write(path: Path, data: Dict[str, List[str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".cdn-", suffix=".tmp",
                                     dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def update(path: Optional[Path] = None, timeout: float = 20.0) -> Dict[str, object]:
    """Fetch the supported feeds and merge them by provider.

    Returns a small report rather than raising: a blocked feed should not stop
    the other two, and the caller can show exactly what succeeded.
    """
    target = Path(path or intel.SUPPLEMENT_FILE)
    existing: Dict[str, List[str]] = {}
    if target.is_file():
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                existing = {
                    str(name): [str(item) for item in values]
                    for name, values in raw.items()
                    if isinstance(values, list)
                }
        except (OSError, ValueError):
            existing = {}

    results: Dict[str, object] = {"path": str(target), "updated": [],
                                  "failed": [], "counts": {}}
    with _Client(timeout) as client:
        for name, fetcher in _FETCHERS.items():
            try:
                ranges = fetcher(client)
            except Exception as exc:  # noqa: BLE001
                results["failed"].append(f"{name}: {type(exc).__name__}")
                continue
            if not ranges:
                results["failed"].append(f"{name}: empty feed")
                continue
            merged = list(dict.fromkeys(existing.get(name, []) + ranges))
            existing[name] = merged
            results["updated"].append(name)
            results["counts"][name] = len(merged)

    if results["updated"]:
        _write(target, existing)
        intel.refresh_cdn_cache()
    return results
