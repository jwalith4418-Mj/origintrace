"""Optional source plugins, loaded only when the operator asks for them.

A plugin can be a Python module that declares collectors with
:func:`plugin_source`, or a YAML file that describes a simple HTTP feed. Both
use the same passive-source contract as the built-in list: a collector receives
a domain and yields ``(value, detail)`` pairs, where ``value`` is a hostname or
an IP address.

Plugins are never imported by a normal scan. Importing arbitrary code because a
tool was installed is a supply-chain surprise, and a YAML feed still makes a
third-party request that should be a deliberate choice.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import importlib.util
import ipaddress
import os
import re
from pathlib import Path
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence
from urllib.parse import quote

from origintrace.sources import (
    MAX_NAMES_PER_SOURCE,
    PassiveSource,
    _clean,
    _http,
)

#: Name -> (collector, purpose). Populated by the decorator in imported modules.
_DECLARED: Dict[str, PassiveSource] = {}
_LOADED = False
_HOST_RE = re.compile(r"(?<![a-z0-9.-])([a-z0-9][a-z0-9.-]*\.[a-z]{2,63})(?![a-z0-9.-])",
                      re.I)


def plugin_source(name: str, purpose: str = "",
                  requires: str = "",
                  target_facing: bool = False):
    """Decorator used by Python plugins to declare a collector.

    Example::

        from origintrace.plugins import plugin_source

        @plugin_source("my-feed", purpose="internal passive-DNS mirror")
        def collect(domain):
            yield "origin.example.net", "my-feed: mirrored record"
    """
    def register(function: Callable[..., Iterable]) -> Callable[..., Iterable]:
        _DECLARED[name] = PassiveSource(
            name=name,
            purpose=purpose or "plugin source",
            collect=function,
            requires=requires,
            target_facing=target_facing,
        )
        return function
    return register


def _import_file(path: Path) -> None:
    module_name = f"origintrace_plugin_{abs(hash(str(path.resolve())))}"
    spec = importlib.util.spec_from_file_location(module_name, str(path))
    if spec is None or spec.loader is None:
        return
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    hook = getattr(module, "register", None)
    if callable(hook):
        hook(sys_modules_hook())


def sys_modules_hook():
    """Small object exposing the decorator for modules that prefer explicit use."""
    class _Hook:
        @staticmethod
        def source(*args, **kwargs):
            return plugin_source(*args, **kwargs)
    return _Hook()


def _load_python_plugins() -> None:
    global _LOADED
    if _LOADED:
        return
    _LOADED = True

    raw_plugins = os.environ.get("ORIGINTRACE_PLUGINS", "")
    for entry in re.split(r"[,;\n]", raw_plugins):
        entry = entry.strip()
        if not entry:
            continue
        path = Path(entry).expanduser()
        try:
            if path.is_dir():
                for file in sorted(path.glob("*.py")):
                    if not file.name.startswith("_"):
                        _import_file(file)
            elif path.is_file():
                _import_file(path)
            else:
                module = importlib.import_module(entry)
                hook = getattr(module, "register", None)
                if callable(hook):
                    hook(sys_modules_hook())
        except Exception:  # noqa: BLE001 - one broken plugin is not fatal
            continue

    try:
        discovered = importlib.metadata.entry_points()
        if hasattr(discovered, "select"):
            points = discovered.select(group="origintrace.sources")
        else:  # Python 3.9
            points = discovered.get("origintrace.sources", [])
        for point in points:
            try:
                loaded = point.load()
                if callable(loaded) and not isinstance(loaded, type):
                    loaded(sys_modules_hook())
            except Exception:  # noqa: BLE001
                continue
    except Exception:  # noqa: BLE001
        pass


def _json_path(data, path: str):
    value = data
    for part in (path or "").split("."):
        if not part:
            continue
        if isinstance(value, list):
            try:
                value = value[int(part)]
            except (ValueError, IndexError):
                return None
        elif isinstance(value, dict):
            value = value.get(part)
        else:
            return None
    return value


def _values_from_yaml(data, spec: dict) -> Iterator[str]:
    records_path = str(spec.get("records_path") or "")
    field = str(spec.get("value_path") or spec.get("host_field") or "host")
    records = _json_path(data, records_path) if records_path else data
    if isinstance(records, dict):
        records = records.get("items") or records.get("data") or [records]
    if not isinstance(records, list):
        return
    for record in records[:MAX_NAMES_PER_SOURCE]:
        if isinstance(record, str):
            yield record
        elif isinstance(record, dict):
            value = _json_path(record, field)
            if isinstance(value, list):
                for item in value[:3]:
                    yield str(item)
            elif value:
                yield str(value)


def _yaml_collector(spec: dict) -> Callable[[str], Iterator]:
    template = str(spec.get("url") or "")
    fmt = str(spec.get("format") or "text").lower()
    headers = {str(k): str(v) for k, v in (spec.get("headers") or {}).items()}
    key_env = str(spec.get("key_env") or "")
    allow_root = bool(spec.get("allow_root", False))
    detail = str(spec.get("detail") or spec.get("name") or "plugin")

    def collect(domain: str) -> Iterator:
        if key_env and not os.environ.get(key_env):
            return
        url = template.format(domain=quote(domain))
        body = _http(url, headers=headers)
        if not body:
            return
        values: Iterable[str]
        if fmt in ("json", "jsonl"):
            import json
            try:
                if fmt == "jsonl":
                    data = [json.loads(line) for line in body.splitlines()
                            if line.strip()]
                else:
                    data = json.loads(body)
            except ValueError:
                return
            values = _values_from_yaml(data, spec)
        else:
            text_values: List[str] = []
            for line in body.splitlines():
                line = line.split("#", 1)[0].strip()
                if line:
                    text_values.extend(_HOST_RE.findall(line))
            values = text_values
        for value in values:
            value = str(value).strip()
            try:
                ipaddress.ip_address(value)
                yield value, f"{detail}: listed address"
                continue
            except ValueError:
                pass
            cleaned = _clean(value, domain, allow_root=allow_root)
            if cleaned:
                yield cleaned, f"{detail}: listed hostname"
    return collect


def load_yaml_sources(directories: Sequence[str]) -> List[PassiveSource]:
    """Load ``*.yaml``/``*.yml`` feeds from explicit directories."""
    import yaml

    loaded: List[PassiveSource] = []
    for directory in directories:
        root = Path(directory).expanduser()
        if not root.is_dir():
            continue
        for path in sorted(root.glob("*.y*ml")):
            try:
                spec = yaml.safe_load(path.read_text(encoding="utf-8"))
            except (OSError, ValueError, yaml.YAMLError):
                continue
            if isinstance(spec, dict):
                specs = spec.get("sources") or [spec]
            else:
                specs = spec
            if not isinstance(specs, list):
                continue
            for item in specs:
                if not isinstance(item, dict) or not item.get("name") \
                        or not item.get("url"):
                    continue
                name = str(item["name"]).strip()
                loaded.append(PassiveSource(
                    name=name,
                    purpose=str(item.get("purpose") or f"custom feed {name}"),
                    collect=_yaml_collector(item),
                    requires=str(item.get("requires") or ""),
                    target_facing=bool(item.get("target_facing", False)),
                ))
    return loaded


def load_sources(directories: Sequence[str] = ()) -> List[PassiveSource]:
    """Return declared Python sources plus YAML feeds."""
    _load_python_plugins()
    return list(_DECLARED.values()) + load_yaml_sources(directories)
