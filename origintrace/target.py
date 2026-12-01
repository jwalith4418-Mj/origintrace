"""Target parsing and URL construction.

A target is more than a hostname: the same name can serve the public site on
443, a staging copy on 8443, or a plaintext service on 8080. The rest of the
tool needs one canonical representation so the baseline, vhost probes, TLS
handshakes, and reports all agree about where they are connecting.

Bare hostnames keep the historical HTTPS/443 default. An explicit scheme or
non-default port is preserved and appears in reports and state keys, so two
ports on the same host are not confused for one another.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

DEFAULT_PORTS = {"http": 80, "https": 443}

_HOST_RE = re.compile(r"^[^\s/\\@?#]+$")


def default_port(scheme: str) -> int:
    """Port implied by a scheme, defaulting to HTTPS for unknown values."""
    return DEFAULT_PORTS.get((scheme or "").lower(), 443)


def _format_host(host: str) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


@dataclass(frozen=True)
class Target:
    """A normalized host, scheme, and port."""

    host: str
    scheme: str = "https"
    port: int = 443

    @classmethod
    def parse(cls, value: str) -> "Target":
        """Parse ``host``, ``host:port``, or a full ``scheme://host:port`` URL.

        Paths, queries, and fragments are ignored: origin discovery always asks
        for the root document. Credentials and unsupported schemes are rejected
        rather than silently stripped.
        """
        raw = str(value or "").strip()
        if not raw or any(char.isspace() for char in raw):
            raise ValueError("target must be a hostname or URL")

        explicit_scheme = ""
        if "://" in raw:
            scheme_part, raw = raw.split("://", 1)
            explicit_scheme = scheme_part.strip().lower()
            if explicit_scheme not in DEFAULT_PORTS:
                raise ValueError(f"unsupported target scheme: {explicit_scheme}")
        elif raw.split("/", 1)[0].lower() in ("http:", "https:"):
            raise ValueError("target URL must use scheme://")

        raw = raw.split("#", 1)[0].split("?", 1)[0]
        if not raw:
            raise ValueError("target host is empty")

        # Bare IPv6 literals are unambiguous only when they contain more than
        # one colon and no brackets. Accept them instead of letting urlsplit
        # read the first group as a hostname.
        if raw.count(":") > 1 and not raw.startswith("["):
            try:
                host = str(ipaddress.ip_address(raw)).lower()
            except ValueError as exc:
                raise ValueError("invalid target host") from exc
            return cls(host=host, scheme=explicit_scheme or "https",
                       port=default_port(explicit_scheme or "https"))

        try:
            parts = urlsplit("//" + raw)
            port = parts.port
        except ValueError as exc:
            raise ValueError("invalid target port") from exc

        if parts.username or parts.password:
            raise ValueError("target must not include credentials")

        host = (parts.hostname or "").strip().lower().rstrip(".")
        if not host or not _HOST_RE.match(host):
            raise ValueError("invalid target host")

        if port is None:
            scheme = explicit_scheme or "https"
            port = default_port(scheme)
        else:
            if not 1 <= port <= 65535:
                raise ValueError("target port must be between 1 and 65535")
            if explicit_scheme:
                scheme = explicit_scheme
            elif port == 80:
                scheme = "http"
            else:
                scheme = "https"

        return cls(host=host, scheme=scheme, port=port)

    @property
    def default_port(self) -> int:
        return default_port(self.scheme)

    @property
    def authority(self) -> str:
        """Host and port as used in URLs and the HTTP Host header."""
        host = _format_host(self.host)
        if self.port != self.default_port:
            return f"{host}:{self.port}"
        return host

    @property
    def host_header(self) -> str:
        return self.authority

    def url_for(self, path: str = "/") -> str:
        if not path.startswith("/"):
            path = "/" + path
        return f"{self.scheme}://{self.authority}{path}"

    @property
    def url(self) -> str:
        return self.url_for("/")

    @property
    def display(self) -> str:
        """Stable, human-readable form used in reports and state keys."""
        host = _format_host(self.host)
        if self.scheme == "https" and self.port == 443:
            return host
        if self.scheme == "http" and self.port == 80:
            return f"http://{host}"
        return f"{self.scheme}://{host}:{self.port}"

    def __str__(self) -> str:
        return self.display


def origin_url(host: str, scheme: str = "https", port: int = 0,
               path: str = "/") -> str:
    """Build a URL for a host without re-parsing it as a target string."""
    target = Target(host=host, scheme=scheme,
                    port=port or default_port(scheme))
    return target.url_for(path)


def host_header(host: str, scheme: str = "https", port: int = 0) -> str:
    target = Target(host=host, scheme=scheme,
                    port=port or default_port(scheme))
    return target.host_header
