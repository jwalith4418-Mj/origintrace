"""Optional provider credentials.

origintrace works without API keys. The keyless sources cover the common leaks;
the keyed sources add historical DNS and internet-wide scan data that is only
available behind an account.

Credentials are read from the environment once per scan. They are never written
to the report, logged, or included in ``repr()``. The accepted names are the
project-prefixed forms first and the provider's conventional form second:

======================  =========================================  =============================
Provider                Preferred environment variable             Conventional fallback
======================  =========================================  =============================
SecurityTrails          ``ORIGINTRACE_SECURITYTRAILS_API_KEY``     ``SECURITYTRAILS_API_KEY``
VirusTotal              ``ORIGINTRACE_VIRUSTOTAL_API_KEY``         ``VIRUSTOTAL_API_KEY``
Shodan                  ``ORIGINTRACE_SHODAN_API_KEY``             ``SHODAN_API_KEY``
AlienVault OTX          ``ORIGINTRACE_OTX_API_KEY``                ``OTX_API_KEY``
urlscan.io              ``ORIGINTRACE_URLSCAN_API_KEY``            ``URLSCAN_API_KEY``
Netlas                  ``ORIGINTRACE_NETLAS_API_KEY``             ``NETLAS_API_KEY``
======================  =========================================  =============================
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import List, Mapping, Optional, Tuple

_ENV_NAMES: Mapping[str, Tuple[str, ...]] = {
    "securitytrails": (
        "ORIGINTRACE_SECURITYTRAILS_API_KEY",
        "SECURITYTRAILS_API_KEY",
    ),
    "virustotal": (
        "ORIGINTRACE_VIRUSTOTAL_API_KEY",
        "VIRUSTOTAL_API_KEY",
    ),
    "shodan": (
        "ORIGINTRACE_SHODAN_API_KEY",
        "SHODAN_API_KEY",
    ),
    "otx": (
        "ORIGINTRACE_OTX_API_KEY",
        "OTX_API_KEY",
    ),
    "urlscan": (
        "ORIGINTRACE_URLSCAN_API_KEY",
        "URLSCAN_API_KEY",
    ),
    "netlas": (
        "ORIGINTRACE_NETLAS_API_KEY",
        "NETLAS_API_KEY",
    ),
}


@dataclass(frozen=True)
class Credentials:
    """Optional API keys, deliberately hidden from ``repr()``."""

    securitytrails: str = field(default="", repr=False)
    virustotal: str = field(default="", repr=False)
    shodan: str = field(default="", repr=False)
    otx: str = field(default="", repr=False)
    urlscan: str = field(default="", repr=False)
    netlas: str = field(default="", repr=False)

    @classmethod
    def from_env(
        cls, environ: Optional[Mapping[str, str]] = None
    ) -> "Credentials":
        """Load credentials from ``environ`` (defaults to ``os.environ``)."""
        env = os.environ if environ is None else environ

        def first(provider: str) -> str:
            for name in _ENV_NAMES[provider]:
                value = (env.get(name) or "").strip()
                if value:
                    return value
            return ""

        return cls(
            securitytrails=first("securitytrails"),
            virustotal=first("virustotal"),
            shodan=first("shodan"),
            otx=first("otx"),
            urlscan=first("urlscan"),
            netlas=first("netlas"),
        )

    def get(self, provider: str) -> str:
        """Return the key for ``provider``, or an empty string."""
        return str(getattr(self, provider, "") or "")

    def has(self, provider: str) -> bool:
        return bool(self.get(provider))

    def available(self) -> List[str]:
        """Names of providers with a configured key."""
        return [provider for provider in _ENV_NAMES if self.has(provider)]

    @staticmethod
    def env_names(provider: str) -> Tuple[str, ...]:
        """Environment names checked for ``provider``, for help text only."""
        return _ENV_NAMES.get(provider, ())
