"""
System proxy detection.

A configured proxy explains a great deal of otherwise baffling
behaviour: DNS resolving while HTTP fails, a public IP that does not
match the ISP, or traffic that appears to originate somewhere else.
Worth surfacing before anyone starts diagnosing the network itself.
"""

from __future__ import annotations

import os
import winreg
from dataclasses import dataclass, field
from typing import Any, Final

from core.logger import Logger

logger = Logger.get(__name__)

_INTERNET_SETTINGS: Final = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

#: Environment variables that override the system proxy for most tools.
_ENV_VARS: Final = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")


@dataclass(slots=True)
class ProxyConfig:
    """The machine's proxy configuration."""

    enabled: bool = False
    server: str = ""
    bypass: list[str] = field(default_factory=list)
    auto_config_url: str = ""
    auto_detect: bool = False
    environment: dict[str, str] = field(default_factory=dict)

    @property
    def active(self) -> bool:
        """Whether any proxy mechanism is in effect."""
        return bool(self.enabled or self.auto_config_url or self.auto_detect or self.environment)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "active": self.active,
            "enabled": self.enabled,
            "server": self.server,
            "bypass": self.bypass,
            "auto_config_url": self.auto_config_url,
            "auto_detect": self.auto_detect,
            "environment": self.environment,
        }

    def __str__(self) -> str:
        if not self.active:
            return "No proxy configured"

        if self.server:
            return f"Proxy {self.server}"

        if self.auto_config_url:
            return f"Proxy auto-config at {self.auto_config_url}"

        return "Proxy auto-detection enabled"


class ProxyDetector:
    """Reads the machine's proxy configuration."""

    @staticmethod
    def registry_config() -> ProxyConfig:
        """
        Read the per-user proxy settings from the registry.

        Returns an empty configuration rather than raising when the key
        is absent, which is normal on a machine that has never had a
        proxy set.
        """
        config = ProxyConfig()

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INTERNET_SETTINGS) as key:

                def read(name: str, default: Any = "") -> Any:
                    try:
                        return winreg.QueryValueEx(key, name)[0]
                    except FileNotFoundError:
                        return default

                config.enabled = bool(read("ProxyEnable", 0))
                config.server = str(read("ProxyServer", ""))
                config.auto_config_url = str(read("AutoConfigURL", ""))

                bypass = str(read("ProxyOverride", ""))
                config.bypass = [item.strip() for item in bypass.split(";") if item.strip()]
        except OSError as exc:
            logger.debug("Could not read proxy settings: %s", exc)

        return config

    @staticmethod
    def environment_config() -> dict[str, str]:
        """
        Read proxy environment variables.

        Checked in both cases: Windows is case-insensitive about
        environment variables but the tools that read them are not, and
        a lowercase ``http_proxy`` is the common form.
        """
        found: dict[str, str] = {}

        for name in _ENV_VARS:
            value = os.environ.get(name) or os.environ.get(name.lower())

            if value:
                found[name] = value

        return found

    def detect(self) -> ProxyConfig:
        """Read the complete proxy configuration."""
        config = self.registry_config()
        config.environment = self.environment_config()

        return config

    def active(self) -> bool:
        """Whether a proxy is in effect."""
        return self.detect().active

    def summary(self) -> dict[str, Any]:
        """A compact summary of proxy configuration."""
        return self.detect().as_dict()


#: Shared detector.
proxy_detector = ProxyDetector()
