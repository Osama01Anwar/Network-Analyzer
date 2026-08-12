"""
Local machine identity: hostname, FQDN and domain membership.
"""

from __future__ import annotations

import platform
import socket
from typing import Any

from core.logger import Logger
from services.wmi_service import WMIService

logger = Logger.get(__name__)


class HostnameManager:
    """Identity of the machine running the analyzer."""

    def __init__(self, wmi: WMIService | None = None) -> None:
        self._wmi = wmi

    @property
    def wmi(self) -> WMIService | None:
        """
        Lazily-built WMI client.

        Construction opens a COM connection and costs a few hundred
        milliseconds, so it is deferred until a caller needs the domain
        or workgroup, which are the only fields WMI is required for.
        """
        if self._wmi is None:
            try:
                self._wmi = WMIService()
            except Exception as exc:
                logger.debug("WMI unavailable: %s", exc)

                return None

        return self._wmi

    @staticmethod
    def hostname() -> str:
        """The short hostname."""
        return socket.gethostname()

    @staticmethod
    def fqdn() -> str:
        """The fully qualified domain name."""
        return socket.getfqdn()

    @staticmethod
    def aliases() -> list[str]:
        """Every name this host answers to."""
        try:
            _, aliases, _ = socket.gethostbyname_ex(socket.gethostname())

            return list(aliases)
        except OSError:
            return []

    @staticmethod
    def addresses() -> list[str]:
        """Every address this hostname resolves to."""
        try:
            _, _, addresses = socket.gethostbyname_ex(socket.gethostname())

            return list(addresses)
        except OSError:
            return []

    def domain(self) -> str:
        """The Active Directory domain or workgroup."""
        client = self.wmi

        if client is None:
            return ""

        try:
            return str(client.computer_system().get("domain", ""))
        except Exception as exc:
            logger.debug("Could not read the domain: %s", exc)

            return ""

    def is_domain_joined(self) -> bool:
        """
        Whether the machine is joined to a domain.

        A standalone machine reports its workgroup in the same field, so
        the common default is treated as "not joined".
        """
        domain = self.domain().casefold()

        return bool(domain) and domain not in {"workgroup", "wORKGROUP".casefold()}

    @staticmethod
    def platform_info() -> dict[str, str]:
        """Operating system and hardware identification."""
        return {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "node": platform.node(),
        }

    def summary(self) -> dict[str, Any]:
        """A compact summary of machine identity."""
        return {
            "hostname": self.hostname(),
            "fqdn": self.fqdn(),
            "aliases": self.aliases(),
            "addresses": self.addresses(),
            "domain": self.domain(),
            "domain_joined": self.is_domain_joined(),
            "platform": self.platform_info(),
        }
