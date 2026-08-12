"""
Network interface enumeration and control.

A focused facade over :class:`~core.adapter_manager.AdapterManager` for
callers that care about interfaces as things to list, enable or disable
rather than as full adapter records.
"""

from __future__ import annotations

from typing import Any

from core.logger import Logger
from models.adapter import Adapter
from utils.exceptions import AdapterNotFoundError
from utils.helpers import run_command
from utils.permissions import require_admin

logger = Logger.get(__name__)


class InterfaceManager:
    """Enumeration and administrative control of network interfaces."""

    def __init__(self, adapters: Any = None) -> None:
        if adapters is None:
            from core.adapter_manager import AdapterManager

            adapters = AdapterManager()

        self._adapters = adapters

    def names(self) -> list[str]:
        """Every interface name on the machine."""
        return self._adapters.names()

    def all(self) -> list[Adapter]:
        """Every interface as a full adapter record."""
        return self._adapters.adapters()

    def get(self, name: str) -> Adapter:
        """
        Return one interface by name.

        Raises:
            AdapterNotFoundError: If no interface has that name.
        """
        adapter = self._adapters.adapter(name)

        if adapter is None:
            known = ", ".join(self.names())

            raise AdapterNotFoundError(f"No interface named {name!r}. Available: {known}")

        return adapter

    def exists(self, name: str) -> bool:
        """Whether an interface with this name exists."""
        return self._adapters.exists(name)

    def up(self) -> list[Adapter]:
        """Interfaces that are operationally up."""
        return [adapter for adapter in self.all() if adapter.is_connected()]

    def down(self) -> list[Adapter]:
        """Interfaces that are down."""
        return [adapter for adapter in self.all() if not adapter.is_connected()]

    def physical(self) -> list[Adapter]:
        """
        Interfaces backed by real hardware.

        Excludes loopback, virtual switches and VPN tunnels, which is
        usually what a user means by "my network adapters".
        """
        return [
            adapter
            for adapter in self.all()
            if not (adapter.is_loopback or adapter.is_virtual or adapter.is_vpn)
        ]

    def enable(self, name: str) -> bool:
        """
        Enable an interface.

        Requires Administrator.

        Raises:
            AdapterNotFoundError: If the interface does not exist.
            PermissionDeniedError: If the process is not elevated.
        """
        self.get(name)
        require_admin(f"Enabling interface {name!r}")

        returncode, _, stderr = run_command(
            ["netsh", "interface", "set", "interface", f"name={name}", "admin=enabled"],
            timeout=30,
        )

        if returncode != 0:
            logger.error("Could not enable %s: %s", name, stderr.strip())

            return False

        logger.info("Enabled interface %s", name)

        return True

    def disable(self, name: str) -> bool:
        """
        Disable an interface.

        Requires Administrator. Disabling the interface currently
        carrying the default route will drop connectivity, so callers
        should confirm with the user first.

        Raises:
            AdapterNotFoundError: If the interface does not exist.
            PermissionDeniedError: If the process is not elevated.
        """
        self.get(name)
        require_admin(f"Disabling interface {name!r}")

        returncode, _, stderr = run_command(
            ["netsh", "interface", "set", "interface", f"name={name}", "admin=disabled"],
            timeout=30,
        )

        if returncode != 0:
            logger.error("Could not disable %s: %s", name, stderr.strip())

            return False

        logger.warning("Disabled interface %s", name)

        return True

    def restart(self, name: str) -> bool:
        """
        Disable and re-enable an interface.

        Raises:
            AdapterNotFoundError: If the interface does not exist.
            PermissionDeniedError: If the process is not elevated.
        """
        if not self.disable(name):
            return False

        return self.enable(name)

    def statistics(self) -> dict[str, Any]:
        """Counts of interfaces by category."""
        adapters = self.all()

        return {
            "total": len(adapters),
            "up": sum(1 for adapter in adapters if adapter.is_connected()),
            "down": sum(1 for adapter in adapters if not adapter.is_connected()),
            "physical": len(self.physical()),
            "wireless": sum(1 for adapter in adapters if adapter.is_wireless),
            "virtual": sum(1 for adapter in adapters if adapter.is_virtual),
            "vpn": sum(1 for adapter in adapters if adapter.is_vpn),
            "loopback": sum(1 for adapter in adapters if adapter.is_loopback),
        }

    def summary(self) -> dict[str, Any]:
        """A compact summary of interface state."""
        return {
            "statistics": self.statistics(),
            "interfaces": [
                {
                    "name": adapter.name,
                    "type": adapter.adapter_type,
                    "status": adapter.status,
                    "ipv4": adapter.ipv4,
                    "mac": adapter.mac_address,
                    "speed_mbps": adapter.speed_mbps,
                }
                for adapter in self.all()
            ],
        }
