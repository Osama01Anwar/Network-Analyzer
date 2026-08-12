"""
VPN and tunnel detection.

Windows does not report "this machine is on a VPN" directly, so this
combines several independent signals. No single one is conclusive:
a tunnel adapter may exist while disconnected, and a split-tunnel VPN
may carry no default route. Confidence therefore rises with the number
of agreeing signals rather than resting on any one of them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Final

from core.adapter_manager import AdapterManager
from core.logger import Logger
from services import windows_api

logger = Logger.get(__name__)

#: Substrings in an adapter's name or description that indicate a VPN.
VPN_MARKERS: Final = (
    "vpn",
    "tap-windows",
    "tap adapter",
    "tun",
    "wireguard",
    "openvpn",
    "nordlynx",
    "nordvpn",
    "expressvpn",
    "protonvpn",
    "surfshark",
    "mullvad",
    "tailscale",
    "zerotier",
    "cisco anyconnect",
    "fortinet",
    "globalprotect",
    "pulse secure",
    "sonicwall",
    "checkpoint",
    "hamachi",
    "softether",
)


@dataclass(slots=True)
class VPNStatus:
    """The outcome of VPN detection."""

    active: bool = False
    confidence: str = "none"
    """``"none"``, ``"low"``, ``"medium"`` or ``"high"``."""

    adapter: str = ""
    provider: str = ""
    signals: list[str] = field(default_factory=list)
    tunnel_adapters: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "active": self.active,
            "confidence": self.confidence,
            "adapter": self.adapter,
            "provider": self.provider,
            "signals": self.signals,
            "tunnel_adapters": self.tunnel_adapters,
        }

    def __str__(self) -> str:
        if not self.active:
            return "No VPN detected"

        via = f" via {self.adapter}" if self.adapter else ""

        return f"VPN active{via} ({self.confidence} confidence)"


class VPNDetector:
    """Detects whether traffic is being carried over a VPN."""

    def __init__(self, adapters: AdapterManager | None = None) -> None:
        self._adapters = AdapterManager() if adapters is None else adapters

    @staticmethod
    def _identify(text: str) -> str:
        """Return the VPN marker matched by ``text``, or an empty string."""
        lowered = text.casefold()

        return next((marker for marker in VPN_MARKERS if marker in lowered), "")

    def tunnel_adapters(self) -> list[str]:
        """
        Adapters Windows classifies as tunnels.

        Authoritative where it applies -- this is the IANA ``ifType``
        value 131 -- but many VPNs present as ordinary Ethernet, so a
        negative result proves nothing on its own.
        """
        try:
            return [
                adapter.name
                for adapter in windows_api.get_adapters()
                if adapter.is_tunnel and adapter.is_up
            ]
        except OSError as exc:
            logger.debug("Could not enumerate tunnel adapters: %s", exc)

            return []

    def named_adapters(self) -> list[tuple[str, str]]:
        """
        Connected adapters whose name or description names a VPN vendor.

        Returns:
            ``(adapter_name, matched_marker)`` pairs.
        """
        found: list[tuple[str, str]] = []

        for adapter in self._adapters.adapters():
            if not adapter.is_connected():
                continue

            marker = self._identify(f"{adapter.name} {adapter.description}")

            if marker:
                found.append((adapter.name, marker))

        return found

    def holds_default_route(self) -> str:
        """
        The adapter carrying the default route, if it looks like a VPN.

        A full-tunnel VPN takes over the default route, which is the
        strongest available signal that traffic is genuinely being
        carried over it rather than the tunnel merely existing.

        Returns:
            The adapter name, or an empty string.
        """
        found = windows_api.default_gateway()

        if found is None:
            return ""

        _, interface = found
        info = windows_api.get_adapter(interface)

        if info is None:
            return ""

        if info.is_tunnel or self._identify(f"{info.name} {info.description}"):
            return interface

        return ""

    def detect(self) -> VPNStatus:
        """
        Run every detection signal and combine them.

        Returns:
            A :class:`VPNStatus` whose confidence reflects how many
            independent signals agreed.
        """
        status = VPNStatus()

        tunnels = self.tunnel_adapters()
        named = self.named_adapters()
        routed = self.holds_default_route()

        status.tunnel_adapters = tunnels

        if tunnels:
            status.signals.append(f"tunnel adapter up: {', '.join(tunnels)}")

        if named:
            status.signals.append(
                "VPN software adapter: " + ", ".join(f"{name} ({marker})" for name, marker in named)
            )
            status.provider = named[0][1]

        if routed:
            status.signals.append(f"default route via {routed}")

        if not status.signals:
            return status

        status.active = True
        status.adapter = routed or (named[0][0] if named else (tunnels[0] if tunnels else ""))

        # The default route is the only signal that shows traffic is
        # actually being carried, so it dominates the confidence rating.
        if routed:
            status.confidence = "high"
        elif len(status.signals) >= 2:
            status.confidence = "medium"
        else:
            status.confidence = "low"

        return status

    def is_active(self) -> bool:
        """
        Whether a VPN appears to be carrying traffic.

        Requires medium confidence or better, so a merely-installed but
        idle VPN adapter is not reported as active.
        """
        status = self.detect()

        return status.active and status.confidence in {"medium", "high"}

    def summary(self) -> dict[str, Any]:
        """A compact summary of VPN state."""
        return self.detect().as_dict()
