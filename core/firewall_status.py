"""
Windows Defender Firewall status.

Reads profile state via ``netsh advfirewall``. A blocked inbound rule is
a frequent cause of "the device is on the network but nothing can reach
it", so this belongs in a diagnostic tool even though the analyzer never
changes firewall configuration.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Final

from core.logger import Logger
from utils.helpers import run_command

logger = Logger.get(__name__)

#: The three firewall profiles Windows maintains independently.
PROFILES: Final = ("Domain", "Private", "Public")


@dataclass(slots=True)
class FirewallProfile:
    """State of one firewall profile."""

    name: str
    enabled: bool = False
    inbound: str = ""
    """Default inbound action, e.g. ``"BlockInbound"``."""

    outbound: str = ""
    """Default outbound action, e.g. ``"AllowOutbound"``."""

    @property
    def blocks_inbound(self) -> bool:
        """Whether unsolicited inbound traffic is blocked by default."""
        return "block" in self.inbound.casefold()

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "name": self.name,
            "enabled": self.enabled,
            "inbound": self.inbound,
            "outbound": self.outbound,
            "blocks_inbound": self.blocks_inbound,
        }

    def __str__(self) -> str:
        state = "on" if self.enabled else "off"

        return f"{self.name}: {state} ({self.inbound or 'unknown'})"


class FirewallStatus:
    """Read-only view of Windows Defender Firewall."""

    def profiles(self) -> list[FirewallProfile]:
        """
        Return the state of all three firewall profiles.

        Returns an empty list rather than raising when the command
        fails, which happens on systems where a third-party firewall has
        replaced the built-in one.
        """
        returncode, stdout, stderr = run_command(
            ["netsh", "advfirewall", "show", "allprofiles"],
            timeout=20,
        )

        if returncode != 0:
            logger.debug("Could not read firewall state: %s", stderr.strip())

            return []

        found: list[FirewallProfile] = []
        current: FirewallProfile | None = None

        for line in stdout.splitlines():
            stripped = line.strip()

            # Profile headers read "Domain Profile Settings:". Matching
            # the known profile names keeps this working when the rest
            # of the output is localised.
            header = next(
                (name for name in PROFILES if stripped.startswith(f"{name} Profile")),
                None,
            )

            if header is not None:
                current = FirewallProfile(name=header)
                found.append(current)
                continue

            if current is None:
                continue

            # netsh lays this section out as whitespace-aligned columns,
            # not "key: value" -- e.g. "State<spaces>ON". Splitting on a
            # run of two or more spaces keeps multi-word labels such as
            # "Firewall Policy" intact.
            parts = re.split(r"\s{2,}", stripped, maxsplit=1)

            if len(parts) != 2:
                continue

            key = re.sub(r"\s+", " ", parts[0].strip().casefold())
            value = parts[1].strip()

            if key == "state":
                current.enabled = value.casefold() == "on"
            elif key == "firewall policy":
                # Formatted as "BlockInbound,AllowOutbound".
                actions = [action.strip() for action in value.split(",")]

                if actions:
                    current.inbound = actions[0]

                if len(actions) > 1:
                    current.outbound = actions[1]

        return found

    def profile(self, name: str) -> FirewallProfile | None:
        """Return one profile by name."""
        target = name.casefold()

        return next(
            (item for item in self.profiles() if item.name.casefold() == target),
            None,
        )

    def enabled(self) -> bool:
        """Whether any firewall profile is active."""
        return any(item.enabled for item in self.profiles())

    def all_enabled(self) -> bool:
        """Whether every firewall profile is active."""
        profiles = self.profiles()

        return bool(profiles) and all(item.enabled for item in profiles)

    def active_profile(self) -> FirewallProfile | None:
        """
        The profile applying to the current network.

        ``netsh`` does not report which profile is in force, so this
        returns the first enabled one -- accurate on the common case of
        a single active network, and reported as a best guess rather
        than a certainty.
        """
        return next((item for item in self.profiles() if item.enabled), None)

    def blocked_inbound(self) -> list[str]:
        """Names of enabled profiles that block inbound traffic by default."""
        return [item.name for item in self.profiles() if item.enabled and item.blocks_inbound]

    def summary(self) -> dict[str, Any]:
        """A compact summary of firewall state."""
        profiles = self.profiles()

        return {
            "available": bool(profiles),
            "any_enabled": self.enabled(),
            "all_enabled": self.all_enabled(),
            "blocking_inbound": self.blocked_inbound(),
            "profiles": [item.as_dict() for item in profiles],
        }
