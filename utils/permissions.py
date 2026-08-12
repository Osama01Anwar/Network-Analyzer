"""
Privilege and platform capability checks.

Several features need more than a normal user token: ARP scanning and
packet capture need Administrator *and* a working Npcap install, and
Wi-Fi profile management needs Administrator for some operations.

Nothing here raises on its own. Callers use these predicates to degrade
gracefully and tell the user precisely what is missing, rather than
letting a bare ``WinError 5`` surface from deep inside scapy.
"""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from core.logger import Logger

logger = Logger.get(__name__)

#: Filenames that indicate a usable packet-capture driver is installed.
_NPCAP_MARKERS = ("wpcap.dll", "Packet.dll")


def is_windows() -> bool:
    """Whether the host operating system is Windows."""
    return platform.system() == "Windows"


def is_admin() -> bool:
    """
    Whether the current process holds Administrator privileges.

    Returns ``False`` rather than raising if the check itself fails, so a
    permission probe can never crash the caller.
    """
    if not is_windows():
        # Retained so the test suite can run on non-Windows CI runners.
        return hasattr(os, "geteuid") and os.geteuid() == 0

    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError) as exc:
        logger.debug("Administrator check failed: %s", exc)
        return False


@lru_cache(maxsize=1)
def has_npcap() -> bool:
    """
    Whether a packet-capture driver (Npcap or WinPcap) is installed.

    scapy needs this for ARP scanning and packet capture; it cannot be
    installed from pip. Cached because it inspects the filesystem and the
    answer cannot change while the process runs.
    """
    if not is_windows():
        return shutil.which("tcpdump") is not None

    system_root = Path(os.environ.get("SYSTEMROOT", r"C:\Windows"))

    candidates = (
        system_root / "System32" / "Npcap",
        system_root / "SysWOW64" / "Npcap",
        system_root / "System32",
    )

    return any(
        (directory / marker).exists() for directory in candidates for marker in _NPCAP_MARKERS
    )


def can_capture_packets() -> bool:
    """Whether packet capture is possible: elevated *and* driver present."""
    return is_admin() and has_npcap()


def can_arp_scan() -> bool:
    """Whether a raw ARP sweep is possible. Same requirements as capture."""
    return can_capture_packets()


@dataclass(slots=True)
class Capability:
    """The availability of one privileged feature, and why it is missing."""

    name: str
    available: bool
    reason: str = ""

    def __bool__(self) -> bool:
        return self.available

    def __str__(self) -> str:
        status = "available" if self.available else f"unavailable ({self.reason})"
        return f"{self.name}: {status}"


def missing_capture_reason() -> str:
    """
    Explain what currently blocks packet capture.

    Returns:
        A human-readable reason, or an empty string if capture is
        available. Intended to be shown to the user verbatim.
    """
    if not is_windows():
        return "requires Windows"

    problems = []

    if not is_admin():
        problems.append("needs Administrator")

    if not has_npcap():
        problems.append("Npcap is not installed (https://npcap.com)")

    return "; ".join(problems)


def capabilities() -> list[Capability]:
    """
    Report the availability of every privilege-gated feature.

    Used at startup and by the dashboard so the user can see what is
    unavailable and what to do about it, instead of discovering it when
    a scan silently returns nothing.
    """
    admin = is_admin()
    npcap = has_npcap()
    reason = missing_capture_reason()

    return [
        Capability(
            "Administrator",
            admin,
            "" if admin else "run from an elevated terminal",
        ),
        Capability(
            "Packet capture driver",
            npcap,
            "" if npcap else "install Npcap from https://npcap.com",
        ),
        Capability("ARP scan", admin and npcap, reason),
        Capability("Packet capture", admin and npcap, reason),
        Capability("Wi-Fi profile management", admin, "" if admin else "needs Administrator"),
    ]


def require_admin(feature: str) -> None:
    """
    Raise if the process is not elevated.

    Args:
        feature: Human-readable name of the feature, used in the message.

    Raises:
        PermissionDeniedError: If the process lacks Administrator rights.
    """
    from utils.exceptions import PermissionDeniedError

    if not is_admin():
        raise PermissionDeniedError(
            f"{feature} requires Administrator privileges. "
            "Re-run the application from an elevated terminal."
        )


def require_capture(feature: str) -> None:
    """
    Raise if packet capture is unavailable.

    Args:
        feature: Human-readable name of the feature, used in the message.

    Raises:
        PermissionDeniedError: If the process is not elevated.
        DependencyMissingError: If no capture driver is installed.
    """
    from utils.exceptions import DependencyMissingError

    require_admin(feature)

    if not has_npcap():
        raise DependencyMissingError(
            f"{feature} requires a packet-capture driver. "
            "Install Npcap from https://npcap.com and restart."
        )


def elevate(argv: list[str] | None = None) -> bool:
    """
    Attempt to relaunch this process elevated via the UAC prompt.

    Args:
        argv: Arguments for the new process. Defaults to the current ones.

    Returns:
        ``True`` if a relaunch was started, in which case the caller
        should exit. ``False`` if already elevated or the attempt failed.
    """
    if is_admin() or not is_windows():
        return False

    arguments = " ".join(argv if argv is not None else sys.argv)

    try:
        # ShellExecuteW returns a value above 32 on success.
        result = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, arguments, None, 1
        )
    except (AttributeError, OSError) as exc:
        logger.error("Elevation attempt failed: %s", exc)
        return False

    if result <= 32:
        logger.warning("Elevation was declined or failed (code %s)", result)
        return False

    return True
