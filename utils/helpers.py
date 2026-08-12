"""
General-purpose helpers.

Formatting and validation live in :mod:`utils.converters` and
:mod:`utils.validators`. The originals are re-exported here under their
historical names so existing imports keep working, rather than being
reimplemented -- there is one definition of each behaviour in the
codebase, and this module is not it.
"""

from __future__ import annotations

import socket
import subprocess
import sys
from collections.abc import Iterable, Iterator
from datetime import datetime
from typing import Any, TypeVar

from utils.converters import (
    bits_to_human,
    bytes_to_human,
    filename_timestamp,
    ms_to_human,
    seconds_to_human,
)
from utils.converters import timestamp as current_timestamp
from utils.validators import validate_ipv4 as is_valid_ipv4
from utils.validators import validate_ipv6 as is_valid_ipv6

T = TypeVar("T")

#: Hide the console window when shelling out on Windows. Without this,
#: every ping and netsh call flashes a black box over the dashboard.
NO_WINDOW = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0


def hostname() -> str:
    """Return this machine's short hostname."""
    return socket.gethostname()


def fqdn() -> str:
    """Return this machine's fully qualified domain name."""
    return socket.getfqdn()


def local_ipv4() -> str:
    """
    Return the local address used to reach the outside world.

    Opens a UDP socket toward a public address. No packet is sent -- a
    connectionless ``connect`` only asks the routing table which local
    address would be chosen, so this works offline and costs nothing.
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    try:
        probe.connect(("8.8.8.8", 80))

        return probe.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        probe.close()


def run_command(
    command: list[str],
    timeout: float = 15.0,
    encoding: str = "utf-8",
) -> tuple[int, str, str]:
    """
    Run a command and capture its output, without flashing a console.

    Args:
        command: Program and arguments, already split.
        timeout: Seconds before the process is killed.
        encoding: Text encoding for the output.

    Returns:
        ``(returncode, stdout, stderr)``. On timeout the return code is
        ``-1`` and stderr explains what happened, so callers can treat a
        hung command like any other failure.
    """
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
            creationflags=NO_WINDOW,
            check=False,
        )
    except FileNotFoundError:
        return -1, "", f"{command[0]!r} was not found on PATH"
    except subprocess.TimeoutExpired:
        return -1, "", f"{command[0]!r} timed out after {timeout}s"
    except OSError as exc:
        return -1, "", str(exc)

    return (
        completed.returncode,
        completed.stdout.decode(encoding, errors="replace"),
        completed.stderr.decode(encoding, errors="replace"),
    )


def chunked(items: Iterable[T], size: int) -> Iterator[list[T]]:
    """
    Yield ``items`` in lists of at most ``size``.

    Raises:
        ValueError: If ``size`` is less than one.
    """
    if size < 1:
        raise ValueError("size must be at least 1")

    batch: list[T] = []

    for item in items:
        batch.append(item)

        if len(batch) == size:
            yield batch
            batch = []

    if batch:
        yield batch


def safe_get(data: dict[str, Any], path: str, default: Any = None) -> Any:
    """
    Read a nested dict value using a dotted ``path``.

    Examples:
        >>> safe_get({"a": {"b": 1}}, "a.b")
        1
        >>> safe_get({"a": {}}, "a.b", "missing")
        'missing'
    """
    current: Any = data

    for key in path.split("."):
        if not isinstance(current, dict) or key not in current:
            return default

        current = current[key]

    return current


def percentage(part: float, whole: float, precision: int = 1) -> float:
    """Return ``part`` as a percentage of ``whole``, or 0.0 if whole is 0."""
    if not whole:
        return 0.0

    return round(part / whole * 100, precision)


def clamp(value: float, minimum: float, maximum: float) -> float:
    """Constrain ``value`` to the inclusive range ``[minimum, maximum]``."""
    return max(minimum, min(maximum, value))


def truncate(text: str, length: int, suffix: str = "...") -> str:
    """Shorten ``text`` to ``length`` characters, appending ``suffix``."""
    if len(text) <= length:
        return text

    return text[: max(0, length - len(suffix))] + suffix


def elapsed_since(moment: datetime) -> str:
    """Return how long ago ``moment`` was, e.g. ``'3m 12s'``."""
    return seconds_to_human((datetime.now() - moment).total_seconds())


__all__ = [
    "bits_to_human",
    "bytes_to_human",
    "chunked",
    "clamp",
    "current_timestamp",
    "elapsed_since",
    "filename_timestamp",
    "fqdn",
    "hostname",
    "is_valid_ipv4",
    "is_valid_ipv6",
    "local_ipv4",
    "ms_to_human",
    "percentage",
    "run_command",
    "safe_get",
    "seconds_to_human",
    "truncate",
]
