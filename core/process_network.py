"""
Per-process network activity.

Maps open sockets to the processes that own them, which is what answers
"what is using my bandwidth" -- a question neither the adapter counters
nor a speed test can address.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import psutil

from core.logger import Logger
from utils.constants import PORT_SERVICES

logger = Logger.get(__name__)


@dataclass(slots=True)
class Connection:
    """One socket, with the process that owns it."""

    pid: int | None
    process: str
    status: str
    protocol: str
    local_address: str
    local_port: int
    remote_address: str = ""
    remote_port: int | None = None

    @property
    def service(self) -> str:
        """Well-known service name for the remote port, if any."""
        if self.remote_port is None:
            return ""

        return PORT_SERVICES.get(self.remote_port, "")

    @property
    def is_established(self) -> bool:
        """Whether the socket is an established connection."""
        return self.status == psutil.CONN_ESTABLISHED

    @property
    def is_listening(self) -> bool:
        """Whether the socket is a listening server port."""
        return self.status == psutil.CONN_LISTEN

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "pid": self.pid,
            "process": self.process,
            "status": self.status,
            "protocol": self.protocol,
            "local": f"{self.local_address}:{self.local_port}",
            "remote": (f"{self.remote_address}:{self.remote_port}" if self.remote_address else ""),
            "service": self.service,
        }

    def __str__(self) -> str:
        remote = f"{self.remote_address}:{self.remote_port}" if self.remote_address else "-"

        return f"{self.process:<24} {self.local_address}:{self.local_port} -> {remote}"


@dataclass(slots=True)
class ProcessUsage:
    """Aggregate socket activity for one process."""

    pid: int
    name: str
    connections: int = 0
    established: int = 0
    listening: int = 0
    remote_hosts: set[str] = field(default_factory=set)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "pid": self.pid,
            "name": self.name,
            "connections": self.connections,
            "established": self.established,
            "listening": self.listening,
            "remote_hosts": sorted(self.remote_hosts),
        }


class ProcessNetworkManager:
    """Which processes hold which sockets."""

    @staticmethod
    def _process_name(pid: int | None) -> str:
        """
        Resolve a PID to a process name.

        Returns a placeholder rather than raising: a socket can outlive
        its process, and system processes deny access even to an
        Administrator.
        """
        if pid is None:
            return "System"

        try:
            return psutil.Process(pid).name()
        except psutil.NoSuchProcess:
            return "(exited)"
        except (psutil.AccessDenied, OSError):
            return "(access denied)"

    def connections(self, kind: str = "inet") -> list[Connection]:
        """
        Return every network socket with its owning process.

        Args:
            kind: psutil connection family, e.g. ``"inet"``, ``"tcp"``
                or ``"udp"``.

        Returns:
            Open sockets. Empty if the process lacks the rights to
            enumerate them, which is logged rather than raised.
        """
        try:
            sockets = psutil.net_connections(kind=kind)
        except (psutil.AccessDenied, OSError) as exc:
            logger.warning("Could not enumerate connections: %s", exc)

            return []

        found: list[Connection] = []

        for socket_info in sockets:
            local = socket_info.laddr
            remote = socket_info.raddr

            found.append(
                Connection(
                    pid=socket_info.pid,
                    process=self._process_name(socket_info.pid),
                    status=socket_info.status,
                    protocol="TCP" if socket_info.type == 1 else "UDP",
                    local_address=getattr(local, "ip", ""),
                    local_port=getattr(local, "port", 0),
                    remote_address=getattr(remote, "ip", "") if remote else "",
                    remote_port=getattr(remote, "port", None) if remote else None,
                )
            )

        return found

    def established(self) -> list[Connection]:
        """Only established connections."""
        return [item for item in self.connections() if item.is_established]

    def listening(self) -> list[Connection]:
        """Only listening server ports."""
        return [item for item in self.connections() if item.is_listening]

    def by_process(self) -> list[ProcessUsage]:
        """
        Aggregate socket counts per process, busiest first.

        This is the view that identifies a bandwidth hog: a process
        holding dozens of established connections stands out immediately
        where a flat socket list does not.
        """
        usage: dict[int, ProcessUsage] = {}

        for item in self.connections():
            if item.pid is None:
                continue

            entry = usage.get(item.pid)

            if entry is None:
                entry = ProcessUsage(pid=item.pid, name=item.process)
                usage[item.pid] = entry

            entry.connections += 1

            if item.is_established:
                entry.established += 1

                if item.remote_address:
                    entry.remote_hosts.add(item.remote_address)
            elif item.is_listening:
                entry.listening += 1

        return sorted(usage.values(), key=lambda entry: entry.connections, reverse=True)

    def top_processes(self, limit: int = 10) -> list[ProcessUsage]:
        """The processes holding the most sockets."""
        return self.by_process()[:limit]

    def for_process(self, name: str) -> list[Connection]:
        """Every socket owned by processes matching ``name``."""
        target = name.casefold()

        return [item for item in self.connections() if target in item.process.casefold()]

    def remote_hosts(self) -> dict[str, int]:
        """
        Remote addresses this machine is talking to, busiest first.

        Loopback is excluded: local inter-process traffic is not a
        network conversation and would dominate the list.
        """
        counts: dict[str, int] = {}

        for item in self.established():
            address = item.remote_address

            if not address or address.startswith("127.") or address == "::1":
                continue

            counts[address] = counts.get(address, 0) + 1

        return dict(sorted(counts.items(), key=lambda entry: entry[1], reverse=True))

    def statistics(self) -> dict[str, Any]:
        """Counts of sockets by state and protocol."""
        items = self.connections()

        return {
            "total": len(items),
            "established": sum(1 for item in items if item.is_established),
            "listening": sum(1 for item in items if item.is_listening),
            "tcp": sum(1 for item in items if item.protocol == "TCP"),
            "udp": sum(1 for item in items if item.protocol == "UDP"),
            "processes": len({item.pid for item in items if item.pid}),
            "remote_hosts": len(self.remote_hosts()),
        }

    def summary(self, limit: int = 10) -> dict[str, Any]:
        """A compact summary of per-process network activity."""
        return {
            "statistics": self.statistics(),
            "top_processes": [entry.as_dict() for entry in self.top_processes(limit)],
            "remote_hosts": dict(list(self.remote_hosts().items())[:limit]),
        }
