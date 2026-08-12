"""
Network diagnostics: ping, DNS, traceroute, MTU discovery and port tests.
"""

from __future__ import annotations

import contextlib
import platform
import re
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any

from rich.table import Table

from core.connection_manager import ConnectionManager

DEFAULT_TIMEOUT = 2
DEFAULT_WORKERS = 32


@dataclass(slots=True)
class PingResult:
    host: str
    reachable: bool
    transmitted: int
    received: int
    packet_loss: float
    minimum: float | None
    average: float | None
    maximum: float | None
    duration: float


@dataclass(slots=True)
class PortResult:
    host: str
    port: int
    open: bool
    service: str = ""


@dataclass(slots=True)
class TraceHop:
    hop: int
    address: str
    hostname: str
    latency: float | None


class Diagnostics:
    """
    Network diagnostics engine.
    """

    def __init__(
        self,
        timeout: int = DEFAULT_TIMEOUT,
        workers: int = DEFAULT_WORKERS,
    ) -> None:
        self.timeout = timeout
        self.workers = workers
        self._connection = ConnectionManager()

    @staticmethod
    def _parse_ping_times(
        output: str,
    ) -> tuple[float | None, float | None, float | None]:
        """
        Parse Windows ping output.
        """
        match = re.search(
            r"Minimum = (\d+)ms, Maximum = (\d+)ms, Average = (\d+)ms",
            output,
            re.IGNORECASE,
        )

        if not match:
            return None, None, None

        minimum = float(match.group(1))
        maximum = float(match.group(2))
        average = float(match.group(3))

        return minimum, average, maximum

    def ping(
        self,
        host: str,
        count: int = 4,
    ) -> PingResult:
        """
        Ping a host.
        """
        start = time.perf_counter()

        command = [
            "ping",
            "-n",
            str(count),
            "-w",
            str(self.timeout * 1000),
            host,
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
        )

        duration = (time.perf_counter() - start) * 1000

        reachable = result.returncode == 0

        minimum, average, maximum = self._parse_ping_times(result.stdout)

        received = count if reachable else 0

        packet_loss = ((count - received) / count) * 100

        return PingResult(
            host=host,
            reachable=reachable,
            transmitted=count,
            received=received,
            packet_loss=packet_loss,
            minimum=minimum,
            average=average,
            maximum=maximum,
            duration=round(duration, 2),
        )

    def ping_many(
        self,
        hosts: list[str],
    ) -> list[PingResult]:
        """
        Ping multiple hosts concurrently.
        """
        results: list[PingResult] = []

        with ThreadPoolExecutor(
            max_workers=self.workers,
        ) as executor:
            futures = {
                executor.submit(
                    self.ping,
                    host,
                ): host
                for host in hosts
            }

            for future in as_completed(futures):
                results.append(future.result())

        return sorted(
            results,
            key=lambda item: item.host,
        )

    def resolve(
        self,
        hostname: str,
    ) -> list[str]:
        """
        Resolve a hostname.
        """
        try:
            _, _, addresses = socket.gethostbyname_ex(hostname)

            return sorted(set(addresses))

        except OSError:
            return []

    def reverse_lookup(
        self,
        address: str,
    ) -> str | None:
        """
        Reverse DNS lookup.
        """
        try:
            hostname, _, _ = socket.gethostbyaddr(address)
            return hostname
        except OSError:
            return None

    def traceroute(
        self,
        host: str,
        max_hops: int = 30,
    ) -> list[TraceHop]:
        """
        Perform a traceroute using the operating system utility.
        """
        command = [
            "tracert" if platform.system() == "Windows" else "traceroute",
            "-h" if platform.system() != "Windows" else "-h",
            str(max_hops),
            host,
        ]

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError:
            return []

        hops: list[TraceHop] = []

        pattern = re.compile(
            r"^\s*(\d+)\s+.*?((?:\d{1,3}\.){3}\d{1,3})",
            re.MULTILINE,
        )

        for match in pattern.finditer(result.stdout):
            hop = int(match.group(1))
            address = match.group(2)

            try:
                hostname = socket.gethostbyaddr(address)[0]
            except OSError:
                hostname = ""

            hops.append(
                TraceHop(
                    hop=hop,
                    address=address,
                    hostname=hostname,
                    latency=None,
                )
            )

        return hops

    def tcp_port(
        self,
        host: str,
        port: int,
    ) -> PortResult:
        """
        Test a TCP port.
        """
        open_ = self._connection.reachable(
            host=host,
            port=port,
            timeout=self.timeout,
        )

        try:
            service = socket.getservbyport(port, "tcp")
        except OSError:
            service = ""

        return PortResult(
            host=host,
            port=port,
            open=open_,
            service=service,
        )

    def udp_port(
        self,
        host: str,
        port: int,
    ) -> PortResult:
        """
        Best-effort UDP port probe.
        """
        sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_DGRAM,
        )

        sock.settimeout(self.timeout)

        try:
            sock.sendto(b"", (host, port))

            # A timeout is the expected outcome for an open UDP port: a
            # closed one answers with ICMP port-unreachable, which the
            # OS surfaces as an OSError below. Silence therefore means
            # "open or filtered", not failure.
            with contextlib.suppress(socket.timeout):
                sock.recvfrom(1024)

            open_ = True

        except OSError:
            open_ = False

        finally:
            sock.close()

        try:
            service = socket.getservbyport(port, "udp")
        except OSError:
            service = ""

        return PortResult(
            host=host,
            port=port,
            open=open_,
            service=service,
        )

    def gateway_ping(self) -> PingResult | None:
        """
        Ping the default gateway.
        """
        gateway = self._connection.gateway()

        if gateway is None:
            return None

        return self.ping(gateway)

    def dns_test(
        self,
        hostname: str = "www.google.com",
    ) -> dict[str, object]:
        """
        Test DNS resolution.
        """
        addresses = self.resolve(hostname)

        return {
            "hostname": hostname,
            "resolved": bool(addresses),
            "addresses": addresses,
        }

    def internet_test(self) -> dict[str, object]:
        """
        Run a basic Internet connectivity test.
        """
        return {
            "connected": self._connection.is_connected(),
            "public_ip": self._connection.public_ip(),
            "gateway": self._connection.gateway(),
            "latency": self._connection.latency(),
            "quality": self._connection.connection_quality(),
            "health_score": self._connection.health_score(),
        }

    def local_host(self) -> dict[str, str]:
        """
        Return local host information.
        """
        return {
            "hostname": socket.gethostname(),
            "fqdn": socket.getfqdn(),
            "ipv4": socket.gethostbyname(socket.gethostname()),
        }

    def mtu(
        self,
        host: str = "8.8.8.8",
        minimum: int = 576,
        maximum: int = 1500,
    ) -> int | None:
        """
        Discover the maximum MTU using a binary search.
        Returns the payload size + 28-byte IPv4/ICMP overhead.
        """
        best: int | None = None

        while minimum <= maximum:
            size = (minimum + maximum) // 2

            command = [
                "ping",
                "-n",
                "1",
                "-f",
                "-l",
                str(size - 28),
                host,
            ]

            try:
                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    check=False,
                )

                success = result.returncode == 0 and "fragment" not in result.stdout.lower()

            except OSError:
                return None

            if success:
                best = size
                minimum = size + 1
            else:
                maximum = size - 1

        return best

    def routing_table(self) -> str:
        """
        Return the operating system routing table.
        """
        command = ["route", "print"] if platform.system() == "Windows" else ["netstat", "-rn"]

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
            )
            return result.stdout
        except OSError:
            return ""

    def scan_ports(
        self,
        host: str,
        ports: list[int],
    ) -> list[PortResult]:
        """
        Scan multiple TCP ports concurrently.
        """
        results: list[PortResult] = []

        with ThreadPoolExecutor(
            max_workers=min(self.workers, len(ports)),
        ) as executor:
            futures = {
                executor.submit(
                    self.tcp_port,
                    host,
                    port,
                ): port
                for port in ports
            }

            for future in as_completed(futures):
                results.append(future.result())

        return sorted(results, key=lambda item: item.port)

    def ping_table(
        self,
        hosts: list[str],
    ) -> Table:
        """
        Build a Rich table containing ping results.
        """
        table = Table(title="Ping Results")

        table.add_column("Host")
        table.add_column("Reachable")
        table.add_column("Avg")
        table.add_column("Min")
        table.add_column("Max")
        table.add_column("Loss")

        for result in self.ping_many(hosts):
            table.add_row(
                result.host,
                "Yes" if result.reachable else "No",
                (f"{result.average:.1f} ms" if result.average is not None else "-"),
                (f"{result.minimum:.1f} ms" if result.minimum is not None else "-"),
                (f"{result.maximum:.1f} ms" if result.maximum is not None else "-"),
                f"{result.packet_loss:.0f}%",
            )

        return table

    def statistics(
        self,
        hosts: list[str],
    ) -> dict[str, Any]:
        """
        Return aggregate ping statistics.
        """
        results = self.ping_many(hosts)

        reachable = [result for result in results if result.reachable]

        averages = [result.average for result in reachable if result.average is not None]

        return {
            "hosts": len(results),
            "reachable": len(reachable),
            "unreachable": len(results) - len(reachable),
            "average_latency": (round(sum(averages) / len(averages), 2) if averages else None),
        }

    def export(
        self,
        hosts: list[str],
    ) -> dict[str, Any]:
        """
        Export diagnostics for a collection of hosts.
        """
        return {
            "statistics": self.statistics(hosts),
            "internet": self.internet_test(),
            "dns": self.dns_test(),
            "hosts": [result.__dict__ for result in self.ping_many(hosts)],
        }

    def health(self) -> dict[str, object]:
        """
        Return an overall diagnostic health summary.
        """
        internet = self.internet_test()
        gateway_result = self.gateway_ping()

        return {
            "connected": internet["connected"],
            "quality": internet["quality"],
            "health_score": internet["health_score"],
            "gateway_reachable": (
                gateway_result.reachable if gateway_result is not None else False
            ),
            "public_ip": internet["public_ip"],
            "gateway": internet["gateway"],
        }

    def resolve_many(
        self,
        hostnames: list[str],
    ) -> dict[str, list[str]]:
        """
        Resolve multiple hostnames concurrently.
        """
        results: dict[str, list[str]] = {}

        with ThreadPoolExecutor(
            max_workers=self.workers,
        ) as executor:
            futures = {
                executor.submit(
                    self.resolve,
                    hostname,
                ): hostname
                for hostname in hostnames
            }

            for future in as_completed(futures):
                hostname = futures[future]

                try:
                    results[hostname] = future.result()
                except Exception:
                    results[hostname] = []

        return dict(sorted(results.items()))

    def reverse_lookup_many(
        self,
        addresses: list[str],
    ) -> dict[str, str | None]:
        """
        Perform reverse DNS lookups concurrently.
        """
        results: dict[str, str | None] = {}

        with ThreadPoolExecutor(
            max_workers=self.workers,
        ) as executor:
            futures = {
                executor.submit(
                    self.reverse_lookup,
                    address,
                ): address
                for address in addresses
            }

            for future in as_completed(futures):
                address = futures[future]

                try:
                    results[address] = future.result()
                except Exception:
                    results[address] = None

        return dict(sorted(results.items()))

    def reachable(
        self,
        hosts: list[str],
    ) -> list[str]:
        """
        Return only reachable hosts.
        """
        return [result.host for result in self.ping_many(hosts) if result.reachable]

    def unreachable(
        self,
        hosts: list[str],
    ) -> list[str]:
        """
        Return only unreachable hosts.
        """
        return [result.host for result in self.ping_many(hosts) if not result.reachable]

    def latency_map(
        self,
        hosts: list[str],
    ) -> dict[str, float | None]:
        """
        Return host -> average latency mapping.
        """
        return {result.host: result.average for result in self.ping_many(hosts)}

    def packet_loss_map(
        self,
        hosts: list[str],
    ) -> dict[str, float]:
        """
        Return host -> packet loss mapping.
        """
        return {result.host: result.packet_loss for result in self.ping_many(hosts)}

    def fastest_host(
        self,
        hosts: list[str],
    ) -> PingResult | None:
        """
        Return the reachable host with the lowest latency.
        """
        results = [
            result
            for result in self.ping_many(hosts)
            if result.reachable and result.average is not None
        ]

        if not results:
            return None

        return min(
            results,
            key=lambda result: result.average,
        )

    def slowest_host(
        self,
        hosts: list[str],
    ) -> PingResult | None:
        """
        Return the reachable host with the highest latency.
        """
        results = [
            result
            for result in self.ping_many(hosts)
            if result.reachable and result.average is not None
        ]

        if not results:
            return None

        return max(
            results,
            key=lambda result: result.average,
        )

    def run_all(
        self,
        hosts: list[str] | None = None,
    ) -> dict[str, Any]:
        """
        Execute a comprehensive diagnostics suite.
        """
        if hosts is None:
            hosts = [
                "1.1.1.1",
                "8.8.8.8",
                "www.google.com",
            ]

        ping_results = self.ping_many(hosts)

        return {
            "health": self.health(),
            "internet": self.internet_test(),
            "dns": self.dns_test(),
            "local_host": self.local_host(),
            "routing_table": self.routing_table(),
            "ping_results": [
                {
                    "host": result.host,
                    "reachable": result.reachable,
                    "transmitted": result.transmitted,
                    "received": result.received,
                    "packet_loss": result.packet_loss,
                    "minimum": result.minimum,
                    "average": result.average,
                    "maximum": result.maximum,
                    "duration": result.duration,
                }
                for result in ping_results
            ],
            "statistics": self.statistics(hosts),
        }

    def summary(self) -> dict[str, Any]:
        """
        Return a concise diagnostics summary.
        """
        health = self.health()

        return {
            "connected": health["connected"],
            "quality": health["quality"],
            "health_score": health["health_score"],
            "gateway_reachable": health["gateway_reachable"],
            "public_ip": health["public_ip"],
        }

    def __bool__(self) -> bool:
        return self._connection.is_connected()

    def __iter__(self):
        """
        Iterate over summary items.
        """
        return iter(self.summary().items())

    def __len__(self) -> int:
        return len(self.summary())

    def __getitem__(
        self,
        key: str,
    ) -> Any:
        return self.summary()[key]

    def __contains__(
        self,
        key: str,
    ) -> bool:
        return key in self.summary()

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}("
            f"connected={self._connection.is_connected()}, "
            f"health_score={self._connection.health_score()})"
        )
