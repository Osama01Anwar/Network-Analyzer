"""
LAN discovery and port scanning.

ARP sweeps use scapy, which needs both Administrator rights and a
packet-capture driver (Npcap). Neither can be assumed, so scapy is
imported lazily and every ARP entry point degrades to the ICMP and TCP
sweeps rather than failing.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Final

from rich.table import Table  # type: ignore[import]

from core.logger import Logger

# Defined in models/ so exporters and plugins can consume discovered
# devices without importing this scanner.
from models.device import NetworkDevice
from utils.constants import PORT_SERVICES
from utils.helpers import run_command

DEFAULT_TIMEOUT = 2
DEFAULT_WORKERS = 64

logger = Logger.get(__name__)

#: Backwards-compatible alias. utils.constants.PORT_SERVICES is canonical.
COMMON_PORTS: dict[int, str] = PORT_SERVICES

#: Initial TTL by operating system family. Routers decrement the TTL once
#: per hop, so an observed value is compared against the next boundary
#: above it rather than matched exactly.
TTL_SIGNATURES: Final[tuple[tuple[int, str], ...]] = (
    (32, "Windows (legacy)"),
    (64, "Linux / Unix / Android"),
    (128, "Windows"),
    (255, "Network device (router, switch or printer)"),
)

__all__ = [
    "Scanner",
    "NetworkDevice",
    "COMMON_PORTS",
    "scapy_available",
    "guess_os",
]


def guess_os(ttl: int | None) -> str:
    """
    Infer an operating system family from an observed TTL.

    Each stack uses a characteristic initial TTL, decremented once per
    router hop. Matching the smallest signature at or above the observed
    value therefore identifies the family and tolerates intervening hops.

    This is a heuristic: a tuned stack or an unusual number of hops can
    mislead it, so results are labelled as guesses throughout the UI.

    Args:
        ttl: The TTL from an ICMP reply, or ``None`` if unmeasured.

    Returns:
        The OS family, or ``"Unknown"``.
    """
    if ttl is None or ttl <= 0:
        return "Unknown"

    for boundary, name in TTL_SIGNATURES:
        if ttl <= boundary:
            return name

    return "Unknown"


def _load_scapy() -> tuple[Any, Any, Any] | None:
    """
    Import scapy's ARP primitives on demand.

    Importing scapy at module scope emits a libpcap warning on every
    start and costs roughly a second even when no scan is ever run, so
    the import is deferred to the first ARP call.

    Returns:
        ``(ARP, Ether, srp)``, or ``None`` if scapy is unavailable.
    """
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore[import]

        return ARP, Ether, srp
    except (ImportError, OSError) as exc:
        logger.warning("scapy is unavailable, ARP scanning disabled: %s", exc)
        return None


def scapy_available() -> bool:
    """Whether scapy can be imported for ARP scanning."""
    return _load_scapy() is not None


class Scanner:
    """
    High-level LAN scanner.
    """

    def __init__(
        self,
        timeout: int = DEFAULT_TIMEOUT,
        workers: int = DEFAULT_WORKERS,
    ) -> None:
        self.timeout = timeout
        self.workers = workers

        self._devices: dict[str, NetworkDevice] = {}

        self._lock = threading.Lock()

    @staticmethod
    def network_hosts(
        network: str,
    ) -> list[str]:
        """
        Return every host in a CIDR network.
        """
        return [
            str(host)
            for host in ipaddress.ip_network(
                network,
                strict=False,
            ).hosts()
        ]

    @staticmethod
    def resolve_hostname(
        address: str,
    ) -> str:
        """
        Resolve an IP address to a hostname.
        """
        try:
            hostname, _, _ = socket.gethostbyaddr(address)
            return hostname
        except OSError:
            return ""

    @staticmethod
    def tcp_connect(
        address: str,
        port: int,
        timeout: float,
    ) -> bool:
        """
        Test whether a TCP port is open.
        """
        try:
            with socket.create_connection(
                (address, port),
                timeout=timeout,
            ):
                return True
        except OSError:
            return False

    def arp_scan(
        self,
        network: str,
    ) -> list[NetworkDevice]:
        """
        Perform an ARP scan of a subnet.

        Requires Administrator rights and a packet-capture driver. When
        either is missing this returns an empty list and logs why, rather
        than raising -- callers fall back to the ICMP and TCP sweeps,
        which need no special privileges.

        Args:
            network: Target subnet in CIDR notation, e.g. ``192.168.0.0/24``.

        Returns:
            Devices that answered, sorted by IP address.
        """
        from utils.permissions import can_arp_scan, missing_capture_reason

        primitives = _load_scapy()

        if primitives is None or not can_arp_scan():
            logger.warning(
                "ARP scan of %s skipped: %s",
                network,
                missing_capture_reason() or "scapy unavailable",
            )
            return []

        arp_class, ether_class, send_receive = primitives

        packet = ether_class(dst="ff:ff:ff:ff:ff:ff") / arp_class(pdst=network)

        try:
            answered, _ = send_receive(
                packet,
                timeout=self.timeout,
                verbose=False,
            )
        except (OSError, RuntimeError) as exc:
            logger.error("ARP scan of %s failed: %s", network, exc)
            return []

        devices: list[NetworkDevice] = []

        for _, received in answered:
            device = NetworkDevice(
                ip=received.psrc,
                mac=received.hwsrc,
                discovery_method="arp",
            )

            devices.append(device)

            self._devices[device.ip] = device

        return sorted(
            devices,
            key=lambda device: tuple(int(part) for part in device.ip.split(".")),
        )

    # -- unprivileged sweeps ----------------------------------------------

    @staticmethod
    def arp_cache() -> dict[str, str]:
        """
        Read the system ARP cache, mapping IP address to MAC.

        This is the unprivileged way to obtain MAC addresses, and so the
        only way to identify device manufacturers when Npcap is absent.
        The kernel populates the cache as a side effect of any traffic,
        which means running an ICMP sweep first and reading the cache
        afterwards recovers most of what a raw ARP scan would have given.

        Multicast and broadcast entries are excluded: they are protocol
        artefacts, not devices, and would otherwise appear as phantom
        hosts in the results.

        Returns:
            IP to MAC in colon-separated upper case. Empty on failure.
        """
        returncode, stdout, _ = run_command(["arp", "-a"], timeout=10)

        if returncode != 0:
            return {}

        entries: dict[str, str] = {}

        for line in stdout.splitlines():
            match = re.match(
                r"\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})",
                line,
            )

            if match is None:
                continue

            address, mac = match.group(1), match.group(2)

            try:
                parsed = ipaddress.IPv4Address(address)
            except ipaddress.AddressValueError:
                continue

            if parsed.is_multicast or address.endswith(".255"):
                continue

            entries[address] = mac.replace("-", ":").upper()

        return entries

    def icmp_ping(self, address: str) -> tuple[bool, float | None, int | None]:
        """
        Ping a host with the system ``ping`` command.

        Uses the OS tool rather than a raw socket so that no elevation is
        needed -- raw ICMP sockets require Administrator on Windows.

        Returns:
            ``(alive, round_trip_ms, ttl)``. The TTL feeds OS
            fingerprinting; it is ``None`` when the host did not reply.
        """
        returncode, stdout, _ = run_command(
            ["ping", "-n", "1", "-w", str(int(self.timeout * 1000)), address],
            timeout=self.timeout + 2,
        )

        if returncode != 0:
            return False, None, None

        # Windows prints "Reply from 1.2.3.4: bytes=32 time=5ms TTL=64".
        # A "Destination host unreachable" reply also exits 0, so the
        # presence of a TTL is what actually distinguishes a live host.
        ttl_match = re.search(r"TTL[=:]\s*(\d+)", stdout, re.IGNORECASE)

        if ttl_match is None:
            return False, None, None

        time_match = re.search(r"[=<]\s*(\d+(?:\.\d+)?)\s*ms", stdout)

        latency = float(time_match.group(1)) if time_match else None

        return True, latency, int(ttl_match.group(1))

    def icmp_scan(self, network: str) -> list[NetworkDevice]:
        """
        Sweep a subnet with ICMP echo requests.

        The unprivileged counterpart to :meth:`arp_scan`: slower and it
        misses hosts that drop ICMP, but it needs no Npcap and no
        elevation, which makes it the default discovery path.

        Args:
            network: Target subnet in CIDR notation.

        Returns:
            Hosts that replied, sorted by IP address.
        """
        hosts = self.network_hosts(network)

        if not hosts:
            return []

        found: list[NetworkDevice] = []

        with ThreadPoolExecutor(max_workers=min(self.workers, len(hosts))) as executor:
            futures = {executor.submit(self.icmp_ping, host): host for host in hosts}

            for future in as_completed(futures):
                host = futures[future]

                try:
                    alive, latency, ttl = future.result()
                except Exception as exc:
                    logger.debug("ICMP probe of %s failed: %s", host, exc)
                    continue

                if not alive:
                    continue

                device = NetworkDevice(
                    ip=host,
                    alive=True,
                    response_time=latency,
                    ttl=ttl,
                    os=guess_os(ttl),
                    discovery_method="icmp",
                )

                found.append(device)

                with self._lock:
                    self._devices[host] = device

        return self._sorted(found)

    def tcp_scan(
        self,
        network: str,
        ports: list[int] | None = None,
    ) -> list[NetworkDevice]:
        """
        Find hosts by attempting TCP connections to common ports.

        Catches hosts that a firewall hides from ICMP but which still
        serve something -- printers, NAS boxes and routers typically
        answer on 80, 443 or 445 while dropping pings.

        Args:
            network: Target subnet in CIDR notation.
            ports: Ports to probe. Defaults to a small, fast set.
        """
        targets = ports or [80, 443, 445, 22, 3389]
        hosts = self.network_hosts(network)

        if not hosts:
            return []

        found: list[NetworkDevice] = []

        def probe(host: str) -> int | None:
            """Return the first open port on ``host``, or ``None``."""
            for port in targets:
                if self.tcp_connect(host, port, self.timeout):
                    return port

            return None

        with ThreadPoolExecutor(max_workers=min(self.workers, len(hosts))) as executor:
            futures = {executor.submit(probe, host): host for host in hosts}

            for future in as_completed(futures):
                host = futures[future]

                try:
                    port = future.result()
                except Exception as exc:
                    logger.debug("TCP probe of %s failed: %s", host, exc)
                    continue

                if port is None:
                    continue

                with self._lock:
                    device = self._devices.get(host)

                    if device is None:
                        device = NetworkDevice(
                            ip=host,
                            alive=True,
                            discovery_method="tcp",
                        )
                        self._devices[host] = device

                    if port not in device.open_ports:
                        device.open_ports.append(port)

                found.append(device)

        return self._sorted(found)

    def discover(
        self,
        network: str,
        methods: tuple[str, ...] = ("arp", "icmp"),
        resolve: bool = True,
        vendors: bool = True,
    ) -> list[NetworkDevice]:
        """
        Discover devices on a network and enrich what is found.

        Args:
            network: Target subnet in CIDR notation.
            methods: Discovery techniques to run, in order. ``"arp"`` is
                the most complete but needs Administrator and Npcap;
                it is skipped automatically when unavailable, so the
                default combination degrades to ICMP alone rather than
                returning nothing.
            resolve: Resolve hostnames for the devices found.
            vendors: Resolve manufacturer names from the MAC OUI.

        Returns:
            Every device found, de-duplicated by IP and sorted by address.
        """
        for method in methods:
            if method == "arp":
                self.arp_scan(network)
            elif method == "icmp":
                self.icmp_scan(network)
            elif method == "tcp":
                self.tcp_scan(network)
            else:
                logger.warning("Unknown discovery method %r, skipping", method)

        # Read the ARP cache after sweeping: the probes above populate it
        # as a side effect, so this recovers MAC addresses even when a
        # privileged ARP scan was unavailable.
        self._apply_arp_cache()

        devices = self.devices()

        if resolve:
            self._resolve_hostnames(devices)

        if vendors:
            self._resolve_vendors(devices)

        self._mark_roles(devices)

        return self._sorted(devices)

    def _apply_arp_cache(self) -> None:
        """Fill in missing MAC addresses from the system ARP cache."""
        cache = self.arp_cache()

        if not cache:
            return

        with self._lock:
            for address, mac in cache.items():
                device = self._devices.get(address)

                if device is not None and not device.mac:
                    device.mac = mac

    def _resolve_hostnames(self, devices: list[NetworkDevice]) -> None:
        """Resolve hostnames concurrently, leaving failures blank."""
        if not devices:
            return

        with ThreadPoolExecutor(max_workers=min(self.workers, len(devices))) as executor:
            futures = {
                executor.submit(self.resolve_hostname, device.ip): device for device in devices
            }

            for future in as_completed(futures):
                device = futures[future]

                try:
                    device.hostname = future.result()
                except Exception as exc:
                    logger.debug("Hostname resolution failed for %s: %s", device.ip, exc)
                    device.hostname = ""

    @staticmethod
    def _resolve_vendors(devices: list[NetworkDevice]) -> None:
        """Fill in manufacturer names from each device's MAC OUI."""
        from plugins.manufacturer_lookup import lookup_vendor

        for device in devices:
            if device.mac and not device.vendor:
                device.vendor = lookup_vendor(device.mac)

    def _mark_roles(self, devices: list[NetworkDevice]) -> None:
        """Flag which device is the default gateway and which is this host."""
        from services import windows_api
        from utils.helpers import local_ipv4

        try:
            found = windows_api.default_gateway()
        except OSError:
            found = None

        gateway = found[0] if found else None
        local = local_ipv4()

        for device in devices:
            device.is_gateway = device.ip == gateway
            device.is_local = device.ip == local

    @staticmethod
    def _sorted(devices: list[NetworkDevice]) -> list[NetworkDevice]:
        """Sort devices numerically by IP, de-duplicating by address."""
        unique = {device.ip: device for device in devices}

        def key(device: NetworkDevice) -> tuple[int, ...]:
            try:
                return tuple(int(part) for part in device.ip.split("."))
            except ValueError:
                return (0,)

        return sorted(unique.values(), key=key)

    def devices(self) -> list[NetworkDevice]:
        """
        Return cached devices.
        """
        return list(self._devices.values())

    def clear(self) -> None:
        """
        Clear cached scan results.
        """
        self._devices.clear()

    def ping(
        self,
        address: str,
        timeout: float | None = None,
    ) -> bool:
        """
        Check if a host accepts a TCP connection on port 80 or 443.
        """
        timeout = timeout or self.timeout

        return self.tcp_connect(address, 80, timeout) or self.tcp_connect(address, 443, timeout)

    def scan_ports(
        self,
        address: str,
        ports: list[int] | None = None,
    ) -> list[int]:
        """
        Scan TCP ports on a host.
        """
        if ports is None:
            ports = sorted(COMMON_PORTS)

        open_ports: list[int] = []

        with ThreadPoolExecutor(
            max_workers=min(self.workers, len(ports)),
        ) as executor:
            futures = {
                executor.submit(
                    self.tcp_connect,
                    address,
                    port,
                    self.timeout,
                ): port
                for port in ports
            }

            for future in as_completed(futures):
                port = futures[future]

                try:
                    if future.result():
                        open_ports.append(port)
                except Exception as exc:
                    logger.debug("Port scan failed for %s:%s: %s", address, port, exc)
                    continue

        return sorted(open_ports)

    def service_name(
        self,
        port: int,
    ) -> str:
        """
        Return the well-known service name for a port.
        """
        return COMMON_PORTS.get(port, "Unknown")

    def enrich(
        self,
        device: NetworkDevice,
        scan_ports: bool = True,
    ) -> NetworkDevice:
        """
        Enrich a discovered device with additional metadata.
        """
        start = time.perf_counter()

        if not device.hostname:
            device.hostname = self.resolve_hostname(device.ip)

        if scan_ports:
            device.open_ports = self.scan_ports(device.ip)

        device.response_time = round(
            (time.perf_counter() - start) * 1000,
            2,
        )

        if not device.vendor:
            device.vendor = self.vendor_lookup(device.mac)

        return device

    def enrich_all(
        self,
        scan_ports: bool = True,
    ) -> list[NetworkDevice]:
        """
        Enrich all cached devices concurrently.
        """
        devices = self.devices()

        with ThreadPoolExecutor(
            max_workers=self.workers,
        ) as executor:
            futures = [
                executor.submit(
                    self.enrich,
                    device,
                    scan_ports,
                )
                for device in devices
            ]

            for future in as_completed(futures):
                future.result()

        return devices

    @staticmethod
    def vendor_lookup(
        mac: str,
    ) -> str:
        """
        Placeholder MAC vendor lookup.

        A future implementation can replace this with an IEEE OUI
        database or an offline vendor database.
        """
        if not mac:
            return ""

        return "Unknown Vendor"

    def device(
        self,
        address: str,
    ) -> NetworkDevice | None:
        """
        Return a cached device by IP address.
        """
        return self._devices.get(address)

    def device_by_mac(
        self,
        mac: str,
    ) -> NetworkDevice | None:
        """
        Return a cached device by MAC address.
        """
        target = mac.casefold()

        for device in self.devices():
            if device.mac.casefold() == target:
                return device

        return None

    def device_by_hostname(
        self,
        hostname: str,
    ) -> NetworkDevice | None:
        """
        Return a cached device by hostname.
        """
        target = hostname.casefold()

        for device in self.devices():
            if device.hostname.casefold() == target:
                return device

        return None

    def alive_devices(self) -> list[NetworkDevice]:
        """
        Return all responsive devices.
        """
        return [device for device in self.devices() if device.alive]

    def devices_with_open_ports(
        self,
    ) -> list[NetworkDevice]:
        """
        Return devices exposing at least one open port.
        """
        return [device for device in self.devices() if device.open_ports]

    def filter(
        self,
        *,
        vendor: str | None = None,
        hostname: str | None = None,
        port: int | None = None,
    ) -> list[NetworkDevice]:
        """
        Filter cached devices.
        """
        devices = self.devices()

        if vendor is not None:
            target = vendor.casefold()
            devices = [device for device in devices if target in device.vendor.casefold()]

        if hostname is not None:
            target = hostname.casefold()
            devices = [device for device in devices if target in device.hostname.casefold()]

        if port is not None:
            devices = [device for device in devices if port in device.open_ports]

        return devices

    def statistics(self) -> dict[str, int]:
        """
        Return scan statistics.
        """
        devices = self.devices()

        return {
            "devices": len(devices),
            "alive": len([device for device in devices if device.alive]),
            "with_hostnames": len([device for device in devices if device.hostname]),
            "with_open_ports": len([device for device in devices if device.open_ports]),
        }

    def table(self) -> Table:
        """
        Build a Rich table containing discovered devices.
        """
        table = Table(title="LAN Devices")

        table.add_column("IP")
        table.add_column("Hostname")
        table.add_column("MAC")
        table.add_column("Vendor")
        table.add_column("Ports")
        table.add_column("Response")

        for device in sorted(
            self.devices(),
            key=lambda d: tuple(int(part) for part in d.ip.split(".")),
        ):
            table.add_row(
                device.ip,
                device.hostname or "-",
                device.mac,
                device.vendor or "-",
                ", ".join(map(str, device.open_ports)) if device.open_ports else "-",
                (f"{device.response_time:.2f} ms" if device.response_time is not None else "-"),
            )

        return table

    def summary(self) -> dict[str, object]:
        """
        Return a compact summary of the latest scan.
        """
        devices = self.devices()

        return {
            "statistics": self.statistics(),
            "devices": len(devices),
            "responsive": len(self.alive_devices()),
            "hosts_with_ports": len(self.devices_with_open_ports()),
        }

    def as_dict(self) -> list[dict[str, object]]:
        """
        Serialize cached scan results.
        """
        return [
            {
                "ip": device.ip,
                "mac": device.mac,
                "hostname": device.hostname,
                "vendor": device.vendor,
                "alive": device.alive,
                "open_ports": list(device.open_ports),
                "response_time": device.response_time,
                "os": device.os,
            }
            for device in self.devices()
        ]

    @staticmethod
    def validate_network(
        network: str,
    ) -> bool:
        """
        Validate CIDR notation.
        """
        try:
            ipaddress.ip_network(
                network,
                strict=False,
            )
            return True
        except ValueError:
            return False

    @staticmethod
    def network_information(
        network: str,
    ) -> dict[str, object]:
        """
        Return basic information about a network.
        """
        net = ipaddress.ip_network(
            network,
            strict=False,
        )

        return {
            "network": str(net.network_address),
            "broadcast": str(net.broadcast_address),
            "netmask": str(net.netmask),
            "prefix": net.prefixlen,
            "hosts": net.num_addresses - 2 if net.num_addresses > 2 else net.num_addresses,
        }

    def services(self) -> dict[int, str]:
        """
        Return the known TCP service mapping.
        """
        return dict(COMMON_PORTS)

    def port_summary(self) -> dict[int, int]:
        """
        Count how many devices expose each discovered port.
        """
        summary: dict[int, int] = {}

        for device in self.devices():
            for port in device.open_ports:
                summary[port] = summary.get(port, 0) + 1

        return dict(sorted(summary.items()))

    def export(self) -> dict[str, object]:
        """
        Export scan results.
        """
        return {
            "summary": self.summary(),
            "statistics": self.statistics(),
            "devices": self.as_dict(),
            "port_summary": self.port_summary(),
        }

    def rescan(
        self,
        network: str,
        *,
        scan_ports: bool = True,
    ) -> list[NetworkDevice]:
        """
        Clear previous results and perform a fresh scan.
        """
        self.clear()

        devices = self.discover(network)

        if scan_ports:
            self.enrich_all(scan_ports=True)

        return devices

    def host_exists(
        self,
        address: str,
    ) -> bool:
        """
        Return True if an IP exists in the current cache.
        """
        return address in self._devices

    def service_summary(
        self,
    ) -> dict[str, int]:
        """
        Count discovered services by name.
        """
        counts: dict[str, int] = {}

        for device in self.devices():
            for port in device.open_ports:
                name = self.service_name(port)
                counts[name] = counts.get(name, 0) + 1

        return dict(
            sorted(
                counts.items(),
                key=lambda item: item[0],
            )
        )

    def hostnames(self) -> list[str]:
        """
        Return all resolved hostnames.
        """
        return sorted({device.hostname for device in self.devices() if device.hostname})

    def addresses(self) -> list[str]:
        """
        Return all discovered IPv4 addresses.
        """
        return sorted(
            self._devices.keys(),
            key=lambda ip: tuple(int(part) for part in ip.split(".")),
        )

    def mac_addresses(self) -> list[str]:
        """
        Return all discovered MAC addresses.
        """
        return sorted({device.mac for device in self.devices() if device.mac})

    def clear_ports(self) -> None:
        """
        Remove cached port scan results while keeping hosts.
        """
        for device in self.devices():
            device.open_ports.clear()
            device.response_time = None

    def sort_by_ip(
        self,
    ) -> list[NetworkDevice]:
        """
        Return cached devices sorted by IPv4 address.
        """
        return sorted(
            self.devices(),
            key=lambda device: tuple(int(part) for part in device.ip.split(".")),
        )

    def sort_by_hostname(
        self,
    ) -> list[NetworkDevice]:
        """
        Return cached devices sorted by hostname.
        """
        return sorted(
            self.devices(),
            key=lambda device: (
                device.hostname.casefold(),
                device.ip,
            ),
        )

    def sort_by_response_time(
        self,
    ) -> list[NetworkDevice]:
        """
        Return cached devices sorted by response time.
        """
        return sorted(
            self.devices(),
            key=lambda device: (
                device.response_time if device.response_time is not None else float("inf")
            ),
        )

    def fastest_device(
        self,
    ) -> NetworkDevice | None:
        """
        Return the device with the lowest response time.
        """
        devices = [device for device in self.devices() if device.response_time is not None]

        if not devices:
            return None

        return min(
            devices,
            key=lambda device: device.response_time,
        )

    def slowest_device(
        self,
    ) -> NetworkDevice | None:
        """
        Return the device with the highest response time.
        """
        devices = [device for device in self.devices() if device.response_time is not None]

        if not devices:
            return None

        return max(
            devices,
            key=lambda device: device.response_time,
        )

    def refresh(
        self,
        network: str,
        *,
        scan_ports: bool = True,
    ) -> list[NetworkDevice]:
        """
        Refresh the scan results.
        """
        return self.rescan(
            network,
            scan_ports=scan_ports,
        )

    def __iter__(self):
        return iter(self.sort_by_ip())

    def __len__(self) -> int:
        return len(self._devices)

    def __getitem__(
        self,
        key: int | str,
    ) -> NetworkDevice:
        if isinstance(key, int):
            return self.sort_by_ip()[key]

        device = self.device(key)

        if device is None:
            raise KeyError(key)

        return device

    def __contains__(
        self,
        item: str,
    ) -> bool:
        """
        Supports lookup by IP address or MAC address.
        """
        if item in self._devices:
            return True

        target = item.casefold()

        return any(device.mac.casefold() == target for device in self.devices())

    def __bool__(self) -> bool:
        return bool(self._devices)

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}("
            f"devices={len(self)}, "
            f"responsive={len(self.alive_devices())})"
        )
