from __future__ import annotations

import platform
import socket
from dataclasses import dataclass
from typing import Any

import psutil


@dataclass(slots=True)
class InterfaceAddress:
    family: str
    address: str
    netmask: str
    broadcast: str
    ptp: str


@dataclass(slots=True)
class InterfaceStats:
    is_up: bool
    duplex: str
    speed_mbps: int
    mtu: int


class PsutilService:
    """
    Wrapper around psutil networking APIs.
    """

    def __init__(self) -> None:
        self._addr_map = psutil.net_if_addrs()
        self._stats_map = psutil.net_if_stats()

    def refresh(self) -> None:
        self._addr_map = psutil.net_if_addrs()
        self._stats_map = psutil.net_if_stats()

    @staticmethod
    def hostname() -> str:
        return socket.gethostname()

    @staticmethod
    def fqdn() -> str:
        return socket.getfqdn()

    @staticmethod
    def platform() -> dict[str, str]:
        return {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "processor": platform.processor(),
        }

    def interfaces(self) -> list[str]:
        return sorted(self._addr_map.keys())

    def interface_exists(self, name: str) -> bool:
        return name in self._addr_map

    def addresses(self, interface: str) -> list[InterfaceAddress]:
        result: list[InterfaceAddress] = []

        for item in self._addr_map.get(interface, []):
            if item.family == socket.AF_INET:
                family = "IPv4"
            elif item.family == socket.AF_INET6:
                family = "IPv6"
            elif getattr(psutil, "AF_LINK", object()) == item.family:
                family = "MAC"
            else:
                family = str(item.family)

            result.append(
                InterfaceAddress(
                    family=family,
                    address=item.address or "",
                    netmask=item.netmask or "",
                    broadcast=item.broadcast or "",
                    ptp=item.ptp or "",
                )
            )

        return result

    @staticmethod
    def _duplex_name(value: int) -> str:
        mapping = {
            psutil.NIC_DUPLEX_FULL: "Full",
            psutil.NIC_DUPLEX_HALF: "Half",
            psutil.NIC_DUPLEX_UNKNOWN: "Unknown",
        }
        return mapping.get(value, "Unknown")

    def stats(self, interface: str) -> InterfaceStats | None:
        stat = self._stats_map.get(interface)

        if stat is None:
            return None

        return InterfaceStats(
            is_up=stat.isup,
            duplex=self._duplex_name(stat.duplex),
            speed_mbps=stat.speed,
            mtu=stat.mtu,
        )

    @staticmethod
    def io_counters(pernic: bool = True) -> Any:
        return psutil.net_io_counters(pernic=pernic)

    def interface_io(self, interface: str) -> dict[str, int] | None:
        counters = self.io_counters(pernic=True)

        if interface not in counters:
            return None

        value = counters[interface]

        return {
            "bytes_sent": value.bytes_sent,
            "bytes_recv": value.bytes_recv,
            "packets_sent": value.packets_sent,
            "packets_recv": value.packets_recv,
            "errin": value.errin,
            "errout": value.errout,
            "dropin": value.dropin,
            "dropout": value.dropout,
        }

    @staticmethod
    def overall_io() -> dict[str, int]:
        io = psutil.net_io_counters()

        return {
            "bytes_sent": io.bytes_sent,
            "bytes_recv": io.bytes_recv,
            "packets_sent": io.packets_sent,
            "packets_recv": io.packets_recv,
            "errin": io.errin,
            "errout": io.errout,
            "dropin": io.dropin,
            "dropout": io.dropout,
        }

    def summary(self) -> dict[str, dict[str, Any]]:
        self.refresh()

        data: dict[str, dict[str, Any]] = {}

        for interface in self.interfaces():
            data[interface] = {
                "addresses": self.addresses(interface),
                "stats": self.stats(interface),
                "io": self.interface_io(interface),
            }

        return data
