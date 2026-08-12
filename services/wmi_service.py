"""
Windows Management Instrumentation wrapper.

WMI is a COM client, and COM is apartment-threaded: a connection created
on one thread cannot be used from another, and every thread that touches
COM must call ``CoInitialize`` first. The background watchers in
:mod:`monitoring` poll from their own threads, so a single shared
connection raised ``x_wmi: Unexpected COM Error`` on every poll.

The connection is therefore held in thread-local storage and created --
after initialising COM -- on first use in each thread.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any

import pythoncom
import wmi

from core.logger import Logger

logger = Logger.get(__name__)

#: Per-thread COM state. Each thread gets its own connection, and its own
#: record of whether it has already initialised COM.
_local = threading.local()


@dataclass(slots=True)
class AdapterWMI:
    interface_index: int
    name: str
    description: str
    manufacturer: str
    mac_address: str
    adapter_type: str
    net_connection_id: str
    net_connection_status: int | None
    physical_adapter: bool
    pnp_device_id: str
    service_name: str
    speed: int | None
    guid: str
    installed: bool
    enabled: bool


@dataclass(slots=True)
class DriverWMI:
    description: str
    driver_version: str
    driver_date: str
    manufacturer: str
    device_id: str
    inf_name: str


def _connection() -> Any:
    """
    Return this thread's WMI connection, creating it if needed.

    ``CoInitialize`` is called once per thread before the first
    connection. It is safe to call repeatedly -- COM reference-counts it
    -- but the flag avoids the cost on every access.

    Raises:
        wmi.x_wmi: If COM could not be initialised or the connection
            could not be opened on this thread.
    """
    client = getattr(_local, "client", None)

    if client is not None:
        return client

    if not getattr(_local, "com_ready", False):
        try:
            pythoncom.CoInitialize()
        except Exception as exc:
            # Already initialised on this thread with a different model,
            # which is fine -- the connection below will still work.
            logger.debug("CoInitialize on %s: %s", threading.current_thread().name, exc)

        _local.com_ready = True

    client = wmi.WMI()
    _local.client = client

    return client


class WMIService:
    """
    Windows Management Instrumentation wrapper.

    Safe to share across threads: the underlying connection is
    thread-local, so each thread transparently gets its own.
    """

    @property
    def _client(self) -> Any:
        """This thread's WMI connection."""
        return _connection()

    @staticmethod
    def _status_name(status: int | None) -> str:
        mapping = {
            0: "Disconnected",
            1: "Connecting",
            2: "Connected",
            3: "Disconnecting",
            4: "Hardware Not Present",
            5: "Hardware Disabled",
            6: "Hardware Malfunction",
            7: "Media Disconnected",
            8: "Authenticating",
            9: "Authentication Succeeded",
            10: "Authentication Failed",
            11: "Invalid Address",
            12: "Credentials Required",
        }

        return mapping.get(status, "Unknown")

    def adapters(self) -> list[AdapterWMI]:
        adapters: list[AdapterWMI] = []

        for nic in self._client.Win32_NetworkAdapter():
            speed = None

            try:
                if nic.Speed:
                    speed = int(nic.Speed)
            except Exception:
                pass

            adapters.append(
                AdapterWMI(
                    interface_index=nic.InterfaceIndex or -1,
                    name=nic.Name or "",
                    description=nic.Description or "",
                    manufacturer=nic.Manufacturer or "",
                    mac_address=nic.MACAddress or "",
                    adapter_type=nic.AdapterType or "",
                    net_connection_id=nic.NetConnectionID or "",
                    net_connection_status=nic.NetConnectionStatus,
                    physical_adapter=bool(getattr(nic, "PhysicalAdapter", False)),
                    pnp_device_id=nic.PNPDeviceID or "",
                    service_name=nic.ServiceName or "",
                    speed=speed,
                    guid=nic.GUID or "",
                    installed=bool(nic.Installed),
                    enabled=bool(nic.NetEnabled),
                )
            )

        return adapters

    def adapter_by_name(self, name: str) -> AdapterWMI | None:
        for adapter in self.adapters():
            if adapter.name == name:
                return adapter

        return None

    def adapter_by_interface(self, interface_index: int) -> AdapterWMI | None:
        for adapter in self.adapters():
            if adapter.interface_index == interface_index:
                return adapter

        return None

    def drivers(self) -> list[DriverWMI]:
        drivers: list[DriverWMI] = []

        for driver in self._client.Win32_PnPSignedDriver():
            try:
                drivers.append(
                    DriverWMI(
                        description=driver.Description or "",
                        driver_version=driver.DriverVersion or "",
                        driver_date=driver.DriverDate or "",
                        manufacturer=driver.Manufacturer or "",
                        device_id=driver.DeviceID or "",
                        inf_name=driver.InfName or "",
                    )
                )
            except Exception:
                continue

        return drivers

    def operating_system(self) -> dict[str, Any]:
        os_info = self._client.Win32_OperatingSystem()[0]

        return {
            "caption": os_info.Caption,
            "version": os_info.Version,
            "build": os_info.BuildNumber,
            "architecture": os_info.OSArchitecture,
            "serial": os_info.SerialNumber,
            "boot_time": os_info.LastBootUpTime,
        }

    def computer_system(self) -> dict[str, Any]:
        system = self._client.Win32_ComputerSystem()[0]

        return {
            "manufacturer": system.Manufacturer,
            "model": system.Model,
            "hostname": system.Name,
            "domain": system.Domain,
            "memory_bytes": int(system.TotalPhysicalMemory),
            "users": system.NumberOfLogicalProcessors,
        }

    def configurations(self) -> list[dict[str, Any]]:
        configurations: list[dict[str, Any]] = []

        for cfg in self._client.Win32_NetworkAdapterConfiguration(IPEnabled=True):
            configurations.append(
                {
                    "description": cfg.Description,
                    "mac": cfg.MACAddress,
                    "dhcp": bool(cfg.DHCPEnabled),
                    "dhcp_server": cfg.DHCPServer,
                    "dns": list(cfg.DNSServerSearchOrder or []),
                    "gateway": list(cfg.DefaultIPGateway or []),
                    "ip": list(cfg.IPAddress or []),
                    "subnet": list(cfg.IPSubnet or []),
                }
            )

        return configurations
