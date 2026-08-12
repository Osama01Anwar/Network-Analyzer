"""
Bluetooth radio and personal-area-network inspection.

Bluetooth is included because a Bluetooth PAN presents as a network
adapter, and because a 2.4 GHz radio actively transmitting is a genuine
cause of Wi-Fi interference on that band -- which the wireless panel
cannot otherwise explain.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from typing import Any

from core.logger import Logger
from utils.helpers import run_command

logger = Logger.get(__name__)

#: Lists Bluetooth devices via PnP, which needs no extra dependency.
_QUERY = (
    "Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | "
    "Select-Object FriendlyName,Status,InstanceId | "
    "ConvertTo-Csv -NoTypeInformation"
)


@dataclass(slots=True)
class BluetoothDevice:
    """A Bluetooth device known to Windows."""

    name: str
    status: str = ""
    instance_id: str = ""

    @property
    def connected(self) -> bool:
        """Whether the device is present and working."""
        return self.status.casefold() == "ok"

    @property
    def is_radio(self) -> bool:
        """
        Whether this entry is the host radio rather than a peer device.

        The radio enumerates under the USB or PCI bus; paired peripherals
        enumerate under ``BTHENUM``.
        """
        return not self.instance_id.upper().startswith("BTHENUM")

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "name": self.name,
            "status": self.status,
            "connected": self.connected,
            "is_radio": self.is_radio,
        }

    def __str__(self) -> str:
        return f"{self.name} ({self.status})"


class BluetoothMonitor:
    """Reads Bluetooth radio and device state."""

    @staticmethod
    def devices() -> list[BluetoothDevice]:
        """
        Return every Bluetooth device Windows knows about.

        Returns an empty list rather than raising on a machine with no
        Bluetooth hardware, which is the common case on a desktop.
        """
        returncode, stdout, _ = run_command(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _QUERY],
            timeout=25,
        )

        if returncode != 0 or not stdout.strip():
            return []

        found: list[BluetoothDevice] = []

        try:
            for row in csv.DictReader(io.StringIO(stdout)):
                name = (row.get("FriendlyName") or "").strip()

                if not name:
                    continue

                found.append(
                    BluetoothDevice(
                        name=name,
                        status=(row.get("Status") or "").strip(),
                        instance_id=(row.get("InstanceId") or "").strip(),
                    )
                )
        except csv.Error as exc:
            logger.debug("Could not parse Bluetooth device list: %s", exc)

        return found

    def radios(self) -> list[BluetoothDevice]:
        """Host Bluetooth radios."""
        return [device for device in self.devices() if device.is_radio]

    def peripherals(self) -> list[BluetoothDevice]:
        """Paired peripheral devices."""
        return [device for device in self.devices() if not device.is_radio]

    def available(self) -> bool:
        """Whether this machine has a working Bluetooth radio."""
        return any(radio.connected for radio in self.radios())

    def connected_peripherals(self) -> list[BluetoothDevice]:
        """Peripherals currently connected."""
        return [device for device in self.peripherals() if device.connected]

    def interference_risk(self) -> bool:
        """
        Whether Bluetooth is likely to be interfering with 2.4 GHz Wi-Fi.

        Bluetooth hops across the same 2.4 GHz band as Wi-Fi channels
        1-13. An active radio with connected peripherals is a plausible
        cause of degraded 2.4 GHz throughput, so this is offered as a
        *hypothesis* for the user to weigh rather than a measurement.
        """
        return self.available() and bool(self.connected_peripherals())

    def summary(self) -> dict[str, Any]:
        """A compact summary of Bluetooth state."""
        devices = self.devices()
        connected = [device for device in devices if device.connected]

        return {
            "available": self.available(),
            "devices": len(devices),
            "connected": len(connected),
            "radios": [radio.name for radio in self.radios()],
            "peripherals": [device.name for device in self.connected_peripherals()],
            "may_interfere_with_2_4ghz": self.interference_risk(),
        }


#: Shared monitor.
bluetooth = BluetoothMonitor()
