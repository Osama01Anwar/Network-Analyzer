"""
Optional capabilities.

Each plugin is independent and degrades on its own: a missing Bluetooth
radio, a rate-limited geolocation provider or a machine with no proxy
configured all yield an empty result rather than an error.

``manufacturer_lookup`` and ``geoip`` are used by the core managers;
the rest are surfaced by the CLI and reports.
"""

from __future__ import annotations

# NOTE: the shared `bluetooth` and `geoip` *instances* are deliberately
# not re-exported here. Importing them under those names would rebind the
# attributes ``plugins.bluetooth`` and ``plugins.geoip`` from the
# submodules to the objects, so `import plugins.bluetooth` would then
# yield a BluetoothMonitor rather than a module. Import them explicitly:
#
#     from plugins.bluetooth import bluetooth
#     from plugins.geoip import geoip
from plugins.bluetooth import BluetoothDevice, BluetoothMonitor
from plugins.custom_plugin import ExamplePlugin, Plugin, run_all
from plugins.geoip import GeoIP, Location, locate
from plugins.manufacturer_lookup import (
    ManufacturerLookup,
    lookup_service,
    lookup_vendor,
)
from plugins.notifications import DesktopNotifier, desktop_notifier, notify
from plugins.proxy import ProxyConfig, ProxyDetector, proxy_detector

__all__ = [
    "BluetoothDevice",
    "BluetoothMonitor",
    "DesktopNotifier",
    "ExamplePlugin",
    "GeoIP",
    "Location",
    "ManufacturerLookup",
    "Plugin",
    "ProxyConfig",
    "ProxyDetector",
    "desktop_notifier",
    "locate",
    "lookup_service",
    "lookup_vendor",
    "notify",
    "proxy_detector",
    "run_all",
]
