"""
Shared data models used throughout the application.

Every model here is a ``@dataclass(slots=True)``. Pydantic is reserved
for the configuration boundary in :mod:`config`; these types are built
thousands of times per session on hot paths such as the per-second
monitor sample, where per-instance validation would not earn its cost.
"""

from __future__ import annotations

from models.adapter import Adapter
from models.connection import Connection
from models.device import Device, NetworkDevice
from models.event import Event
from models.gateway import Gateway
from models.monitor import MonitorSample, MonitorSummary, MonitorThresholds
from models.report import Report, ReportSection
from models.signal import Signal, SignalSample
from models.speedtest import SpeedTestHistory, SpeedTestResult, SpeedTestServer
from models.wifi_network import WiFiNetwork

__all__ = [
    "Adapter",
    "Connection",
    "Device",
    "Event",
    "Gateway",
    "MonitorSample",
    "MonitorSummary",
    "MonitorThresholds",
    "NetworkDevice",
    "Report",
    "ReportSection",
    "Signal",
    "SignalSample",
    "SpeedTestHistory",
    "SpeedTestResult",
    "SpeedTestServer",
    "WiFiNetwork",
]
