"""
Shared test fixtures.

Everything is mocked at the **services** boundary rather than deeper in,
which is the whole reason the services/core split exists: the suite runs
with no Administrator rights, no Npcap, no Location Services and no
network, on any machine.

Captured ``netsh`` output lives in :mod:`tests.fixtures` so the parsers
are tested against real Windows text rather than something invented to
match the implementation.
"""

from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.alert_manager import AlertManager  # noqa: E402
from core.event_bus import EventBus  # noqa: E402
from models.adapter import Adapter  # noqa: E402
from models.device import NetworkDevice  # noqa: E402
from models.monitor import MonitorSample  # noqa: E402
from models.report import Report  # noqa: E402
from models.speedtest import SpeedTestResult  # noqa: E402
from models.wifi_network import WiFiNetwork  # noqa: E402


# --------------------------------------------------------------------------
# Isolation
# --------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _quiet_logging():
    """
    Silence logging for the duration of each test.

    Autouse: the managers log freely, and a test run that prints a
    thousand INFO lines hides the failures.
    """
    import logging

    logging.disable(logging.CRITICAL)

    yield

    logging.disable(logging.NOTSET)


@pytest.fixture
def tmp_exports(tmp_path: Path) -> Path:
    """An isolated export directory."""
    target = tmp_path / "exports"
    target.mkdir()

    return target


@pytest.fixture
def bus() -> EventBus:
    """A fresh event bus, isolated from the shared singleton."""
    return EventBus()


@pytest.fixture
def alerts(bus: EventBus) -> AlertManager:
    """An alert manager with cooldown disabled, for deterministic tests."""
    return AlertManager(bus=bus, cooldown=0)


# --------------------------------------------------------------------------
# Domain objects
# --------------------------------------------------------------------------


@pytest.fixture
def adapter() -> Adapter:
    """A connected wireless adapter."""
    return Adapter(
        name="Wi-Fi",
        description="Intel(R) Wi-Fi 6E AX211 160MHz",
        adapter_type="Wireless",
        status="Up",
        enabled=True,
        mac_address="5A:9A:35:33:53:1D",
        ipv4=["192.168.0.51"],
        ipv6=["fe80::1"],
        gateway="192.168.0.1",
        dns_servers=["192.168.0.1"],
        mtu=1500,
        speed_mbps=650,
        is_wireless=True,
    )


@pytest.fixture
def adapters(adapter: Adapter) -> list[Adapter]:
    """A representative mix of adapters."""
    return [
        adapter,
        Adapter(
            name="Ethernet",
            adapter_type="Ethernet",
            status="Down",
            enabled=True,
            mac_address="6C:0B:5E:16:31:57",
            ipv4=["169.254.18.86"],
        ),
        Adapter(
            name="Loopback Pseudo-Interface 1",
            adapter_type="Loopback",
            status="Up",
            enabled=True,
            ipv4=["127.0.0.1"],
            is_loopback=True,
        ),
    ]


@pytest.fixture
def network() -> WiFiNetwork:
    """A secured 5 GHz network."""
    return WiFiNetwork(
        ssid="Marwat-5G-",
        bssid="AA:BB:CC:DD:EE:FF",
        signal=-54,
        frequency=5180,
        auth="WPA2-Personal",
        encryption="CCMP",
        signal_percent=92,
    )


@pytest.fixture
def networks(network: WiFiNetwork) -> list[WiFiNetwork]:
    """A mix of secured, open and hidden networks."""
    return [
        network,
        WiFiNetwork(
            ssid="Guest",
            bssid="11:22:33:44:55:66",
            signal=-75,
            frequency=2437,
            auth="Open",
            encryption="None",
            signal_percent=50,
        ),
        WiFiNetwork(
            ssid="",
            bssid="99:88:77:66:55:44",
            signal=-85,
            frequency=2412,
            signal_percent=30,
            hidden=True,
        ),
    ]


@pytest.fixture
def device() -> NetworkDevice:
    """A discovered LAN device."""
    return NetworkDevice(
        ip="192.168.0.1",
        mac="EC:22:80:C5:54:19",
        hostname="router.local",
        vendor="Example Networks",
        response_time=1.5,
        ttl=64,
        os="Linux / Unix / Android",
        is_gateway=True,
        discovery_method="icmp",
    )


@pytest.fixture
def sample() -> MonitorSample:
    """A resource-utilisation sample."""
    return MonitorSample(
        timestamp=datetime(2026, 1, 1, 12, 0, 0),
        cpu_percent=25.0,
        memory_percent=60.0,
        disk_percent=70.0,
        bytes_sent=1_000_000,
        bytes_received=5_000_000,
        upload_bps=800_000.0,
        download_bps=4_000_000.0,
        packets_sent=1000,
        packets_received=5000,
        active_connections=42,
    )


@pytest.fixture
def speedtest_result() -> SpeedTestResult:
    """A completed speed test."""
    return SpeedTestResult(
        timestamp=datetime(2026, 1, 1, 12, 0, 0),
        download_mbps=120.5,
        upload_mbps=42.3,
        ping_ms=18.2,
        server_name="Lahore",
        server_country="Pakistan",
        sponsor="Example ISP",
        isp="Example ISP",
        external_ip="203.0.113.5",
        jitter_ms=3.1,
        packet_loss_percent=0.0,
    )


@pytest.fixture
def report() -> Report:
    """A report with one tabular and one key/value section."""
    built = Report(title="Test Report", hostname="TEST-HOST")

    built.summary = {"Connected": True, "Adapters": 2}
    built.add_section(
        "Adapters",
        rows=[
            {"Name": "Wi-Fi", "IPv4": ["192.168.0.51"], "Up": True},
            {"Name": "Ethernet", "IPv4": [], "Up": False},
        ],
    )
    built.add_section("Connection", data={"Gateway": "192.168.0.1", "Latency": 12.5})

    return built


# --------------------------------------------------------------------------
# Service doubles
# --------------------------------------------------------------------------


class FakeNetsh:
    """
    A :class:`~services.netsh_service.NetshService` returning fixed text.

    Substituting at ``_run`` keeps every parser under test while removing
    the subprocess, so the Wi-Fi code is fully exercised on a machine
    where Location Services blocks the real command.
    """

    def __init__(self, interfaces: str = "", networks: str = "", profiles: str = ""):
        from tests import fixtures

        self.interfaces_text = interfaces or fixtures.NETSH_INTERFACES
        self.networks_text = networks or fixtures.NETSH_NETWORKS
        self.profiles_text = profiles or fixtures.NETSH_PROFILES
        self.calls: list[tuple[str, ...]] = []

    def __call__(self, *args: str) -> str:
        self.calls.append(args)

        if "interfaces" in args:
            return self.interfaces_text

        if "networks" in args:
            return self.networks_text

        return self.profiles_text


@pytest.fixture
def netsh():
    """A :class:`~services.netsh_service.NetshService` backed by fixtures."""
    from services.netsh_service import NetshService

    service = NetshService()
    service._run = FakeNetsh()  # type: ignore[method-assign]

    return service


class FakeRequests:
    """A requests service with scripted connectivity answers."""

    def __init__(self, available: Any = True, public_ip: Any = None):
        self.pattern = list(available) if isinstance(available, list) else None
        self.fixed = available if self.pattern is None else None
        self.calls = 0
        self._public_ip = public_ip

    def is_internet_available(self) -> bool:
        """Return the next scripted availability answer."""
        self.calls += 1

        if self.pattern is None:
            return bool(self.fixed)

        index = min(self.calls - 1, len(self.pattern) - 1)

        return bool(self.pattern[index])

    def public_ip(self, force: bool = False) -> Any:
        """Return the configured public IP result."""
        return self._public_ip

    def get_json(self, url: str, **kwargs: Any) -> Any:
        """Return nothing, so geolocation degrades in tests."""
        return None

    def get_text(self, url: str, **kwargs: Any) -> Any:
        """Return nothing."""
        return None


@pytest.fixture
def fake_requests() -> FakeRequests:
    """A requests service that reports the internet as reachable."""
    return FakeRequests()


class FakeAdapterManager:
    """An adapter manager returning a fixed list."""

    def __init__(self, items: list[Adapter]):
        self.items = items
        self.calls = 0

    def adapters(self) -> list[Adapter]:
        """Return the configured adapters."""
        self.calls += 1

        return self.items

    def names(self) -> list[str]:
        """Return the configured adapter names."""
        return [item.name for item in self.items]

    def adapter(self, name: str) -> Adapter | None:
        """Return one adapter by name."""
        return next((item for item in self.items if item.name == name), None)

    def active_adapter(self) -> Adapter | None:
        """Return the first adapter that has a gateway."""
        return next((item for item in self.items if item.gateway), None)


@pytest.fixture
def fake_adapters(adapters: list[Adapter]) -> FakeAdapterManager:
    """An adapter manager backed by the sample adapters."""
    return FakeAdapterManager(adapters)
