"""
Tests for the granular core facades and the remaining plugins.

These modules are thin by design -- they delegate to the managers rather
than reimplementing anything -- so the tests confirm delegation,
degradation and the derived logic each one adds.
"""

from __future__ import annotations

import pytest

from tests import fixtures


class TestGatewayManager:
    """Default gateway inspection."""

    @pytest.fixture
    def manager(self):
        from core.gateway_manager import GatewayManager

        return GatewayManager()

    def test_default_gateway_shape(self, manager):
        gateway = manager.default()

        if gateway is not None:
            assert gateway.address
            assert gateway.interface
            assert gateway.family == "IPv4"

    def test_all_gateways_flag_the_default(self, manager):
        gateways = manager.all_gateways()

        assert len([item for item in gateways if item.is_default]) <= 1

    def test_untested_gateway_reports_untested(self):
        """"Not measured" is different from "unreachable"."""
        from models.gateway import Gateway

        gateway = Gateway(address="192.168.0.1", interface="Wi-Fi")

        assert gateway.reachable is None
        assert gateway.status == "Untested"

    def test_test_populates_reachability(self, manager, monkeypatch: pytest.MonkeyPatch):
        from core.diagnostics import PingResult

        monkeypatch.setattr(
            type(manager),
            "diagnostics",
            property(
                lambda self: type(
                    "D",
                    (),
                    {
                        "ping": staticmethod(
                            lambda host, count=1: PingResult(
                                host=host,
                                reachable=True,
                                transmitted=count,
                                received=count,
                                packet_loss=0.0,
                                minimum=1.0,
                                average=1.5,
                                maximum=2.0,
                                duration=10.0,
                            )
                        )
                    },
                )()
            ),
        )

        gateway = manager.test()

        if gateway is not None:
            assert gateway.reachable
            assert gateway.latency_ms == 1.5

    def test_no_gateway_yields_none(self, manager, monkeypatch: pytest.MonkeyPatch):
        import core.gateway_manager as module

        monkeypatch.setattr(module.windows_api, "default_gateway", lambda: None)

        assert manager.default() is None
        assert manager.test() is None
        assert manager.address() is None

    def test_routing_table_is_read(self, manager):
        assert isinstance(manager.routing_table(), str)


class TestInterfaceManager:
    """Interface enumeration and control."""

    @pytest.fixture
    def manager(self, fake_adapters):
        from core.interface_manager import InterfaceManager

        return InterfaceManager(fake_adapters)

    def test_lists_and_filters(self, manager):
        assert manager.names()
        assert manager.up()
        assert manager.down()

    def test_physical_excludes_virtual_and_loopback(self, manager):
        """Usually what a user means by "my network adapters"."""
        names = {item.name for item in manager.physical()}

        assert "Loopback Pseudo-Interface 1" not in names

    def test_get_unknown_raises_and_lists_the_alternatives(self, manager):
        from utils.exceptions import AdapterNotFoundError

        with pytest.raises(AdapterNotFoundError, match="Available"):
            manager.get("NoSuchAdapter")

    def test_get_known_returns_the_adapter(self, manager):
        assert manager.get("Wi-Fi").name == "Wi-Fi"

    def test_statistics_count_categories(self, manager):
        stats = manager.statistics()

        assert stats["total"] == 3
        assert stats["loopback"] == 1
        assert stats["wireless"] == 1

    def test_enable_requires_elevation(self, manager, monkeypatch: pytest.MonkeyPatch):
        import utils.permissions as permissions
        from utils.exceptions import PermissionDeniedError

        monkeypatch.setattr(permissions, "is_admin", lambda: False)

        with pytest.raises(PermissionDeniedError):
            manager.enable("Wi-Fi")

    def test_summary(self, manager):
        assert len(manager.summary()["interfaces"]) == 3


class TestTracerouteManager:
    """Path analysis."""

    @pytest.fixture
    def hops(self):
        from core.diagnostics import TraceHop

        # 203.0.113.0/24 is TEST-NET-3, which Python classifies as
        # private, so a routable address is used for the ISP hop.
        return [
            TraceHop(hop=1, address="192.168.0.1", hostname="router", latency=1.0),
            TraceHop(hop=2, address="10.0.0.1", hostname="", latency=8.0),
            TraceHop(hop=3, address="72.14.1.1", hostname="isp", latency=12.0),
            TraceHop(hop=4, address="", hostname="", latency=None),
            TraceHop(hop=5, address="8.8.8.8", hostname="dns", latency=45.0),
        ]

    @pytest.fixture
    def manager(self):
        from core.traceroute_manager import TracerouteManager

        return TracerouteManager()

    def test_responding_excludes_timeouts(self, manager, hops):
        assert len(manager.responding(hops)) == 4

    def test_private_hops_are_the_local_side(self, manager, hops):
        assert len(manager.private_hops(hops)) == 2

    def test_exit_hop_is_the_first_public_address(self, manager, hops):
        """Where traffic leaves your control, and blame shifts upstream."""
        exit_hop = manager.exit_hop(hops)

        assert exit_hop is not None
        assert exit_hop.address == "72.14.1.1"

    def test_slowest_hop(self, manager, hops):
        assert manager.slowest_hop(hops).address == "8.8.8.8"

    def test_biggest_jump_localises_the_bottleneck(self, manager, hops):
        """
        Latency is cumulative, so the largest *increase* identifies the
        bottleneck; the largest total merely names the farthest hop.
        """
        jump = manager.biggest_jump(hops)

        assert jump is not None
        assert jump[0].address == "8.8.8.8"
        assert jump[1] == pytest.approx(33.0)

    def test_biggest_jump_needs_two_responses(self, manager):
        from core.diagnostics import TraceHop

        assert manager.biggest_jump([TraceHop(1, "1.1.1.1", "", 5.0)]) is None

    def test_analyse_shape(self, manager, monkeypatch: pytest.MonkeyPatch, hops):
        monkeypatch.setattr(manager, "trace", lambda host="8.8.8.8", max_hops=30: hops)

        analysis = manager.analyse()

        assert analysis["hops"] == 5
        assert analysis["responding"] == 4
        assert analysis["timed_out"] == 1
        assert analysis["exit_hop"]["address"] == "72.14.1.1"


class TestProcessNetwork:
    """Per-process socket activity."""

    @pytest.fixture
    def manager(self):
        from core.process_network import ProcessNetworkManager

        return ProcessNetworkManager()

    def test_lists_connections(self, manager):
        """Read-only and unprivileged for this process's own sockets."""
        assert isinstance(manager.connections(), list)

    def test_statistics_shape(self, manager):
        stats = manager.statistics()

        for key in ("total", "established", "listening", "tcp", "udp"):
            assert key in stats

    def test_grouping_by_process(self, manager):
        usage = manager.by_process()

        assert usage == sorted(usage, key=lambda item: item.connections, reverse=True)

    def test_remote_hosts_exclude_loopback(self, manager):
        """Local inter-process traffic is not a network conversation."""
        for address in manager.remote_hosts():
            assert not address.startswith("127.")
            assert address != "::1"

    def test_connection_service_lookup(self):
        from core.process_network import Connection

        item = Connection(
            pid=1,
            process="chrome.exe",
            status="ESTABLISHED",
            protocol="TCP",
            local_address="192.168.0.51",
            local_port=50000,
            remote_address="1.2.3.4",
            remote_port=443,
        )

        assert item.service == "HTTPS"
        assert "chrome.exe" in str(item)

    def test_summary(self, manager):
        assert "statistics" in manager.summary()


class TestSSIDScanner:
    """The scanning-focused wireless facade."""

    @pytest.fixture
    def scanner(self, netsh):
        from core.ssid_scanner import SSIDScanner
        from core.wifi_manager import WiFiManager

        return SSIDScanner(WiFiManager(netsh=netsh))

    def test_unique_ssids(self, scanner):
        assert scanner.ssids() == ["Marwat-5G-", "Guest"]

    def test_access_points_for_one_ssid(self, scanner):
        """A mesh network appears as several radios sharing a name."""
        assert len(scanner.access_points("Marwat-5G-")) == 2

    def test_bssids_are_unique_per_radio(self, scanner):
        assert len(set(scanner.bssids())) == 4

    def test_hidden_and_open(self, scanner):
        assert len(scanner.hidden()) == 1
        assert len(scanner.open_networks()) == 1

    def test_congestion(self, scanner):
        assert scanner.congestion(minimum=2) == {6: 2}

    def test_summary(self, scanner):
        summary = scanner.summary()

        assert summary["unique_ssids"] == 2
        assert summary["access_points"] == 4


class TestEthernetManager:
    """Wired adapters."""

    @pytest.fixture
    def manager(self, fake_adapters):
        from core.ethernet_manager import EthernetManager

        return EthernetManager(fake_adapters)

    def test_excludes_wireless_and_loopback(self, manager):
        assert {item.name for item in manager.all()} == {"Ethernet"}

    def test_cable_unplugged_is_distinct_from_disabled(self, manager):
        """A specific, actionable condition worth separating."""
        assert manager.cable_unplugged() == ["Ethernet"]

    def test_no_link(self, manager):
        assert not manager.has_link()
        assert manager.primary() is None

    def test_summary(self, manager):
        assert manager.summary()["adapters"] == 1


class TestHotspot:
    """Mobile hotspot status."""

    def test_unsupported_hosted_network(self, monkeypatch: pytest.MonkeyPatch):
        import plugins.hotspot as module

        output = "Hosted network supported  : No"

        monkeypatch.setattr(module, "run_command", lambda *a, **k: (0, output, ""))
        monkeypatch.setattr(module.HotspotMonitor, "_hotspot_adapter", staticmethod(lambda: ""))

        status = module.HotspotMonitor.status()

        assert not status.supported
        assert not status.active
        assert "not supported" in str(status)

    def test_active_hosted_network_is_parsed(self, monkeypatch: pytest.MonkeyPatch):
        import plugins.hotspot as module

        output = """
    Hosted network supported  : Yes
    Status                    : Started
    SSID name                 : "MyHotspot"
    Authentication            : WPA2-Personal
    Number of clients         : 2
"""

        monkeypatch.setattr(module, "run_command", lambda *a, **k: (0, output, ""))

        status = module.HotspotMonitor.status()

        assert status.active
        assert status.ssid == "MyHotspot"
        assert status.clients == 2
        assert "MyHotspot" in str(status)

    def test_start_rejects_a_short_key(self, monkeypatch: pytest.MonkeyPatch):
        import plugins.hotspot as module
        import utils.permissions as permissions
        from utils.exceptions import ScanError

        monkeypatch.setattr(permissions, "is_admin", lambda: True)

        with pytest.raises(ScanError, match="8 characters"):
            module.HotspotMonitor.start("ssid", "short")

    def test_start_requires_elevation(self, monkeypatch: pytest.MonkeyPatch):
        import plugins.hotspot as module
        import utils.permissions as permissions
        from utils.exceptions import PermissionDeniedError

        monkeypatch.setattr(permissions, "is_admin", lambda: False)

        with pytest.raises(PermissionDeniedError):
            module.HotspotMonitor.start("ssid", "longenoughkey")


class TestBluetooth:
    """Bluetooth inspection."""

    @pytest.fixture
    def monitor(self, monkeypatch: pytest.MonkeyPatch):
        import plugins.bluetooth as module

        csv_output = (
            '"FriendlyName","Status","InstanceId"\r\n'
            '"Intel Wireless Bluetooth","OK","USB\\VID_8087"\r\n'
            '"Headphones","OK","BTHENUM\\DEV_1122"\r\n'
            '"Old Mouse","Unknown","BTHENUM\\DEV_3344"\r\n'
        )

        monkeypatch.setattr(module, "run_command", lambda *a, **k: (0, csv_output, ""))

        return module.BluetoothMonitor()

    def test_separates_radios_from_peripherals(self, monitor):
        """The host radio enumerates on USB; peers enumerate on BTHENUM."""
        assert [item.name for item in monitor.radios()] == ["Intel Wireless Bluetooth"]
        assert len(monitor.peripherals()) == 2

    def test_connected_peripherals(self, monitor):
        assert [item.name for item in monitor.connected_peripherals()] == ["Headphones"]

    def test_interference_hypothesis(self, monitor):
        """Bluetooth shares the 2.4 GHz band with Wi-Fi channels 1-13."""
        assert monitor.available()
        assert monitor.interference_risk()

    def test_no_bluetooth_hardware(self, monkeypatch: pytest.MonkeyPatch):
        import plugins.bluetooth as module

        monkeypatch.setattr(module, "run_command", lambda *a, **k: (1, "", ""))

        monitor = module.BluetoothMonitor()

        assert monitor.devices() == []
        assert not monitor.available()
        assert not monitor.interference_risk()

    def test_summary(self, monitor):
        summary = monitor.summary()

        assert summary["devices"] == 3
        assert summary["connected"] == 2


class TestCustomPlugin:
    """The plugin template."""

    def test_safe_collect_captures_failures(self):
        from plugins.custom_plugin import Plugin

        class Boom(Plugin):
            name = "boom"

            def collect(self):
                raise RuntimeError("plugin exploded")

        result = Boom().safe_collect()

        assert result["available"]
        assert "plugin exploded" in result["error"]

    def test_unavailable_plugin_is_skipped(self):
        from plugins.custom_plugin import Plugin

        class Absent(Plugin):
            name = "absent"

            def available(self):
                return False

            def collect(self):
                raise AssertionError("must not be called")

        assert not Absent().safe_collect()["available"]

    def test_successful_collection(self):
        from plugins.custom_plugin import Plugin, run_all

        class Simple(Plugin):
            name = "simple"

            def collect(self):
                return {"value": 42}

        results = run_all([Simple()])

        assert results["simple"]["value"] == 42


class TestPublicIPManager:
    """Public address facade."""

    def test_degrades_when_unavailable(self):
        from core.public_ip import PublicIPManager

        from tests.conftest import FakeRequests

        manager = PublicIPManager(FakeRequests(public_ip=None))

        assert manager.address() == ""
        assert manager.isp() == ""
        assert manager.location() == ""
        assert manager.coordinates() is None
        assert not manager.summary()["available"]

    def test_reports_details_when_available(self):
        from core.public_ip import PublicIPManager
        from services.requests_service import PublicIP

        from tests.conftest import FakeRequests

        details = PublicIP(
            ip="203.0.113.5",
            isp="Example ISP",
            city="Lahore",
            region="Punjab",
            country="PK",
            latitude=31.5,
            longitude=74.3,
        )

        manager = PublicIPManager(FakeRequests(public_ip=details))

        assert manager.address() == "203.0.113.5"
        assert manager.location() == "Lahore, Punjab, PK"
        assert manager.coordinates() == (31.5, 74.3)

    def test_a_failed_lookup_is_not_reported_as_a_change(self):
        """A provider outage must not look like the ISP reassigning."""
        from core.public_ip import PublicIPManager

        from tests.conftest import FakeRequests

        manager = PublicIPManager(FakeRequests(public_ip=None))

        assert not manager.changed_since("203.0.113.5")


class TestDNSManager:
    """DNS facade."""

    def test_summary_shape(self):
        from core.dns_manager import DNSManager

        summary = DNSManager().summary()

        for key in ("servers", "working", "success_rate", "cached_entries"):
            assert key in summary

    def test_servers_by_adapter(self, fake_adapters):
        from core.dns_manager import DNSManager

        grouped = DNSManager(adapters=fake_adapters).servers_by_adapter()

        assert grouped["Wi-Fi"] == ["192.168.0.1"]
