"""
Tests for the core managers and the granular facades.

The adapter and connection managers touch WMI and the IP Helper API,
both of which are read-only and unprivileged, so they are exercised
against the real machine. Everything with a side effect is patched.
"""

from __future__ import annotations

import pytest

from tests import fixtures


@pytest.fixture(scope="module")
def manager_adapters():
    """A shared adapter manager; construction opens a WMI connection."""
    from core.adapter_manager import AdapterManager

    return AdapterManager()


@pytest.fixture(scope="module")
def manager_connection():
    """A shared connection manager."""
    from core.connection_manager import ConnectionManager

    return ConnectionManager()


@pytest.fixture(scope="module")
def manager_ip():
    """A shared IP manager."""
    from core.ip_manager import IPManager

    return IPManager()



class TestAdapterManager:
    """Adapter discovery and classification."""

    def test_finds_adapters(self, manager_adapters):
        adapters = manager_adapters.adapters()

        assert adapters
        assert all(item.name for item in adapters)

    def test_loopback_is_always_present(self, manager_adapters):
        assert any(item.is_loopback for item in manager_adapters.adapters())

    def test_every_adapter_has_a_category(self, manager_adapters):
        for adapter in manager_adapters.adapters():
            assert adapter.adapter_type
            assert adapter.adapter_type != "Ethernet 802.3", "raw WMI string leaked"

    def test_macs_are_normalised(self, manager_adapters):
        for adapter in manager_adapters.adapters():
            if adapter.mac_address:
                assert "-" not in adapter.mac_address
                assert adapter.mac_address == adapter.mac_address.upper()

    def test_link_speed_sentinels_are_rejected(self, manager_adapters):
        """
        Drivers report "unknown" as a saturated integer. 0xFFFFFFFF is a
        plausible-looking 4294 Mbps, so magnitude alone will not catch it.
        """
        from core.adapter_manager import MAX_PLAUSIBLE_SPEED_MBPS

        for adapter in manager_adapters.adapters():
            if adapter.speed_mbps is not None:
                assert 0 < adapter.speed_mbps <= MAX_PLAUSIBLE_SPEED_MBPS

    @pytest.mark.parametrize(
        ("bits", "expected"),
        [
            (0, None),
            (-1, None),
            (0xFFFFFFFF, None),
            (0x7FFFFFFFFFFFFFFF, None),
            (0xFFFFFFFFFFFFFFFF, None),
            (1_000_000_000, 1000),
        ],
    )
    def test_link_speed_conversion(self, bits, expected):
        from core.adapter_manager import link_speed_mbps

        assert link_speed_mbps(bits) == expected

    def test_mac_normalisation(self):
        from core.adapter_manager import normalize_mac

        assert normalize_mac("6c-0b-5e-16-31-57") == "6C:0B:5E:16:31:57"

    def test_lookup_helpers(self, manager_adapters):
        first = manager_adapters.adapters()[0]

        assert manager_adapters.exists(first.name)
        assert manager_adapters.adapter(first.name) is not None
        assert manager_adapters.adapter("NoSuchAdapter") is None

    def test_statistics_and_table(self, manager_adapters):
        assert manager_adapters.statistics()
        assert manager_adapters.table() is not None
        assert len(manager_adapters) > 0


class TestConnectionManager:
    """Connection assembly."""

    def test_builds_a_connection_without_raising(self, manager_connection):
        """
        Guards the bug where the manager assigned fields the slotted
        model never declared, so the first assignment raised.
        """
        connection = manager_connection.connection()

        assert connection.hostname
        assert connection.platform

    def test_latency_parses_the_reported_round_trip(
        self, monkeypatch: pytest.MonkeyPatch, manager_connection
    ):
        """
        Wall-clock timing includes process startup, which on Windows
        would roughly double the figure on a fast local link.
        """
        import core.connection_manager as module

        monkeypatch.setattr(
            module,
            "run_command",
            lambda *a, **k: (0, fixtures.PING_SUCCESS, ""),
        )

        assert manager_connection.latency("8.8.8.8") == 48.0

    def test_latency_of_an_unreachable_host_is_none(
        self, monkeypatch: pytest.MonkeyPatch, manager_connection
    ):
        import core.connection_manager as module

        monkeypatch.setattr(
            module,
            "run_command",
            lambda *a, **k: (1, fixtures.PING_TIMEOUT, ""),
        )

        assert manager_connection.latency("192.168.99.99") is None

    def test_table_builds(self, manager_connection):
        """Guards the missing Table import that made this raise NameError."""
        assert manager_connection.table() is not None

    def test_health_score_is_bounded(self, manager_connection):
        assert 0 <= manager_connection.health_score() <= 100


class TestRouteManager:
    """Routing table parsing."""

    @pytest.fixture
    def manager(self, monkeypatch: pytest.MonkeyPatch):
        import core.route_manager as module

        monkeypatch.setattr(
            module,
            "run_command",
            lambda *a, **k: (0, fixtures.ROUTE_TABLE, ""),
        )

        return module.RouteManager()

    def test_parses_every_route(self, manager):
        assert len(manager.routes()) == 3

    def test_identifies_the_default_route(self, manager):
        default = manager.default_route()

        assert default is not None
        assert default.is_default
        assert default.gateway == "192.168.0.1"

    def test_on_link_routes_are_flagged(self, manager):
        assert any(route.is_on_link for route in manager.routes())

    def test_longest_prefix_match(self, manager):
        """The same rule the kernel uses, so the answer matches reality."""
        local = manager.route_for("192.168.0.99")
        remote = manager.route_for("8.8.8.8")

        assert local is not None and local.destination == "192.168.0.0"
        assert remote is not None and remote.is_default

    def test_invalid_destination_has_no_route(self, manager):
        assert manager.route_for("not-an-ip") is None


class TestFirewallStatus:
    """Firewall profile parsing."""

    @pytest.fixture
    def status(self, monkeypatch: pytest.MonkeyPatch):
        import core.firewall_status as module

        monkeypatch.setattr(
            module,
            "run_command",
            lambda *a, **k: (0, fixtures.NETSH_FIREWALL, ""),
        )

        return module.FirewallStatus()

    def test_parses_whitespace_columns(self, status):
        """
        netsh emits aligned columns here, not "key: value" -- the
        distinction that made every profile read as disabled.
        """
        profiles = status.profiles()

        assert len(profiles) == 3
        assert [item.name for item in profiles] == ["Domain", "Private", "Public"]

    def test_reads_state_and_policy(self, status):
        domain = status.profile("Domain")

        assert domain is not None
        assert domain.enabled
        assert domain.inbound == "BlockInbound"
        assert domain.blocks_inbound

    def test_a_disabled_profile_is_detected(self, status):
        public = status.profile("Public")

        assert public is not None
        assert not public.enabled

    def test_aggregates(self, status):
        assert status.enabled()
        assert not status.all_enabled()
        assert set(status.blocked_inbound()) == {"Domain", "Private"}

    def test_command_failure_yields_nothing(self, monkeypatch: pytest.MonkeyPatch):
        import core.firewall_status as module

        monkeypatch.setattr(module, "run_command", lambda *a, **k: (1, "", "denied"))

        assert module.FirewallStatus().profiles() == []


class TestVPNDetector:
    """VPN detection combines several inconclusive signals."""

    def test_no_signals_means_no_vpn(self, monkeypatch: pytest.MonkeyPatch):
        from core.vpn_detector import VPNDetector

        detector = VPNDetector()

        monkeypatch.setattr(detector, "tunnel_adapters", lambda: [])
        monkeypatch.setattr(detector, "named_adapters", lambda: [])
        monkeypatch.setattr(detector, "holds_default_route", lambda: "")

        status = detector.detect()

        assert not status.active
        assert status.confidence == "none"

    def test_default_route_gives_high_confidence(self, monkeypatch: pytest.MonkeyPatch):
        """It is the only signal showing traffic is actually carried."""
        from core.vpn_detector import VPNDetector

        detector = VPNDetector()

        monkeypatch.setattr(detector, "tunnel_adapters", lambda: ["Tunnel"])
        monkeypatch.setattr(detector, "named_adapters", lambda: [])
        monkeypatch.setattr(detector, "holds_default_route", lambda: "Tunnel")

        status = detector.detect()

        assert status.active
        assert status.confidence == "high"
        assert detector.is_active()

    def test_an_idle_tunnel_is_low_confidence(self, monkeypatch: pytest.MonkeyPatch):
        """A merely-installed adapter is not a VPN carrying traffic."""
        from core.vpn_detector import VPNDetector

        detector = VPNDetector()

        monkeypatch.setattr(detector, "tunnel_adapters", lambda: ["Tunnel"])
        monkeypatch.setattr(detector, "named_adapters", lambda: [])
        monkeypatch.setattr(detector, "holds_default_route", lambda: "")

        status = detector.detect()

        assert status.confidence == "low"
        assert not detector.is_active()

    def test_marker_matching(self):
        from core.vpn_detector import VPNDetector

        assert VPNDetector._identify("TAP-Windows Adapter V9") == "tap-windows"
        assert VPNDetector._identify("Realtek Gaming GbE") == ""


class TestMACLookup:
    """MAC classification and vendor resolution."""

    @pytest.fixture
    def lookup(self):
        from core.mac_lookup import MACLookup

        return MACLookup()

    def test_universal_address_resolves_a_vendor(self, lookup):
        result = lookup.classify("6C:0B:5E:16:31:57")

        assert result["valid"]
        assert result["type"] == "universal"
        assert result["vendor"] == "Realtek"

    def test_randomised_address_is_labelled_not_unknown(self, lookup):
        """
        Phones randomise their MAC per network. Reporting "Unknown"
        would imply an incomplete database.
        """
        result = lookup.classify("5A:9A:35:33:53:1D")

        assert result["type"] == "randomized"
        assert result["randomized"]
        assert result["vendor"] == "Randomized"

    def test_broadcast_and_multicast(self, lookup):
        assert lookup.classify("FF:FF:FF:FF:FF:FF")["type"] == "broadcast"
        assert lookup.classify("01:00:5E:00:00:16")["type"] == "multicast"

    def test_invalid_address(self, lookup):
        assert not lookup.classify("nope")["valid"]

    def test_database_is_populated(self, lookup):
        assert len(lookup) > 50


class TestIPManager:
    """Addressing."""

    def test_primary_address(self, manager_ip):
        assert manager_ip.primary_ipv4()

    def test_local_network_is_cidr(self, manager_ip):
        network = manager_ip.local_network()

        if network is not None:
            assert "/" in network

    def test_summary_shape(self, manager_ip):
        summary = manager_ip.summary()

        for key in ("primary_ipv4", "adapter", "network", "apipa_adapters", "ipv4"):
            assert key in summary


class TestHostnameManager:
    """Machine identity."""

    def test_identity(self):
        from core.hostname_manager import HostnameManager

        manager = HostnameManager()

        assert manager.hostname()
        assert manager.fqdn()
        assert manager.platform_info()["system"] == "Windows"

    def test_workgroup_is_not_domain_joined(self, monkeypatch: pytest.MonkeyPatch):
        from core.hostname_manager import HostnameManager

        manager = HostnameManager()

        monkeypatch.setattr(manager, "domain", lambda: "WORKGROUP")
        assert not manager.is_domain_joined()

        monkeypatch.setattr(manager, "domain", lambda: "corp.example.com")
        assert manager.is_domain_joined()


class TestProxyDetector:
    """Proxy configuration."""

    def test_reads_without_raising(self):
        from plugins.proxy import proxy_detector

        config = proxy_detector.detect()

        assert isinstance(config.active, bool)
        assert str(config)

    def test_environment_variables_are_detected(self, monkeypatch: pytest.MonkeyPatch):
        from plugins.proxy import ProxyDetector

        monkeypatch.setenv("HTTP_PROXY", "http://proxy:8080")

        assert ProxyDetector.environment_config()["HTTP_PROXY"] == "http://proxy:8080"

    def test_lowercase_variables_are_detected(self, monkeypatch: pytest.MonkeyPatch):
        """The lowercase form is the common one."""
        from plugins.proxy import ProxyDetector

        monkeypatch.delenv("HTTP_PROXY", raising=False)
        monkeypatch.setenv("http_proxy", "http://lower:3128")

        assert ProxyDetector.environment_config()["HTTP_PROXY"] == "http://lower:3128"


class TestGeoIP:
    """IP geolocation."""

    def test_private_addresses_are_answered_locally(self):
        """No provider can place them, and asking wastes a request."""
        from plugins.geoip import GeoIP

        from tests.conftest import FakeRequests

        geo = GeoIP(service=FakeRequests())

        location = geo.locate("192.168.0.1")

        assert location is not None
        assert location.is_private
        assert location.summary == "private network"

    def test_invalid_address_is_rejected(self):
        from plugins.geoip import GeoIP

        assert GeoIP().locate("not-an-ip") is None

    def test_results_are_cached(self):
        from plugins.geoip import GeoIP

        from tests.conftest import FakeRequests

        geo = GeoIP(service=FakeRequests())

        geo.locate("10.0.0.1")
        geo.locate("10.0.0.1")

        assert len(geo) == 1

        geo.clear()
        assert len(geo) == 0


class TestDesktopNotifier:
    """Toast notifications."""

    def test_escaping_protects_against_quote_injection(self):
        """
        A real saved profile on the development machine is named
        "Adnan's iPhone". Unescaped, that apostrophe closes the
        PowerShell string and turns the rest into executable code.
        """
        from plugins.notifications import _escape

        assert _escape("Adnan's iPhone") == "Adnan''s iPhone"
        assert "\n" not in _escape("line1\nline2")

    def test_disabled_notifier_sends_nothing(self):
        from plugins.notifications import DesktopNotifier

        notifier = DesktopNotifier(enabled=False)

        assert not notifier.available()
        assert not notifier.send("title", "message")

    def test_only_warnings_and_above_are_delivered(self, monkeypatch: pytest.MonkeyPatch):
        from plugins.notifications import DesktopNotifier

        notifier = DesktopNotifier(enabled=True)
        sent: list = []

        monkeypatch.setattr(
            notifier, "send", lambda title, message, force=False: sent.append(title) or True
        )

        class Alert:
            severity = "INFO"
            title = "t"
            message = "m"

        notifier.alert(Alert())
        assert sent == []

        Alert.severity = "CRITICAL"
        notifier.alert(Alert())
        assert len(sent) == 1
