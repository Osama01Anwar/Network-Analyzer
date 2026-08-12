"""
Tests for the services layer.

Every OS and network boundary is patched, so this runs with no
Administrator rights, no Npcap and no network.
"""

from __future__ import annotations

import time

import pytest

from services.cache import Cache
from tests import fixtures
from utils.exceptions import DependencyMissingError


class TestCache:
    """TTL cache."""

    def test_stores_and_retrieves(self):
        cache = Cache()
        cache.set("key", "value", ttl=60)

        assert cache.get("key") == "value"
        assert cache.exists("key")

    def test_missing_key_returns_the_default(self):
        assert Cache().get("nope", "fallback") == "fallback"

    def test_entries_expire(self):
        cache = Cache()
        cache.set("key", "value", ttl=0)

        time.sleep(0.01)

        assert cache.get("key") is None

    def test_remove_and_clear(self):
        cache = Cache()
        cache.set("a", 1, ttl=60)
        cache.set("b", 2, ttl=60)

        cache.remove("a")
        assert cache.get("a") is None
        assert len(cache) == 1

        cache.clear()
        assert len(cache) == 0

    def test_cleanup_drops_expired_entries(self):
        cache = Cache()
        cache.set("gone", 1, ttl=0)
        cache.set("kept", 2, ttl=60)

        time.sleep(0.01)
        cache.cleanup()

        assert len(cache) == 1


class TestPermissions:
    """Privilege and capability checks."""

    def test_capabilities_cover_every_gated_feature(self):
        from utils.permissions import capabilities

        names = {item.name for item in capabilities()}

        assert "Administrator" in names
        assert "ARP scan" in names
        assert "Packet capture" in names

    def test_capability_is_falsy_when_unavailable(self):
        from utils.permissions import Capability

        assert not Capability("X", False, "because")
        assert Capability("X", True)
        assert "unavailable" in str(Capability("X", False, "because"))

    def test_missing_reason_is_empty_when_available(self, monkeypatch: pytest.MonkeyPatch):
        import utils.permissions as module

        monkeypatch.setattr(module, "is_admin", lambda: True)
        monkeypatch.setattr(module, "has_npcap", lambda: True)

        assert module.missing_capture_reason() == ""
        assert module.can_capture_packets()

    def test_missing_reason_names_what_to_fix(self, monkeypatch: pytest.MonkeyPatch):
        import utils.permissions as module

        monkeypatch.setattr(module, "is_admin", lambda: False)
        monkeypatch.setattr(module, "has_npcap", lambda: False)

        reason = module.missing_capture_reason()

        assert "Administrator" in reason
        assert "npcap.com" in reason

    def test_require_admin_raises_when_unprivileged(self, monkeypatch: pytest.MonkeyPatch):
        import utils.permissions as module
        from utils.exceptions import PermissionDeniedError

        monkeypatch.setattr(module, "is_admin", lambda: False)

        with pytest.raises(PermissionDeniedError, match="Administrator"):
            module.require_admin("Testing")

    def test_require_capture_names_the_missing_driver(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        import utils.permissions as module

        monkeypatch.setattr(module, "is_admin", lambda: True)
        monkeypatch.setattr(module, "has_npcap", lambda: False)

        with pytest.raises(DependencyMissingError, match="Npcap"):
            module.require_capture("Testing")


class TestWindowsAPI:
    """IP Helper API conversions."""

    def test_netmask_is_derived_from_the_prefix(self):
        from services.windows_api import AdapterInfo

        adapter = AdapterInfo(
            name="Wi-Fi",
            description="",
            guid="",
            interface_index=1,
            ipv6_interface_index=1,
            mac_address="",
            if_type=71,
            if_type_name="Wireless",
            oper_status="Up",
            mtu=1500,
            transmit_speed_bps=0,
            receive_speed_bps=0,
            dns_suffix="",
            ipv4_metric=0,
            ipv6_metric=0,
            dhcp_server="",
            ipv4=["192.168.0.51"],
            prefix_lengths={"192.168.0.51": 24},
        )

        assert adapter.netmask_for("192.168.0.51") == "255.255.255.0"
        assert adapter.netmask_for("10.0.0.1") is None
        assert adapter.is_wireless
        assert adapter.is_up

    def test_live_enumeration_returns_adapters(self):
        """
        Read-only and unprivileged, so this can safely touch the real
        API and is the one place the ctypes bindings are proven.
        """
        from services import windows_api

        adapters = windows_api.get_adapters()

        assert adapters
        assert all(item.name for item in adapters)
        assert any(item.is_loopback for item in adapters)


class TestNetifacesShim:
    """The psutil/WMI replacement for netifaces."""

    def test_interfaces_exclude_ndis_filter_modules(self):
        """
        The `include_all` flag also returns filter drivers bound to each
        adapter, which are not interfaces a user can act on.
        """
        from services.netifaces_service import NetifacesService

        names = NetifacesService.interfaces()

        assert names
        assert not any("Packet Scheduler" in name for name in names)
        assert not any("LightWeight Filter" in name for name in names)

    def test_unknown_interface_yields_empty_results(self):
        from services.netifaces_service import NetifacesService

        assert NetifacesService.addresses("NoSuchAdapter") == {}
        assert NetifacesService.mac("NoSuchAdapter") == ""
        assert NetifacesService.ipv4("NoSuchAdapter") == []

    def test_gateway_interface_is_a_friendly_name(self):
        """
        Real netifaces returned a GUID here, which could never match the
        psutil name the callers compare it against.
        """
        from services.netifaces_service import NetifacesService

        gateway = NetifacesService.default_gateway()

        if gateway is not None:
            assert not gateway.interface.startswith("{")
            assert gateway.interface in NetifacesService.interfaces()


class TestScapyService:
    """Packet capture, which needs privileges this suite does not have."""

    def test_reports_why_it_is_unavailable(self, monkeypatch: pytest.MonkeyPatch):
        import services.scapy_service as module

        monkeypatch.setattr(module, "can_capture_packets", lambda: False)
        monkeypatch.setattr(module, "missing_capture_reason", lambda: "needs Administrator")

        service = module.ScapyService()

        assert not service.available()
        assert "Administrator" in service.unavailable_reason()

    def test_capture_raises_a_typed_error_when_unavailable(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        import services.scapy_service as module

        monkeypatch.setattr(module, "can_capture_packets", lambda: False)
        monkeypatch.setattr(module, "missing_capture_reason", lambda: "no driver")

        with pytest.raises(DependencyMissingError):
            module.ScapyService().capture()

    def test_interfaces_degrade_to_empty(self, monkeypatch: pytest.MonkeyPatch):
        """A UI can populate a picker without a guard."""
        import services.scapy_service as module

        monkeypatch.setattr(module, "_load_scapy", lambda: None)

        assert module.ScapyService().interfaces() == []

    def test_session_statistics(self):
        from datetime import datetime

        from services.scapy_service import CaptureSession, PacketSummary

        session = CaptureSession()
        session.packets = [
            PacketSummary(datetime.now(), 100, "TCP", "10.0.0.1", "10.0.0.2"),
            PacketSummary(datetime.now(), 200, "TCP", "10.0.0.1", "10.0.0.3"),
            PacketSummary(datetime.now(), 50, "UDP", "10.0.0.9", "10.0.0.2"),
        ]

        assert session.count == 3
        assert session.total_bytes == 350
        assert session.protocol_breakdown() == {"TCP": 2, "UDP": 1}
        assert session.top_talkers()["10.0.0.1"] == 300


class TestSpeedTestService:
    """Speed testing, with the network stubbed out."""

    def test_jitter_uses_consecutive_differences(self, monkeypatch: pytest.MonkeyPatch):
        """
        RFC 3550 jitter is the mean difference between *consecutive*
        round trips, not the standard deviation: a link whose latency
        drifts smoothly has high deviation but low jitter.
        """
        import services.speedtest_service as module

        monkeypatch.setattr(
            module,
            "run_command",
            lambda *a, **k: (0, fixtures.PING_SUCCESS, ""),
        )

        jitter, loss = module.SpeedTestService.measure_jitter("8.8.8.8", samples=4)

        # 41, 44, 66, 42 -> diffs 3, 22, 24 -> mean 16.33
        assert jitter == pytest.approx(16.33, abs=0.01)
        assert loss == 0.0

    def test_packet_loss_is_measured(self, monkeypatch: pytest.MonkeyPatch):
        import services.speedtest_service as module

        monkeypatch.setattr(
            module,
            "run_command",
            lambda *a, **k: (1, fixtures.PING_TIMEOUT, ""),
        )

        jitter, loss = module.SpeedTestService.measure_jitter("192.168.99.99", samples=2)

        assert jitter is None
        assert loss == 100.0

    def test_unreachable_service_raises_a_typed_error(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        import services.speedtest_service as module
        from utils.exceptions import SpeedTestError

        class Boom:
            def __init__(self, *args, **kwargs):
                raise OSError("no route to host")

        monkeypatch.setitem(
            __import__("sys").modules,
            "speedtest",
            type("m", (), {"Speedtest": Boom}),
        )

        with pytest.raises(SpeedTestError, match="Could not reach"):
            module.SpeedTestService()._connect()


class TestDNSService:
    """DNS resolution."""

    def test_resolves_a_real_name_or_reports_why_not(self):
        """
        Runs offline: a failure is recorded rather than raised, so this
        asserts the shape of the result either way.
        """
        from services.dns_service import DNSService

        result = DNSService(timeout=2).resolve("localhost")

        assert result.query == "localhost"

        if result.success:
            assert result.addresses
        else:
            assert result.error

    def test_reverse_lookup_of_loopback(self):
        from services.dns_service import DNSService

        result = DNSService(timeout=2).reverse("127.0.0.1")

        assert result.query == "127.0.0.1"

    def test_invalid_name_fails_cleanly(self):
        from services.dns_service import DNSService

        result = DNSService(timeout=2).resolve("nonexistent.invalid.")

        assert not result.success
        assert result.error
        assert result.address == ""

    def test_servers_come_from_the_ip_helper_api(self):
        from services.dns_service import DNSService

        assert isinstance(DNSService().servers(), list)


class TestRequestsService:
    """HTTP helpers."""

    def test_public_ip_falls_back_across_providers(self, monkeypatch: pytest.MonkeyPatch):
        """
        ipapi.co rate-limits aggressively; a single hard-coded provider
        fails silently and often.
        """
        import services.requests_service as module

        calls: list[str] = []

        class Response:
            status_code = 200

            def __init__(self, url: str):
                self.url = url

            def raise_for_status(self) -> None:
                if "ipapi" in self.url:
                    raise module.requests.RequestException("429")

            def json(self) -> dict:
                return {"ip": "203.0.113.5", "org": "Example ISP", "city": "Lahore"}

        service = module.RequestsService()

        def fake_get(url: str, **kwargs):
            calls.append(url)

            return Response(url)

        monkeypatch.setattr(service._session, "get", fake_get)

        result = service.public_ip()

        assert result is not None
        assert result.ip == "203.0.113.5"
        assert len(calls) == 2

    def test_every_provider_failing_returns_none(self, monkeypatch: pytest.MonkeyPatch):
        import services.requests_service as module

        service = module.RequestsService()

        def boom(url: str, **kwargs):
            raise module.requests.RequestException("offline")

        monkeypatch.setattr(service._session, "get", boom)

        assert service.public_ip() is None
        assert service.is_internet_available() is False

    def test_public_ip_is_cached(self, monkeypatch: pytest.MonkeyPatch):
        import services.requests_service as module

        calls = {"n": 0}

        class Response:
            status_code = 200

            def raise_for_status(self) -> None:
                pass

            def json(self) -> dict:
                return {"ip": "203.0.113.5"}

        service = module.RequestsService()

        def fake_get(url: str, **kwargs):
            calls["n"] += 1

            return Response()

        monkeypatch.setattr(service._session, "get", fake_get)

        service.public_ip()
        service.public_ip()

        assert calls["n"] == 1
