"""Tests for LAN discovery and port scanning."""

from __future__ import annotations

import pytest

from core.scanner import COMMON_PORTS, Scanner, guess_os
from tests import fixtures


class TestOSFingerprinting:
    """TTL-based OS inference."""

    @pytest.mark.parametrize(
        ("ttl", "family"),
        [
            (64, "Linux / Unix / Android"),
            (58, "Linux / Unix / Android"),
            (128, "Windows"),
            (120, "Windows"),
            (255, "Network device (router, switch or printer)"),
            (32, "Windows (legacy)"),
        ],
    )
    def test_known_signatures(self, ttl, family):
        """
        Each stack uses a characteristic initial TTL, decremented once
        per hop, so the smallest signature at or above the observed
        value identifies the family.
        """
        assert guess_os(ttl) == family

    @pytest.mark.parametrize("ttl", [None, 0, -1])
    def test_unmeasured_ttl_is_unknown(self, ttl):
        assert guess_os(ttl) == "Unknown"


class TestARPCache:
    """Reading the system ARP cache, which needs no privileges."""

    def test_parses_addresses_and_macs(self, monkeypatch: pytest.MonkeyPatch):
        import core.scanner as module

        monkeypatch.setattr(
            module,
            "run_command",
            lambda *a, **k: (0, fixtures.ARP_TABLE, ""),
        )

        cache = Scanner.arp_cache()

        assert cache["192.168.0.1"] == "EC:22:80:C5:54:19"
        assert cache["192.168.0.50"] == "8A:4F:72:6E:16:3E"

    def test_excludes_multicast_and_broadcast(self, monkeypatch: pytest.MonkeyPatch):
        """They are protocol artefacts, not devices."""
        import core.scanner as module

        monkeypatch.setattr(
            module,
            "run_command",
            lambda *a, **k: (0, fixtures.ARP_TABLE, ""),
        )

        cache = Scanner.arp_cache()

        assert "192.168.0.255" not in cache
        assert "224.0.0.22" not in cache
        assert "239.255.255.250" not in cache
        assert len(cache) == 2

    def test_failure_yields_an_empty_cache(self, monkeypatch: pytest.MonkeyPatch):
        import core.scanner as module

        monkeypatch.setattr(module, "run_command", lambda *a, **k: (1, "", "error"))

        assert Scanner.arp_cache() == {}


class TestICMP:
    """ICMP probing."""

    def test_successful_reply_reports_ttl_and_latency(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        import core.scanner as module

        monkeypatch.setattr(
            module,
            "run_command",
            lambda *a, **k: (0, fixtures.PING_SUCCESS, ""),
        )

        alive, latency, ttl = Scanner().icmp_ping("8.8.8.8")

        assert alive
        assert ttl == 115
        assert latency == 41.0

    def test_timeout_is_not_alive(self, monkeypatch: pytest.MonkeyPatch):
        import core.scanner as module

        monkeypatch.setattr(
            module,
            "run_command",
            lambda *a, **k: (1, fixtures.PING_TIMEOUT, ""),
        )

        alive, latency, ttl = Scanner().icmp_ping("192.168.99.99")

        assert not alive
        assert latency is None
        assert ttl is None

    def test_unreachable_reply_without_a_ttl_is_not_alive(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        """
        "Destination host unreachable" also exits 0, so the presence of
        a TTL is what actually distinguishes a live host.
        """
        import core.scanner as module

        output = "Reply from 192.168.0.51: Destination host unreachable."

        monkeypatch.setattr(module, "run_command", lambda *a, **k: (0, output, ""))

        alive, _, _ = Scanner().icmp_ping("192.168.0.99")

        assert not alive


class TestARPScanDegradation:
    """ARP needs Administrator and Npcap; neither can be assumed."""

    def test_returns_empty_and_logs_when_unavailable(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        import utils.permissions as permissions

        monkeypatch.setattr(permissions, "can_arp_scan", lambda: False)
        monkeypatch.setattr(permissions, "missing_capture_reason", lambda: "no Npcap")

        assert Scanner().arp_scan("192.168.0.0/30") == []

    def test_discover_falls_back_to_icmp(self, monkeypatch: pytest.MonkeyPatch):
        """The default combination degrades rather than returning nothing."""
        import core.scanner as module
        import utils.permissions as permissions

        monkeypatch.setattr(permissions, "can_arp_scan", lambda: False)
        monkeypatch.setattr(permissions, "missing_capture_reason", lambda: "no Npcap")
        monkeypatch.setattr(
            module,
            "run_command",
            lambda *a, **k: (0, fixtures.PING_SUCCESS, ""),
        )

        scanner = Scanner(timeout=1, workers=4)
        found = scanner.discover("192.168.0.0/30", methods=("arp", "icmp"), resolve=False)

        assert found


class TestScannerHelpers:
    """Utility behaviour."""

    def test_network_hosts_excludes_network_and_broadcast(self):
        hosts = Scanner.network_hosts("192.168.0.0/30")

        assert hosts == ["192.168.0.1", "192.168.0.2"]

    def test_common_ports_is_the_shared_table(self):
        from utils.constants import PORT_SERVICES

        assert COMMON_PORTS is PORT_SERVICES
        assert COMMON_PORTS[443] == "HTTPS"

    def test_devices_are_deduplicated_and_sorted(self):
        from models.device import NetworkDevice

        scanner = Scanner()

        ordered = scanner._sorted(
            [
                NetworkDevice(ip="192.168.0.20"),
                NetworkDevice(ip="192.168.0.3"),
                NetworkDevice(ip="192.168.0.20"),
            ]
        )

        assert [item.ip for item in ordered] == ["192.168.0.3", "192.168.0.20"]

    def test_arp_cache_fills_missing_macs(self, monkeypatch: pytest.MonkeyPatch):
        """
        An ICMP sweep populates the kernel's ARP cache as a side effect,
        so reading it afterwards recovers MACs without privileges.
        """
        import core.scanner as module
        from models.device import NetworkDevice

        monkeypatch.setattr(
            module,
            "run_command",
            lambda *a, **k: (0, fixtures.ARP_TABLE, ""),
        )

        scanner = Scanner()
        scanner._devices = {"192.168.0.1": NetworkDevice(ip="192.168.0.1")}

        scanner._apply_arp_cache()

        assert scanner._devices["192.168.0.1"].mac == "EC:22:80:C5:54:19"

    def test_tcp_connect_to_a_closed_port_is_false(self):
        assert not Scanner.tcp_connect("127.0.0.1", 9, timeout=0.2)

    def test_hostname_resolution_of_loopback(self):
        assert isinstance(Scanner.resolve_hostname("127.0.0.1"), str)

    def test_clear_empties_the_cache(self):
        from models.device import NetworkDevice

        scanner = Scanner()
        scanner._devices = {"1.2.3.4": NetworkDevice(ip="1.2.3.4")}

        scanner.clear()

        assert scanner.devices() == []


class TestDeviceDiscovery:
    """The convenience wrapper over the scanner."""

    def test_methods_reflect_privileges(self, monkeypatch: pytest.MonkeyPatch):
        import utils.permissions as permissions
        from core.device_discovery import DeviceDiscovery

        monkeypatch.setattr(permissions, "can_arp_scan", lambda: False)
        assert DeviceDiscovery.best_methods() == ("icmp",)

        monkeypatch.setattr(permissions, "can_arp_scan", lambda: True)
        assert DeviceDiscovery.best_methods() == ("arp", "icmp")

    def test_no_target_network_raises_with_guidance(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        from core.device_discovery import DeviceDiscovery
        from utils.exceptions import InvalidNetworkError

        discovery = DeviceDiscovery()

        monkeypatch.setattr(DeviceDiscovery, "local_network", staticmethod(lambda: None))

        with pytest.raises(InvalidNetworkError, match="192.168"):
            discovery.discover()

    def test_grouping_helpers(self):
        from core.device_discovery import DeviceDiscovery
        from models.device import NetworkDevice

        scanner = Scanner()
        scanner._devices = {
            "1.1.1.1": NetworkDevice(ip="1.1.1.1", vendor="Acme", os="Windows"),
            "1.1.1.2": NetworkDevice(ip="1.1.1.2", vendor="Acme", os="Windows"),
            "1.1.1.3": NetworkDevice(ip="1.1.1.3", os="Linux / Unix / Android"),
        }

        discovery = DeviceDiscovery(scanner)

        assert len(discovery.by_vendor()["Acme"]) == 2
        assert discovery.by_os()["Windows"] == 2
        assert "Unknown" in discovery.by_vendor()


class TestARPManager:
    """The ARP table facade."""

    @pytest.fixture(autouse=True)
    def _arp_output(self, monkeypatch: pytest.MonkeyPatch):
        import core.scanner as module

        monkeypatch.setattr(
            module,
            "run_command",
            lambda *a, **k: (0, fixtures.ARP_TABLE, ""),
        )

    def test_entries_are_enriched_and_sorted(self):
        from core.arp_manager import ARPManager

        entries = ARPManager().entries()

        assert [item.ip for item in entries] == ["192.168.0.1", "192.168.0.50"]

    def test_lookup_by_address(self):
        from core.arp_manager import ARPManager

        assert ARPManager().mac_for("192.168.0.1") == "EC:22:80:C5:54:19"
        assert ARPManager().mac_for("10.0.0.1") == ""

    def test_duplicate_macs_are_reported(self, monkeypatch: pytest.MonkeyPatch):
        """
        One MAC answering for several addresses is the signature of ARP
        spoofing -- though proxy ARP looks the same, so this reports
        rather than concludes.
        """
        import core.scanner as module
        from core.arp_manager import ARPManager

        spoofed = """
Interface: 192.168.0.51 --- 0x9
  192.168.0.1           aa-aa-aa-aa-aa-aa     dynamic
  192.168.0.7           aa-aa-aa-aa-aa-aa     dynamic
"""

        monkeypatch.setattr(module, "run_command", lambda *a, **k: (0, spoofed, ""))

        manager = ARPManager()

        assert manager.duplicates()
        assert "spoofing" in manager.suspicious()[0]

    def test_no_warnings_for_a_normal_table(self):
        from core.arp_manager import ARPManager

        assert ARPManager().suspicious() == []
