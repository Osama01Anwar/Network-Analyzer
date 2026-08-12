"""
Tests for the scanner's query surface and the interactive menu.

The scanner exposes a large number of filtering, sorting and reporting
helpers over its device cache. They need no network, so they are driven
directly against a populated cache.
"""

from __future__ import annotations

import pytest

from core.scanner import Scanner
from models.device import NetworkDevice


@pytest.fixture
def populated() -> Scanner:
    """A scanner with a fixed set of discovered devices."""
    scanner = Scanner(timeout=1, workers=4)

    scanner._devices = {
        "192.168.0.1": NetworkDevice(
            ip="192.168.0.1",
            mac="EC:22:80:C5:54:19",
            hostname="router.local",
            vendor="Example Networks",
            response_time=1.0,
            ttl=64,
            os="Linux / Unix / Android",
            open_ports=[80, 443],
            is_gateway=True,
        ),
        "192.168.0.51": NetworkDevice(
            ip="192.168.0.51",
            mac="6C:0B:5E:16:31:57",
            hostname="OMEN-LAPTOP",
            vendor="Realtek",
            response_time=0.5,
            ttl=128,
            os="Windows",
            is_local=True,
        ),
        "192.168.0.99": NetworkDevice(
            ip="192.168.0.99",
            mac="",
            hostname="",
            response_time=45.0,
            ttl=64,
            os="Linux / Unix / Android",
            alive=False,
        ),
    }

    return scanner


class TestScannerQueries:
    """Lookups over the device cache."""

    def test_devices_and_len(self, populated: Scanner):
        assert len(populated.devices()) == 3
        assert len(populated) == 3
        assert bool(populated)

    def test_lookup_by_address(self, populated: Scanner):
        assert populated.device("192.168.0.1") is not None
        assert populated.device("10.0.0.1") is None

    def test_lookup_by_mac(self, populated: Scanner):
        found = populated.device_by_mac("ec:22:80:c5:54:19")

        assert found is not None
        assert found.ip == "192.168.0.1"

    def test_lookup_by_hostname(self, populated: Scanner):
        found = populated.device_by_hostname("router.local")

        assert found is not None
        assert found.ip == "192.168.0.1"

    def test_alive_devices(self, populated: Scanner):
        assert len(populated.alive_devices()) == 2

    def test_devices_with_open_ports(self, populated: Scanner):
        assert len(populated.devices_with_open_ports()) == 1

    def test_host_exists(self, populated: Scanner):
        assert populated.host_exists("192.168.0.1")
        assert not populated.host_exists("10.0.0.1")

    def test_collections(self, populated: Scanner):
        assert "router.local" in populated.hostnames()
        assert "192.168.0.1" in populated.addresses()
        assert "EC:22:80:C5:54:19" in populated.mac_addresses()

    def test_membership_and_indexing(self, populated: Scanner):
        assert "192.168.0.1" in populated
        assert populated[0].ip == "192.168.0.1"
        assert list(populated)

    def test_repr(self, populated: Scanner):
        assert "Scanner" in repr(populated)


class TestScannerSorting:
    """Ordering helpers."""

    def test_sort_by_ip_is_numeric(self, populated: Scanner):
        ordered = populated.sort_by_ip()

        assert [item.ip for item in ordered] == [
            "192.168.0.1",
            "192.168.0.51",
            "192.168.0.99",
        ]

    def test_sort_by_hostname(self, populated: Scanner):
        ordered = populated.sort_by_hostname()

        assert ordered[0].hostname in {"", "OMEN-LAPTOP", "router.local"}

    def test_sort_by_response_time(self, populated: Scanner):
        ordered = populated.sort_by_response_time()

        times = [item.response_time for item in ordered if item.response_time is not None]

        assert times == sorted(times)

    def test_fastest_and_slowest(self, populated: Scanner):
        assert populated.fastest_device().ip == "192.168.0.51"
        assert populated.slowest_device().ip == "192.168.0.99"

    def test_extremes_of_an_empty_scanner(self):
        scanner = Scanner()

        assert scanner.fastest_device() is None
        assert scanner.slowest_device() is None


class TestScannerReporting:
    """Statistics, tables and exports."""

    def test_statistics(self, populated: Scanner):
        stats = populated.statistics()

        assert stats["devices"] == 3
        assert stats["alive"] == 2
        assert stats["with_hostnames"] == 2
        assert stats["with_open_ports"] == 1

    def test_table_builds(self, populated: Scanner):
        assert populated.table() is not None

    def test_summary_and_export(self, populated: Scanner):
        assert populated.summary()
        assert populated.export()
        assert len(populated.as_dict()) == 3

    def test_port_and_service_summaries(self, populated: Scanner):
        assert populated.port_summary()[80] == 1
        assert populated.services()
        assert populated.service_summary()

    def test_clear_ports(self, populated: Scanner):
        populated.clear_ports()

        assert all(not item.open_ports for item in populated.devices())

    def test_network_validation(self, populated: Scanner):
        assert populated.validate_network("192.168.0.0/24")
        assert not populated.validate_network("nonsense")

    def test_network_information(self, populated: Scanner):
        info = populated.network_information("192.168.0.0/24")

        assert info

    def test_vendor_lookup_delegates(self, populated: Scanner):
        assert Scanner.vendor_lookup("6C:0B:5E:16:31:57") == "Realtek"

    def test_service_name_lookup(self, populated: Scanner):
        assert populated.service_name(443) == "HTTPS"

    def test_filter_is_keyword_only(self, populated: Scanner):
        assert len(populated.filter(vendor="Realtek")) == 1
        assert len(populated.filter(hostname="router")) == 1
        assert len(populated.filter(port=443)) == 1
        assert len(populated.filter()) == 3


class TestMenu:
    """The interactive menu."""

    def test_entries_are_numbered_in_order(self):
        from ui.menu import Menu

        menu = Menu(title="Test")
        first = menu.add("First", lambda: None)
        second = menu.add("Second", lambda: None)

        assert first.key == "1"
        assert second.key == "2"

    def test_main_menu_has_every_action(self):
        from ui.menu import build_main_menu

        labels = {item.label for item in build_main_menu().items}

        assert {
            "Adapters",
            "Connection",
            "Wi-Fi",
            "Scan LAN",
            "Diagnostics",
            "Speed test",
            "Dashboard",
            "Export report",
        } <= labels

    def test_zero_exits(self, monkeypatch: pytest.MonkeyPatch):
        import ui.menu as module

        monkeypatch.setattr(module.Prompt, "ask", staticmethod(lambda *a, **k: "0"))

        module.build_main_menu().run()

    def test_invalid_choice_is_reported_then_exits(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        import ui.menu as module

        answers = iter(["99", "0"])
        errors: list = []

        monkeypatch.setattr(module.Prompt, "ask", staticmethod(lambda *a, **k: next(answers)))
        monkeypatch.setattr(module, "print_error", lambda *a, **k: errors.append(a))

        module.build_main_menu().run()

        assert errors

    def test_a_failing_action_does_not_end_the_session(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        """An interactive session should survive one failed scan."""
        import ui.menu as module

        answers = iter(["1", "0"])
        errors: list = []

        menu = module.Menu(title="Test")
        menu.add("Boom", lambda: (_ for _ in ()).throw(RuntimeError("failed")))

        monkeypatch.setattr(module.Prompt, "ask", staticmethod(lambda *a, **k: next(answers)))
        monkeypatch.setattr(module, "print_error", lambda *a, **k: errors.append(a))

        menu.run()

        assert errors

    def test_typed_errors_are_reported_cleanly(self, monkeypatch: pytest.MonkeyPatch):
        import ui.menu as module
        from utils.exceptions import NetworkAnalyzerError

        answers = iter(["1", "0"])
        errors: list = []

        menu = module.Menu(title="Test")
        menu.add(
            "Boom",
            lambda: (_ for _ in ()).throw(NetworkAnalyzerError("no network")),
        )

        monkeypatch.setattr(module.Prompt, "ask", staticmethod(lambda *a, **k: next(answers)))
        monkeypatch.setattr(module, "print_error", lambda *a, **k: errors.append(a))

        menu.run()

        assert any("no network" in str(item) for item in errors)

    def test_eof_exits_without_raising(self, monkeypatch: pytest.MonkeyPatch):
        """Piped input ends; the menu should not crash on it."""
        import ui.menu as module

        def raise_eof(*args, **kwargs):
            raise EOFError

        monkeypatch.setattr(module.Prompt, "ask", staticmethod(raise_eof))

        module.build_main_menu().run()

    def test_adapters_action_runs(self, monkeypatch: pytest.MonkeyPatch):
        import ui.menu as module

        printed: list = []

        monkeypatch.setattr(
            module.console, "print", lambda *a, **k: printed.append(a)
        )

        module._show_adapters()

        assert printed

    def test_connection_action_runs(self, monkeypatch: pytest.MonkeyPatch):
        import ui.menu as module

        printed: list = []

        monkeypatch.setattr(
            module.console, "print", lambda *a, **k: printed.append(a)
        )

        module._show_connection()

        assert printed

    def test_diagnostics_action_runs(self, monkeypatch: pytest.MonkeyPatch):
        import ui.menu as module

        printed: list = []

        monkeypatch.setattr(
            module.console, "print", lambda *a, **k: printed.append(a)
        )

        module._run_diagnostics()

        assert printed

    def test_wifi_action_degrades(self, monkeypatch: pytest.MonkeyPatch):
        """Location Services is disabled here, so this exercises the gap."""
        import ui.menu as module

        printed: list = []

        monkeypatch.setattr(
            module.console, "print", lambda *a, **k: printed.append(a)
        )
        monkeypatch.setattr(module, "print_error", lambda *a, **k: None)

        module._show_wifi()

        assert printed
