"""
Integration tests across the assembled layers.

These drive the dashboard, the report builder and the monitoring
statistics end to end with stubbed services, covering the wiring that
unit tests of individual classes cannot reach.
"""

from __future__ import annotations

import time
from datetime import datetime

import pytest
from rich.console import Console

from models.signal import SignalSample
from monitoring.bandwidth_monitor import BandwidthMonitor, BandwidthSample
from monitoring.signal_monitor import SignalMonitor
from monitoring.watcher import WatcherGroup
from tests import fixtures
from ui.theme import get_theme


class FakeWiFi:
    """A wireless manager returning scripted interface state."""

    def __init__(self, samples: list | None = None, message: str = ""):
        self.samples = samples or []
        self.index = -1
        self.message = message

    def interface(self, refresh: bool = False):
        self.index += 1

        if not self.samples:
            return None

        return self.samples[min(self.index, len(self.samples) - 1)]

    def status_message(self) -> str:
        return self.message

    def profile_names(self) -> list[str]:
        return ["Home", "Office"]


class FakeInterface:
    """A minimal stand-in for a netsh interface record."""

    def __init__(self, ssid="Home", bssid="AA:BB:CC:DD:EE:FF", signal=90, channel=36):
        self.ssid = ssid
        self.bssid = bssid
        self.signal = signal
        self.rssi = -55
        self.channel = channel
        self.frequency_mhz = 5180
        self.radio_type = "802.11ax"
        self.tx_rate = 866.0
        self.rx_rate = 866.0
        self.connected = bool(ssid)


class TestSignalMonitor:
    """Wireless signal history and trend analysis."""

    def test_disconnected_samples_are_recorded(self, alerts):
        """
        A gap in the timeline of unknown length is worse than an
        explicit "disconnected" reading.
        """
        monitor = SignalMonitor(wifi=FakeWiFi([None]), alerts=alerts)

        monitor.poll()

        assert len(monitor.history) == 1
        assert not monitor.history[0].connected

    def test_connected_sample_is_populated(self, alerts):
        monitor = SignalMonitor(wifi=FakeWiFi([FakeInterface()]), alerts=alerts)

        monitor.poll()

        sample = monitor.value

        assert sample is not None
        assert sample.ssid == "Home"
        assert sample.quality == 90
        assert sample.band == "5 GHz"

    def test_small_fluctuations_are_not_changes(self, alerts):
        """Signal moves by a few points constantly."""
        monitor = SignalMonitor(alerts=alerts)

        first = SignalSample(ssid="Home", quality=90, bssid="A")
        similar = SignalSample(ssid="Home", quality=92, bssid="A")
        dropped = SignalSample(ssid="Home", quality=60, bssid="A")

        assert not monitor.changed(first, similar)
        assert monitor.changed(first, dropped)

    def test_roaming_is_always_reported(self, alerts):
        """A different access point is news regardless of strength."""
        monitor = SignalMonitor(alerts=alerts)

        first = SignalSample(ssid="Home", quality=90, bssid="A")
        roamed = SignalSample(ssid="Home", quality=90, bssid="B")

        assert monitor.changed(first, roamed)
        assert "roamed" in monitor.describe(first, roamed)

    def test_weak_signal_raises_an_alert(self, alerts):
        monitor = SignalMonitor(
            wifi=FakeWiFi([FakeInterface(signal=95), FakeInterface(signal=10)]),
            alerts=alerts,
        )

        monitor.poll()
        monitor.poll()

        assert any(item.category == "wifi" for item in alerts.active())

    def test_statistics_over_history(self, alerts):
        monitor = SignalMonitor(alerts=alerts)

        for quality in (80, 85, 90, 95):
            monitor._history.append(SignalSample(ssid="Home", quality=quality, bssid="A"))

        assert monitor.average_quality() == pytest.approx(87.5)
        assert monitor.minimum_quality() == 80
        assert monitor.maximum_quality() == 95
        assert monitor.stability() is not None

    def test_statistics_of_an_empty_history(self, alerts):
        monitor = SignalMonitor(alerts=alerts)

        assert monitor.average_quality() is None
        assert monitor.stability() is None
        assert monitor.trend() == "Unknown"

    def test_trend_compares_window_halves(self, alerts):
        """Less jumpy than comparing single endpoints."""
        monitor = SignalMonitor(alerts=alerts)

        for quality in (50, 52, 51, 80, 82, 81):
            monitor._history.append(SignalSample(ssid="Home", quality=quality, bssid="A"))

        assert monitor.trend() == "Improving"

    def test_roam_counting(self, alerts):
        monitor = SignalMonitor(alerts=alerts)

        for bssid in ("A", "A", "B", "B", "C"):
            monitor._history.append(SignalSample(ssid="Home", quality=80, bssid=bssid))

        assert monitor.roams() == 2

    def test_clear_and_summary(self, alerts):
        monitor = SignalMonitor(wifi=FakeWiFi([FakeInterface()]), alerts=alerts)
        monitor.poll()

        assert monitor.summary()["connected"]

        monitor.clear()

        assert monitor.history == []


class TestBandwidthStatistics:
    """Throughput aggregation."""

    @pytest.fixture
    def monitor(self, alerts) -> BandwidthMonitor:
        built = BandwidthMonitor(alerts=alerts)

        for index in range(5):
            built._history.append(
                BandwidthSample(
                    upload_bps=1000.0 * (index + 1),
                    download_bps=2000.0 * (index + 1),
                    bytes_sent=100 * index,
                    bytes_received=200 * index,
                )
            )

        return built

    def test_averages_and_peaks(self, monitor: BandwidthMonitor):
        assert monitor.average_upload() == pytest.approx(3000.0)
        assert monitor.average_download() == pytest.approx(6000.0)
        assert monitor.peak_upload() == 5000.0
        assert monitor.peak_download() == 10000.0

    def test_totals_come_from_the_counters(self, monitor: BandwidthMonitor):
        """
        Computed from first and last cumulative counters, not by summing
        rates, which would compound the rounding error of every interval.
        """
        sent, received = monitor.total_transferred()

        assert sent == 400
        assert received == 800

    def test_totals_need_two_samples(self, alerts):
        assert BandwidthMonitor(alerts=alerts).total_transferred() == (0, 0)

    def test_empty_statistics(self, alerts):
        monitor = BandwidthMonitor(alerts=alerts)

        assert monitor.average_upload() is None
        assert monitor.peak_upload() == 0.0

    def test_utilization_without_a_link_speed(
        self, monitor: BandwidthMonitor, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(monitor, "_link_speed", lambda: None)

        assert monitor.utilization() is None

    def test_utilization_with_a_link_speed(
        self, monitor: BandwidthMonitor, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(monitor, "_link_speed", lambda: 100.0)
        monitor._current = monitor._history[-1]

        assert monitor.utilization() is not None

    def test_summary_and_clear(self, monitor: BandwidthMonitor):
        assert monitor.summary()["samples"] == 5

        monitor.clear()

        assert monitor.history == []


class TestManufacturerLookup:
    """OUI vendor resolution."""

    @pytest.fixture
    def lookup(self, tmp_path):
        from plugins.manufacturer_lookup import ManufacturerLookup

        return ManufacturerLookup(database=tmp_path / "oui.json")

    def test_seeds_the_database_when_absent(self, lookup, tmp_path):
        assert lookup.lookup("6C:0B:5E:16:31:57") == "Realtek"
        assert (tmp_path / "oui.json").exists()

    def test_empty_file_is_repaired_not_reparsed(self, tmp_path):
        """
        The repository ships a zero-byte placeholder; treating it as
        corrupt would log a parse error every run and never fix it.
        """
        from plugins.manufacturer_lookup import ManufacturerLookup

        target = tmp_path / "oui.json"
        target.write_text("", encoding="utf-8")

        lookup = ManufacturerLookup(database=target)

        assert lookup.lookup("6C:0B:5E:16:31:57") == "Realtek"
        assert target.stat().st_size > 0

    def test_corrupt_file_falls_back_to_the_seed(self, tmp_path):
        from plugins.manufacturer_lookup import ManufacturerLookup

        target = tmp_path / "oui.json"
        target.write_text("{not json", encoding="utf-8")

        lookup = ManufacturerLookup(database=target)

        assert lookup.lookup("6C:0B:5E:16:31:57") == "Realtek"

    def test_custom_entries_override(self, lookup):
        # 0x10 has the locally-administered bit clear, so this is a
        # universally-administered address and a vendor lookup applies.
        lookup.add("10BBCC", "My Vendor")

        assert lookup.lookup("10:BB:CC:11:22:33") == "My Vendor"

    def test_randomised_addresses_are_labelled(self, lookup):
        assert lookup.is_randomized("5A:9A:35:33:53:1D")
        assert not lookup.is_randomized("6C:0B:5E:16:31:57")
        assert lookup.lookup("5A:9A:35:33:53:1D") == "Randomized"

    def test_unknown_oui_returns_empty(self, lookup):
        assert lookup.lookup("02:00:00:00:00:00") in {"", "Randomized"}
        assert lookup.lookup("") == ""

    def test_bulk_lookup_and_membership(self, lookup):
        results = lookup.lookup_many(["6C:0B:5E:16:31:57", "00:15:5D:38:01:00"])

        assert results["6C:0B:5E:16:31:57"] == "Realtek"
        assert "6C:0B:5E:16:31:57" in lookup

    def test_ieee_download_failure_keeps_the_local_database(
        self, lookup, monkeypatch: pytest.MonkeyPatch
    ):
        import services.requests_service as module

        monkeypatch.setattr(module.RequestsService, "get_text", lambda self, url, **k: None)

        assert lookup.update_from_ieee() == 0
        assert lookup.lookup("6C:0B:5E:16:31:57") == "Realtek"

    def test_ieee_import_parses_csv(self, lookup, monkeypatch: pytest.MonkeyPatch):
        import services.requests_service as module

        csv_text = (
            "Registry,Assignment,Organization Name,Organization Address\r\n"
            "MA-L,20CDEF,Test Vendor Inc,Somewhere\r\n"
        )

        monkeypatch.setattr(
            module.RequestsService, "get_text", lambda self, url, **k: csv_text
        )

        assert lookup.update_from_ieee() > 0
        assert lookup.lookup("20:CD:EF:11:22:33") == "Test Vendor Inc"


class TestReportManagerSections:
    """Each report section builder."""

    @pytest.fixture
    def manager(self, tmp_exports):
        from core.export_manager import ExportManager
        from core.report_manager import ReportManager

        return ReportManager(ExportManager(tmp_exports))

    @pytest.fixture
    def report(self):
        from models.report import Report

        return Report(title="Test", hostname="host")

    def test_system_section(self, manager, report):
        section = manager.system_section(report)

        assert section.data.get("Hostname") or section.data.get("error")

    def test_adapters_section(self, manager, report):
        section = manager.adapters_section(report)

        assert section.rows or section.data.get("error")

    def test_connection_section(self, manager, report):
        section = manager.connection_section(report)

        assert section.data

    def test_wifi_sections_degrade_cleanly(self, manager, report):
        """Location Services is disabled here, so this exercises the gap."""
        summary = manager.wifi_section(report)
        networks = manager.wifi_networks_section(report)

        assert summary.data or summary.data.get("error")
        assert isinstance(networks.rows, list)

    def test_diagnostics_section(self, manager, report):
        section = manager.diagnostics_section(report)

        assert section.data

    def test_monitor_section(self, manager, report):
        section = manager.monitor_section(report)

        assert "Samples" in section.data or "error" in section.data

    def test_alerts_section(self, manager, report, alerts):
        alerts.check_system(cpu=95.0)

        section = manager.alerts_section(report, alerts)

        assert len(section.rows) == 1

    def test_quick_report_has_the_core_sections(self, manager):
        built = manager.quick_report()

        titles = {section.title for section in built.sections}

        assert {"System", "Connection", "Network Adapters", "Diagnostics"} <= titles
        assert built.summary

    def test_generate_writes_files(self, manager):
        written = manager.generate(formats=["json"], full=False, name="quick")

        assert "json" in written
        assert written["json"].exists()


class TestDashboardRendering:
    """The live dashboard, rendered without starting its threads."""

    @pytest.fixture
    def dashboard(self, alerts, bus):
        from monitoring.event_logger import EventLogger
        from ui.dashboard import Dashboard

        group = WatcherGroup(
            BandwidthMonitor(alerts=alerts, bus=bus),
            SignalMonitor(wifi=FakeWiFi([FakeInterface()]), alerts=alerts, bus=bus),
        )

        return Dashboard(
            monitors=group,
            alerts=alerts,
            events=EventLogger(bus=bus, persist=False),
            show_devices=False,
            show_speedtest=True,
        )

    @pytest.fixture
    def console(self) -> Console:
        return Console(
            width=140,
            height=45,
            record=True,
            no_color=True,
            theme=get_theme("dark").rich_theme(),
        )

    def test_renders_a_frame(self, dashboard, console: Console):
        console.print(dashboard.render())

        text = console.export_text()

        assert "Network Analyzer" in text
        assert "Resources" in text
        assert "Connection" in text

    def test_frame_counter_advances(self, dashboard, console: Console):
        dashboard.render()
        dashboard.render()

        assert dashboard._frames == 2

    def test_watcher_lookup(self, dashboard):
        assert dashboard._watcher("BandwidthMonitor") is not None
        assert dashboard._watcher("NoSuchWatcher") is None

    def test_wireless_summary_reports_the_reason(self, alerts, bus):
        from monitoring.event_logger import EventLogger
        from ui.dashboard import Dashboard

        group = WatcherGroup(
            SignalMonitor(
                wifi=FakeWiFi([None], message="Location Services is disabled"),
                alerts=alerts,
                bus=bus,
            )
        )

        dashboard = Dashboard(
            monitors=group,
            alerts=alerts,
            events=EventLogger(bus=bus, persist=False),
            show_devices=False,
        )

        dashboard._watcher("SignalMonitor").poll()

        summary = dashboard._wireless_summary()

        assert not summary["connected"]
        assert "Location" in summary["status_message"]

    def test_system_sample_is_taken(self, dashboard):
        sample = dashboard._system_sample()

        assert sample is not None
        assert sample.cpu_percent >= 0

    def test_layout_adapts_to_width(self, dashboard, monkeypatch: pytest.MonkeyPatch):
        """Three columns on an 80-column terminal wrap every label."""
        import ui.dashboard as module

        monkeypatch.setattr(module.console, "width", 80)
        _, narrow = dashboard._layout()

        monkeypatch.setattr(module.console, "width", 160)
        _, wide = dashboard._layout()

        assert narrow == 2
        assert wide == 3

    def test_panels_are_trimmed_to_fit(self, dashboard, monkeypatch: pytest.MonkeyPatch):
        """
        Dropping the least important panel beats letting Rich clip the
        most important one mid-row.
        """
        from rich.panel import Panel

        panels = [Panel("x\n" * 10) for _ in range(5)]

        kept = dashboard._fit(panels, budget=20)

        assert 0 < len(kept) < 5

    def test_fit_always_keeps_at_least_one(self, dashboard):
        from rich.panel import Panel

        assert len(dashboard._fit([Panel("x\n" * 50)], budget=3)) == 1

    def test_snapshot_starts_and_stops(self, dashboard, monkeypatch: pytest.MonkeyPatch):
        import ui.dashboard as module

        printed: list = []

        monkeypatch.setattr(module.console, "print", printed.append)
        monkeypatch.setattr(module.time, "sleep", lambda seconds: None)

        dashboard.snapshot()

        assert printed
        assert not dashboard._monitors.running

    def test_run_stops_at_the_duration(self, dashboard, monkeypatch: pytest.MonkeyPatch):
        import ui.dashboard as module

        class NullLive:
            def __init__(self, *args, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def update(self, *args, **kwargs):
                pass

        monkeypatch.setattr(module, "Live", NullLive)
        monkeypatch.setattr(module.time, "sleep", lambda seconds: None)
        # start() refreshes the network-bound panels synchronously; this
        # test is about the loop terminating, not about that refresh.
        monkeypatch.setattr(dashboard, "_refresh_slow", lambda: None)
        monkeypatch.setattr(dashboard, "_refresh_devices", lambda: None)

        started = time.monotonic()
        dashboard.run(duration=0.01)

        assert time.monotonic() - started < 10


class TestCLI:
    """The command-line entry point."""

    def test_parser_exposes_every_subcommand(self):
        from main import build_parser

        parser = build_parser()
        actions = [
            action
            for action in parser._actions
            if getattr(action, "choices", None) and hasattr(action.choices, "keys")
        ]

        commands = set(actions[0].choices)

        assert {
            "adapters",
            "connection",
            "wifi",
            "scan",
            "diagnose",
            "speedtest",
            "monitor",
            "report",
            "devices",
            "info",
            "menu",
        } <= commands

    def test_version_flag_exits_zero(self):
        from main import main

        with pytest.raises(SystemExit) as exit_info:
            main(["--version"])

        assert exit_info.value.code == 0

    def test_unknown_format_is_rejected(self):
        from main import main

        assert main(["--quiet", "report", "--format", "nope"]) == 1

    def test_unknown_profile_is_rejected(self):
        from main import main

        assert main(["--quiet", "--profile", "nosuch", "adapters"]) == 1

    def test_adapters_succeeds(self):
        from main import main

        assert main(["--quiet", "adapters"]) == 0

    def test_devices_succeeds(self):
        from main import main

        assert main(["--quiet", "devices"]) == 0
