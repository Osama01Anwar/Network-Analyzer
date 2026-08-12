"""
Tests for the three modules repaired in Phase 1.

In ``core/monitor.py``, ``core/diagnostics.py`` and
``core/speedtest_manager.py`` an import block had been spliced into the
middle of the file and every method below it dedented to module level.
The files still compiled, so the damage was invisible until call time --
91 methods had silently fallen off their classes.

These tests exercise the restored methods, so a regression of that kind
fails the suite instead of waiting to be discovered at runtime.
"""

from __future__ import annotations

import ast
import pathlib
import time
from datetime import datetime, timedelta

import pytest

from core.diagnostics import Diagnostics, PingResult
from core.monitor import Monitor
from core.speedtest_manager import SpeedTestManager
from models.speedtest import SpeedTestResult
from tests import fixtures

ROOT = pathlib.Path(__file__).resolve().parent.parent

#: Method counts each class must have. Set from the AST after the
#: repair; a drop means methods have fallen off the class again.
EXPECTED_METHODS = {
    "core/monitor.py": ("Monitor", 52),
    "core/diagnostics.py": ("Diagnostics", 36),
    "core/speedtest_manager.py": ("SpeedTestManager", 33),
}


class TestNoOrphanedMethods:
    """Structural guard against a recurrence of the dedent damage."""

    @pytest.mark.parametrize("relative", sorted(EXPECTED_METHODS))
    def test_no_module_level_self_methods(self, relative: str):
        """
        A module-level function taking ``self`` is a method that has
        fallen off its class. Valid syntax, silently broken behaviour.
        """
        tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"))

        orphans = [
            node.name
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.args.args
            and node.args.args[0].arg == "self"
        ]

        assert orphans == [], f"{relative} has orphaned methods: {orphans}"

    @pytest.mark.parametrize("relative", sorted(EXPECTED_METHODS))
    def test_class_retains_its_methods(self, relative: str):
        name, expected = EXPECTED_METHODS[relative]

        tree = ast.parse((ROOT / relative).read_text(encoding="utf-8"))

        found = next(
            node
            for node in tree.body
            if isinstance(node, ast.ClassDef) and node.name == name
        )

        methods = [item for item in found.body if isinstance(item, ast.FunctionDef)]

        assert len(methods) == expected


class TestMonitor:
    """Resource monitoring."""

    @pytest.fixture
    def monitor(self) -> Monitor:
        return Monitor(interval=0.01, history_size=100)

    def test_collect_records_into_the_history(self, monitor: Monitor):
        """
        The bug this guards: collect() built a sample but only the
        background worker appended it, so every statistics method
        returned None for a one-shot caller.
        """
        assert monitor.history == []

        monitor.collect()

        assert len(monitor.history) == 1

    def test_statistics_are_available_after_collecting(self, monitor: Monitor):
        for _ in range(3):
            monitor.collect()
            time.sleep(0.01)

        assert monitor.average_cpu() is not None
        assert monitor.average_memory() is not None
        assert monitor.average_disk() is not None
        assert monitor.max_cpu() is not None
        assert monitor.min_cpu() is not None

    def test_statistics_of_an_empty_history_are_none(self, monitor: Monitor):
        assert monitor.average_cpu() is None
        assert monitor.max_memory() is None
        assert monitor.latest() is None
        assert not monitor.has_samples()

    def test_aggregate_statistics(self, monitor: Monitor):
        monitor.collect()

        stats = monitor.statistics()

        for key in ("average_cpu", "average_memory", "max_cpu", "average_download_bps"):
            assert key in stats

    def test_packet_and_connection_statistics(self, monitor: Monitor):
        monitor.collect()

        packets = monitor.packet_statistics()

        assert packets["packets_sent"] > 0
        assert "active_connections" in monitor.connection_statistics()

    def test_trends_report_a_direction(self, monitor: Monitor):
        for _ in range(6):
            monitor.collect()

        for trend in (
            monitor.cpu_trend(),
            monitor.memory_trend(),
            monitor.download_trend(),
            monitor.upload_trend(),
        ):
            assert trend in {"Increasing", "Decreasing", "Stable", "Unknown"}

    def test_health_score_is_bounded(self, monitor: Monitor):
        monitor.collect()

        assert 0 <= monitor.health_score() <= 100

    def test_peak_and_window_helpers(self, monitor: Monitor):
        for _ in range(4):
            monitor.collect()

        assert monitor.peak_sample() is not None
        assert len(monitor.last_samples(2)) == 2

        window = monitor.samples_between(
            datetime.now() - timedelta(minutes=1),
            datetime.now() + timedelta(minutes=1),
        )

        assert len(window) == 4

    def test_tables_build(self, monitor: Monitor):
        monitor.collect()

        assert monitor.table() is not None
        assert monitor.history_table() is not None

    def test_export_and_summary(self, monitor: Monitor):
        monitor.collect()

        assert monitor.summary()
        assert monitor.export()
        assert monitor.run_all()

    def test_uptime_and_boot_time(self, monitor: Monitor):
        assert monitor.uptime() > 0
        assert isinstance(monitor.boot_time(), datetime)

    def test_clear_and_reset(self, monitor: Monitor):
        monitor.collect()
        monitor.clear()

        assert monitor.history == []

        monitor.collect()
        monitor.reset()

        assert monitor.history == []

    def test_dunder_protocol(self, monitor: Monitor):
        monitor.collect()

        assert len(monitor) == 1
        assert bool(monitor)
        assert monitor[0] is monitor.latest()
        assert list(monitor)
        assert monitor.latest() in monitor
        assert "Monitor" in repr(monitor)

    def test_threaded_collection(self, monitor: Monitor):
        monitor.start()
        time.sleep(0.06)
        monitor.stop()

        assert not monitor.running
        assert monitor.has_samples()

    def test_start_is_idempotent(self, monitor: Monitor):
        monitor.start()
        monitor.start()
        monitor.stop()

        assert not monitor.running


class TestDiagnostics:
    """Connectivity diagnostics."""

    @pytest.fixture
    def diagnostics(self) -> Diagnostics:
        return Diagnostics()

    @pytest.fixture
    def offline(self, monkeypatch: pytest.MonkeyPatch) -> Diagnostics:
        """Diagnostics whose ping always times out."""
        import core.diagnostics as module

        class Completed:
            returncode = 1
            stdout = fixtures.PING_TIMEOUT
            stderr = ""

        monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: Completed())

        return Diagnostics()

    def test_ping_parses_a_successful_reply(
        self, monkeypatch: pytest.MonkeyPatch, diagnostics: Diagnostics
    ):
        import core.diagnostics as module

        class Completed:
            returncode = 0
            stdout = fixtures.PING_SUCCESS
            stderr = ""

        monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: Completed())

        result = diagnostics.ping("8.8.8.8", count=4)

        assert result is not None
        assert result.reachable
        assert result.received == 4
        assert result.packet_loss == 0.0
        assert result.minimum == 41.0
        assert result.maximum == 66.0

    def test_ping_of_an_unreachable_host(self, offline: Diagnostics):
        result = offline.ping("192.168.99.99", count=2)

        assert result is not None
        assert not result.reachable
        assert result.packet_loss == 100.0

    def test_ping_many_covers_every_host(self, offline: Diagnostics):
        results = offline.ping_many(["1.1.1.1", "8.8.8.8"])

        assert {item.host for item in results} == {"1.1.1.1", "8.8.8.8"}

    def test_reachability_partitioning(self, offline: Diagnostics):
        hosts = ["192.168.99.98", "192.168.99.99"]

        assert offline.reachable(hosts) == []
        assert sorted(offline.unreachable(hosts)) == sorted(hosts)

    def test_latency_and_loss_maps(self, offline: Diagnostics):
        hosts = ["192.168.99.99"]

        assert offline.latency_map(hosts) == {"192.168.99.99": None}
        assert offline.packet_loss_map(hosts) == {"192.168.99.99": 100.0}

    def test_fastest_and_slowest_of_nothing(self, offline: Diagnostics):
        assert offline.fastest_host(["192.168.99.99"]) is None
        assert offline.slowest_host(["192.168.99.99"]) is None

    def test_resolution(self, diagnostics: Diagnostics):
        assert diagnostics.resolve("localhost")
        assert diagnostics.resolve("nonexistent.invalid.") == []

    def test_bulk_resolution(self, diagnostics: Diagnostics):
        results = diagnostics.resolve_many(["localhost", "nonexistent.invalid."])

        assert set(results) == {"localhost", "nonexistent.invalid."}

    def test_reverse_lookup(self, diagnostics: Diagnostics):
        assert diagnostics.reverse_lookup_many(["127.0.0.1"])

    def test_tcp_port_of_a_closed_port(self, diagnostics: Diagnostics):
        result = diagnostics.tcp_port("127.0.0.1", 9)

        assert not result.open
        assert result.port == 9

    def test_scan_ports_returns_a_result_per_port(self, diagnostics: Diagnostics):
        results = diagnostics.scan_ports("127.0.0.1", [9, 7])

        assert len(results) == 2

    def test_routing_table_is_read(self, diagnostics: Diagnostics):
        assert diagnostics.routing_table()

    def test_local_host_information(self, diagnostics: Diagnostics):
        info = diagnostics.local_host()

        assert info["hostname"]

    def test_tables_and_exports(self, offline: Diagnostics):
        assert offline.ping_table(["192.168.99.99"]) is not None
        assert offline.statistics(["192.168.99.99"])

    def test_dunder_protocol(self, diagnostics: Diagnostics):
        assert isinstance(bool(diagnostics), bool)
        assert "Diagnostics" in repr(diagnostics)


class TestSpeedTestManager:
    """Speed-test history and ratings."""

    @pytest.fixture
    def manager(self) -> SpeedTestManager:
        return SpeedTestManager()

    @pytest.fixture
    def populated(self, manager: SpeedTestManager) -> SpeedTestManager:
        for index in range(3):
            manager._history.append(
                SpeedTestResult(
                    timestamp=datetime.now(),
                    download_mbps=100.0 + index * 10,
                    upload_mbps=40.0 + index,
                    ping_ms=20.0 + index,
                    isp="Example ISP",
                    server_name="Lahore",
                )
            )

        return manager

    def test_ratings_without_a_result(self, manager: SpeedTestManager):
        assert manager.download_rating() == "Unknown"
        assert manager.upload_rating() == "Unknown"
        assert manager.connection_grade() == "Unknown"

    def test_ratings_with_a_result(self, populated: SpeedTestManager):
        assert populated.download_rating() in {
            "Excellent",
            "Very Good",
            "Good",
            "Fair",
            "Poor",
            "Very Poor",
        }
        assert populated.connection_grade() in {"A+", "A", "B", "C", "D", "F"}

    def test_averages(self, populated: SpeedTestManager):
        assert populated.average_download() == pytest.approx(110.0)
        assert populated.average_upload() == pytest.approx(41.0)
        assert populated.average_ping() == pytest.approx(21.0)

    def test_averages_of_an_empty_history(self, manager: SpeedTestManager):
        assert manager.average_download() is None
        assert manager.latest() is None
        assert not manager.has_results()

    def test_extremes(self, populated: SpeedTestManager):
        assert populated.fastest_download().download_mbps == 120.0
        assert populated.fastest_upload().upload_mbps == 42.0
        assert populated.lowest_ping().ping_ms == 20.0

    def test_jitter_needs_at_least_two_results(self, manager: SpeedTestManager):
        assert manager.estimated_jitter() is None

    def test_jitter_from_history(self, populated: SpeedTestManager):
        assert populated.estimated_jitter() is not None

    def test_trends(self, populated: SpeedTestManager):
        for trend in (
            populated.download_trend(),
            populated.upload_trend(),
            populated.ping_trend(),
        ):
            assert trend in {"Improving", "Declining", "Stable", "Unknown"}

    def test_statistics_and_exports(self, populated: SpeedTestManager):
        stats = populated.statistics()

        assert stats["tests"] == 3
        assert populated.summary()
        assert populated.export()
        assert populated.run_all()

    def test_tables(self, populated: SpeedTestManager):
        assert populated.table() is not None
        assert populated.history_table() is not None
        assert populated.latest_table() is not None

    def test_empty_table_says_so(self, manager: SpeedTestManager):
        assert manager.table() is not None

    def test_clear(self, populated: SpeedTestManager):
        populated.clear()

        assert populated.history() == []

    def test_dunder_protocol(self, populated: SpeedTestManager):
        assert len(populated) == 3
        assert bool(populated)
        assert populated[0] in populated
        assert list(populated)
        assert "SpeedTestManager" in repr(populated)
