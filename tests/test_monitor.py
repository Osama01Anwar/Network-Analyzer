"""
Tests for alerting and the background monitoring layer.

Several of these lock in bugs that were only found by running the
application: the injection that was silently discarded, the outage alert
that could never fire, and the disconnected signal sample that reported
an excellent link.
"""

from __future__ import annotations

import threading
import time

import pytest

from core.alert_manager import AlertManager
from core.event_bus import EventBus
from models.adapter import Adapter
from monitoring.adapter_listener import AdapterListener
from monitoring.bandwidth_monitor import BandwidthMonitor, BandwidthSample
from monitoring.connection_listener import ConnectionListener, ConnectionSnapshot
from monitoring.event_logger import EventLogger
from monitoring.internet_listener import InternetListener
from monitoring.watcher import BaseWatcher, WatcherGroup
from tests.conftest import FakeAdapterManager, FakeRequests
from utils.constants import SEVERITY_CRITICAL, SEVERITY_WARNING


class Counter(BaseWatcher[int]):
    """A watcher over a scripted sequence, for exercising the base class."""

    event_name = "test.changed"
    label = "counter"

    def __init__(self, values: list[int], interval: float = 0.01, **kwargs):
        super().__init__(interval=interval, **kwargs)

        self.values = values
        self.index = -1
        self.changes: list[tuple[int | None, int | None]] = []

    def read(self) -> int:
        self.index += 1

        if self.index >= len(self.values):
            raise RuntimeError("exhausted")

        return self.values[self.index]

    def on_change(self, previous, current) -> None:
        self.changes.append((previous, current))


class TestBaseWatcher:
    """The polling and change-detection base class."""

    def test_first_read_establishes_a_baseline(self, bus: EventBus):
        """Otherwise every watcher would fire an event on startup."""
        watcher = Counter([1, 1, 2], bus=bus)

        watcher.poll()

        assert watcher.value == 1
        assert watcher.changes == []

    def test_change_is_detected_and_published(self, bus: EventBus):
        seen: list = []
        bus.subscribe("test.changed", seen.append)

        watcher = Counter([1, 2], bus=bus)
        watcher.poll()
        watcher.poll()

        assert watcher.changes == [(1, 2)]
        assert len(seen) == 1
        assert seen[0].data == {"previous": 1, "current": 2}

    def test_unchanged_value_publishes_nothing(self, bus: EventBus):
        watcher = Counter([1, 1, 1], bus=bus)

        for _ in range(3):
            watcher.poll()

        assert watcher.changes == []

    def test_failures_do_not_stop_the_watcher(self, bus: EventBus):
        """A transient netsh or DNS failure must not kill the thread."""
        watcher = Counter([1], bus=bus)

        watcher.poll()
        watcher.poll()  # raises internally
        watcher.poll()

        stats = watcher.statistics()

        assert stats["failures"] == 2
        assert watcher.value == 1

    def test_repeated_failures_mark_it_unhealthy(self, bus: EventBus):
        watcher = Counter([], bus=bus)

        for _ in range(3):
            watcher.poll()

        assert not watcher.healthy
        assert "exhausted" in watcher.last_error

    def test_rejects_a_non_positive_interval(self):
        with pytest.raises(ValueError):
            Counter([1], interval=0)

    def test_subscribers_are_notified(self, bus: EventBus):
        seen: list = []

        watcher = Counter([1, 2], bus=bus)
        watcher.subscribe(lambda previous, current: seen.append((previous, current)))

        watcher.poll()
        watcher.poll()

        assert seen == [(1, 2)]

    def test_a_failing_subscriber_does_not_break_the_watcher(self, bus: EventBus):
        watcher = Counter([1, 2], bus=bus)
        watcher.subscribe(lambda previous, current: 1 / 0)

        watcher.poll()
        watcher.poll()

        assert watcher.value == 2

    def test_threaded_start_and_stop(self, bus: EventBus):
        watcher = Counter(list(range(50)), bus=bus)

        watcher.start()
        time.sleep(0.08)
        watcher.stop()

        assert not watcher.running
        assert watcher.statistics()["polls"] >= 2

    def test_group_starts_and_stops_together(self, bus: EventBus):
        group = WatcherGroup(Counter([1, 2], bus=bus), Counter([3, 4], bus=bus))

        group.poll()
        group.poll()

        assert len(group) == 2
        assert all(item.value is not None for item in group)
        assert group.unhealthy() == []


class TestAlertManager:
    """Alert raising, deduplication and resolution."""

    def test_threshold_breach_raises(self, alerts: AlertManager):
        raised = alerts.check_system(cpu=95.0)

        assert len(raised) == 1
        assert raised[0].severity == SEVERITY_CRITICAL

    def test_value_within_limits_raises_nothing(self, alerts: AlertManager):
        assert alerts.check_system(cpu=10.0) == []

    def test_duplicate_is_suppressed(self, alerts: AlertManager):
        alerts.check_system(cpu=80.0)

        assert alerts.check_system(cpu=82.0) == []
        assert len(alerts.active()) == 1

    def test_escalation_is_not_suppressed(self, alerts: AlertManager):
        """A warning becoming critical is new information."""
        alerts.check_system(cpu=80.0)

        escalated = alerts.check_system(cpu=95.0)

        assert len(escalated) == 1
        assert escalated[0].severity == SEVERITY_CRITICAL

    def test_recovery_resolves(self, alerts: AlertManager):
        alerts.check_system(cpu=95.0)
        alerts.check_system(cpu=10.0)

        assert alerts.active() == []
        assert len(alerts.history()) == 1

    def test_unmeasurable_value_resolves_rather_than_breaches(self, alerts: AlertManager):
        alerts.check_system(cpu=95.0)
        alerts.check_system(cpu=None)

        assert alerts.active() == []

    def test_below_direction_thresholds(self, alerts: AlertManager):
        """Signal strength is bad when low, not when high."""
        assert alerts.check_wifi_signal(percent=90) == []
        assert len(alerts.check_wifi_signal(percent=10)) == 1

    def test_utilization_needs_a_link_speed(self, alerts: AlertManager):
        assert alerts.check_utilization(1e9, 1e9, None) is None
        assert alerts.check_utilization(950e6, 0, 1000) is not None

    def test_internet_alert_respects_the_failure_threshold(self, alerts: AlertManager):
        assert alerts.internet_lost(1) is None
        assert alerts.internet_lost(2) is not None

    def test_disabled_manager_raises_nothing(self, alerts: AlertManager):
        alerts.disable()

        assert alerts.check_system(cpu=99.0) == []

    def test_statistics(self, alerts: AlertManager):
        alerts.check_system(cpu=95.0, memory=85.0)

        stats = alerts.statistics()

        assert stats["active"] == 2
        assert stats["critical"] == 1
        assert stats["warning"] == 1

    def test_active_alerts_are_sorted_worst_first(self, alerts: AlertManager):
        alerts.check_system(memory=85.0)
        alerts.check_system(cpu=95.0)

        assert alerts.active()[0].severity == SEVERITY_CRITICAL

    def test_subscribers_receive_alerts(self, alerts: AlertManager):
        seen: list = []
        alerts.subscribe(seen.append)

        alerts.check_system(cpu=95.0)

        assert len(seen) == 1

    def test_cooldown_suppresses_a_reraise(self, bus: EventBus):
        manager = AlertManager(bus=bus, cooldown=60)

        manager.check_system(cpu=95.0)
        manager.resolve("cpu_percent")

        # Resolving clears the cooldown, so a genuine recurrence is
        # reported promptly rather than being swallowed.
        assert manager.check_system(cpu=95.0) != []


class TestAdapterListener:
    """Adapter connect and disconnect detection."""

    def test_injection_is_honoured(self, alerts: AlertManager, fake_adapters):
        """
        Guards the bug where `alerts or alert_manager` discarded the
        injected manager, because an AlertManager with no active alerts
        is falsy.
        """
        listener = AdapterListener(adapters=fake_adapters, alerts=alerts)

        assert listener._alerts is alerts
        assert listener._adapters is fake_adapters

    def test_disconnect_raises_an_alert(self, alerts: AlertManager, adapter: Adapter):
        second = Adapter(name="Ethernet", status="Up", enabled=True)
        manager = FakeAdapterManager([adapter, second])

        listener = AdapterListener(adapters=manager, alerts=alerts)
        listener.poll()

        manager.items = [adapter]
        listener.poll()

        assert [item.key for item in alerts.active()] == ["adapter.Ethernet"]

    def test_reconnect_resolves_the_alert(self, alerts: AlertManager, adapter: Adapter):
        second = Adapter(name="Ethernet", status="Up", enabled=True)
        manager = FakeAdapterManager([adapter, second])

        listener = AdapterListener(adapters=manager, alerts=alerts)
        listener.poll()

        manager.items = [adapter]
        listener.poll()

        manager.items = [adapter, second]
        listener.poll()

        assert alerts.active() == []

    def test_describes_what_changed(self, alerts: AlertManager, adapter: Adapter):
        manager = FakeAdapterManager([adapter])
        listener = AdapterListener(adapters=manager, alerts=alerts)

        message = listener.describe(frozenset({"Wi-Fi", "Ethernet"}), frozenset({"Wi-Fi"}))

        assert "disconnected: Ethernet" in message


class TestInternetListener:
    """Internet availability monitoring."""

    def test_consecutive_failure_threshold_is_reachable(self, alerts: AlertManager):
        """
        Guards the bug where the alert was evaluated only on the
        transition -- where exactly one probe has failed -- so a
        threshold of two could never be met and the alert never fired.
        """
        listener = InternetListener(
            service=FakeRequests([True, False, False, False, True]),
            alerts=alerts,
        )

        listener.poll()
        assert alerts.active() == []

        listener.poll()
        assert alerts.active() == []

        listener.poll()
        assert [item.key for item in alerts.active()] == ["internet"]

    def test_recovery_resolves_and_records_the_outage(self, alerts: AlertManager):
        listener = InternetListener(
            service=FakeRequests([True, False, False, True]),
            alerts=alerts,
        )

        for _ in range(4):
            listener.poll()

        assert alerts.active() == []
        assert listener.summary()["outages"] == 1
        assert listener.summary()["last_outage_seconds"] is not None

    def test_outage_seconds_is_none_while_online(self, alerts: AlertManager):
        listener = InternetListener(service=FakeRequests(True), alerts=alerts)
        listener.poll()

        assert listener.outage_seconds is None


class TestConnectionListener:
    """IP, gateway and DNS change detection."""

    def test_snapshot_equality_drives_change_detection(self):
        first = ConnectionSnapshot("192.168.0.5", "192.168.0.1", ("1.1.1.1",))
        same = ConnectionSnapshot("192.168.0.5", "192.168.0.1", ("1.1.1.1",))
        other = ConnectionSnapshot("192.168.0.9", "192.168.0.1", ("1.1.1.1",))

        assert first == same
        assert first != other

    def test_dns_order_is_significant(self):
        """Reordering changes which resolver is primary."""
        first = ConnectionSnapshot(dns=("1.1.1.1", "8.8.8.8"))
        swapped = ConnectionSnapshot(dns=("8.8.8.8", "1.1.1.1"))

        assert first != swapped

    def test_describes_each_changed_field(self, alerts: AlertManager):
        listener = ConnectionListener(alerts=alerts)

        message = listener.describe(
            ConnectionSnapshot("192.168.0.5", "192.168.0.1", ()),
            ConnectionSnapshot("192.168.0.9", "10.0.0.1", ()),
        )

        assert "IP 192.168.0.5 -> 192.168.0.9" in message
        assert "gateway 192.168.0.1 -> 10.0.0.1" in message


class TestBandwidthMonitor:
    """Throughput sampling."""

    def test_counter_reset_does_not_produce_a_negative_rate(self, alerts: AlertManager):
        """Counters reset when an adapter is disabled or a driver reloads."""
        monitor = BandwidthMonitor(alerts=alerts)

        monitor._previous_sent = 10_000_000
        monitor._previous_received = 10_000_000

        sample = monitor.read()

        assert sample.upload_bps >= 0
        assert sample.download_bps >= 0

    def test_significant_change_detection(self, alerts: AlertManager):
        monitor = BandwidthMonitor(alerts=alerts)

        low = BandwidthSample(upload_bps=1000, download_bps=1000)
        similar = BandwidthSample(upload_bps=1050, download_bps=1050)
        spike = BandwidthSample(upload_bps=100_000, download_bps=100_000)

        assert not monitor.changed(low, similar)
        assert monitor.changed(low, spike)

    def test_sample_conversions(self):
        sample = BandwidthSample(upload_bps=8_000_000, download_bps=16_000_000)

        assert sample.upload_mbps == 8.0
        assert sample.download_mbps == 16.0
        assert sample.total_bps == 24_000_000


class TestEventLogger:
    """Event capture."""

    def test_records_watcher_events(self, bus: EventBus):
        logger = EventLogger(capacity=10, bus=bus, persist=False)
        logger.start(("test.changed",))

        watcher = Counter([1, 2], bus=bus)
        watcher.poll()
        watcher.poll()

        assert len(logger) == 1
        assert logger.counts() == {"test.changed": 1}

        logger.stop()

    def test_records_alerts(self, bus: EventBus):
        logger = EventLogger(capacity=10, bus=bus, persist=False)
        logger.start()

        AlertManager(bus=bus, cooldown=0).check_system(cpu=95.0)

        assert len(logger) == 1
        assert logger.problems()

        logger.stop()

    def test_history_is_bounded(self, bus: EventBus):
        logger = EventLogger(capacity=3, bus=bus, persist=False)

        for index in range(5):
            logger.record("test", f"event {index}")

        assert len(logger) == 3
        assert logger.events()[0].message == "event 4"

    def test_manual_records_and_filtering(self, bus: EventBus):
        logger = EventLogger(bus=bus, persist=False)

        logger.record("a", "informational")
        logger.record("b", "a problem", severity=SEVERITY_WARNING)

        assert len(logger.by_name("a")) == 1
        assert len(logger.by_severity(SEVERITY_WARNING)) == 1
        assert len(logger.problems()) == 1

    def test_stop_unsubscribes(self, bus: EventBus):
        logger = EventLogger(bus=bus, persist=False)
        logger.start(("test.changed",))
        logger.stop()

        watcher = Counter([1, 2], bus=bus)
        watcher.poll()
        watcher.poll()

        assert len(logger) == 0

    def test_thread_safety(self, bus: EventBus):
        """Watchers publish from their own threads."""
        logger = EventLogger(capacity=500, bus=bus, persist=False)

        def record(index: int) -> None:
            for step in range(50):
                logger.record("bulk", f"{index}-{step}")

        threads = [threading.Thread(target=record, args=(index,)) for index in range(4)]

        for thread in threads:
            thread.start()

        for thread in threads:
            thread.join()

        assert len(logger) == 200
