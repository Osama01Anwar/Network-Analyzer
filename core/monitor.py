"""
Real-time system and network monitoring.

Collects a :class:`~models.monitor.MonitorSample` on an interval, keeps a
bounded history, and publishes threshold breaches to the event bus.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from datetime import datetime
from statistics import mean
from typing import Deque

import psutil
from rich.table import Table

from core.event_bus import EventBus

# Defined in models/ so the reporting and monitoring layers can build and
# consume samples without importing this manager and its psutil work.
from models.monitor import MonitorSample, MonitorThresholds

__all__ = ["Monitor", "MonitorSample", "MonitorThresholds"]


class Monitor:
    """
    Collects real-time system and network metrics.
    """

    def __init__(
        self,
        interval: float = 1.0,
        history_size: int = 3600,
        event_bus: EventBus | None = None,
    ) -> None:
        self.interval = interval

        self.thresholds = MonitorThresholds()

        self._history: Deque[MonitorSample] = deque(
            maxlen=history_size,
        )

        self._event_bus = event_bus

        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()

        self._lock = threading.RLock()

        self._running = False

        counters = psutil.net_io_counters()

        self._previous_sent = counters.bytes_sent
        self._previous_received = counters.bytes_recv
        self._previous_time = time.perf_counter()

    @property
    def history(self) -> list[MonitorSample]:
        with self._lock:
            return list(self._history)

    @property
    def running(self) -> bool:
        return self._running

    def start(self) -> None:
        """
        Start background monitoring.
        """
        if self._running:
            return

        self._stop_event.clear()

        self._thread = threading.Thread(
            target=self._worker,
            daemon=True,
            name="NetworkMonitor",
        )

        self._running = True

        self._thread.start()

    def stop(self) -> None:
        """
        Stop monitoring.
        """
        if not self._running:
            return

        self._stop_event.set()

        if self._thread:
            self._thread.join()

        self._running = False

    def _worker(self) -> None:
        """
        Background collector.
        """
        while not self._stop_event.is_set():
            sample = self.collect()

            self._publish(sample)

            self._check_thresholds(sample)

            self._stop_event.wait(self.interval)

    def collect(self) -> MonitorSample:
        """
        Collect a single sample and record it in the history.

        Recording happens here rather than in :meth:`_worker` so that
        one-shot callers — the dashboard's first paint, report
        generation, a CLI ``--once`` run — also populate the history.
        Every statistics, trend and health method reads from that
        history, so a sample that is collected but not recorded would
        make all of them report ``None``.

        Returns:
            The sample just taken, which is also now the newest entry
            in :attr:`history`.
        """
        now = time.perf_counter()

        counters = psutil.net_io_counters()

        elapsed = max(
            now - self._previous_time,
            0.001,
        )

        sent_delta = counters.bytes_sent - self._previous_sent
        recv_delta = counters.bytes_recv - self._previous_received

        upload_bps = sent_delta / elapsed
        download_bps = recv_delta / elapsed

        sample = MonitorSample(
            timestamp=datetime.now(),
            cpu_percent=psutil.cpu_percent(),
            memory_percent=psutil.virtual_memory().percent,
            disk_percent=psutil.disk_usage("/").percent,
            bytes_sent=counters.bytes_sent,
            bytes_received=counters.bytes_recv,
            upload_bps=upload_bps,
            download_bps=download_bps,
            packets_sent=counters.packets_sent,
            packets_received=counters.packets_recv,
            active_connections=len(psutil.net_connections()),
        )

        self._previous_sent = counters.bytes_sent
        self._previous_received = counters.bytes_recv
        self._previous_time = now

        with self._lock:
            self._history.append(sample)

        return sample

    def latest(self) -> MonitorSample | None:
        """
        Return the latest collected sample.
        """
        with self._lock:
            if not self._history:
                return None

            return self._history[-1]

    def clear(self) -> None:
        """
        Clear monitoring history.
        """
        with self._lock:
            self._history.clear()

    def table(self) -> Table:
        """
        Return a Rich table for the latest sample.
        """
        table = Table(title="System Monitor")

        table.add_column("Metric")
        table.add_column("Value")

        sample = self.latest()

        if sample is None:
            table.add_row("Status", "No data")
            return table

        table.add_row("CPU", f"{sample.cpu_percent:.1f}%")
        table.add_row("Memory", f"{sample.memory_percent:.1f}%")
        table.add_row("Disk", f"{sample.disk_percent:.1f}%")
        table.add_row(
            "Download",
            f"{sample.download_bps / 1024:.2f} KB/s",
        )
        table.add_row(
            "Upload",
            f"{sample.upload_bps / 1024:.2f} KB/s",
        )
        table.add_row(
            "Connections",
            str(sample.active_connections),
        )

        return table

    def average_cpu(self) -> float | None:
        """
        Return the average CPU utilization.
        """
        with self._lock:
            if not self._history:
                return None

            return round(
                mean(sample.cpu_percent for sample in self._history),
                2,
            )

    def average_memory(self) -> float | None:
        """
        Return the average memory utilization.
        """
        with self._lock:
            if not self._history:
                return None

            return round(
                mean(sample.memory_percent for sample in self._history),
                2,
            )

    def average_disk(self) -> float | None:
        """
        Return the average disk utilization.
        """
        with self._lock:
            if not self._history:
                return None

            return round(
                mean(sample.disk_percent for sample in self._history),
                2,
            )

    def average_upload_bps(self) -> float | None:
        """
        Return the average upload throughput.
        """
        with self._lock:
            if not self._history:
                return None

            return round(
                mean(sample.upload_bps for sample in self._history),
                2,
            )

    def average_download_bps(self) -> float | None:
        """
        Return the average download throughput.
        """
        with self._lock:
            if not self._history:
                return None

            return round(
                mean(sample.download_bps for sample in self._history),
                2,
            )

    def max_cpu(self) -> float | None:
        """
        Return the maximum CPU utilization.
        """
        with self._lock:
            if not self._history:
                return None

            return max(sample.cpu_percent for sample in self._history)

    def max_memory(self) -> float | None:
        """
        Return the maximum memory utilization.
        """
        with self._lock:
            if not self._history:
                return None

            return max(sample.memory_percent for sample in self._history)

    def max_download_bps(self) -> float | None:
        """
        Return the highest observed download throughput.
        """
        with self._lock:
            if not self._history:
                return None

            return max(sample.download_bps for sample in self._history)

    def max_upload_bps(self) -> float | None:
        """
        Return the highest observed upload throughput.
        """
        with self._lock:
            if not self._history:
                return None

            return max(sample.upload_bps for sample in self._history)

    def min_cpu(self) -> float | None:
        """
        Return the minimum CPU utilization.
        """
        with self._lock:
            if not self._history:
                return None

            return min(sample.cpu_percent for sample in self._history)

    def min_memory(self) -> float | None:
        """
        Return the minimum memory utilization.
        """
        with self._lock:
            if not self._history:
                return None

            return min(sample.memory_percent for sample in self._history)

    def min_download_bps(self) -> float | None:
        """
        Return the lowest observed download throughput.
        """
        with self._lock:
            if not self._history:
                return None

            return min(sample.download_bps for sample in self._history)

    def min_upload_bps(self) -> float | None:
        """
        Return the lowest observed upload throughput.
        """
        with self._lock:
            if not self._history:
                return None

            return min(sample.upload_bps for sample in self._history)

    def packet_statistics(self) -> dict[str, int]:
        """
        Return packet counters from the latest sample.
        """
        sample = self.latest()

        if sample is None:
            return {
                "packets_sent": 0,
                "packets_received": 0,
            }

        return {
            "packets_sent": sample.packets_sent,
            "packets_received": sample.packets_received,
        }

    def connection_statistics(self) -> dict[str, int]:
        """
        Return connection statistics.
        """
        sample = self.latest()

        if sample is None:
            return {
                "active_connections": 0,
            }

        return {
            "active_connections": sample.active_connections,
        }

    def statistics(self) -> dict[str, float | int | None]:
        """
        Return aggregate monitoring statistics.
        """
        return {
            "samples": len(self._history),
            "average_cpu": self.average_cpu(),
            "average_memory": self.average_memory(),
            "average_disk": self.average_disk(),
            "average_upload_bps": self.average_upload_bps(),
            "average_download_bps": self.average_download_bps(),
            "max_cpu": self.max_cpu(),
            "max_memory": self.max_memory(),
            "max_upload_bps": self.max_upload_bps(),
            "max_download_bps": self.max_download_bps(),
        }

    def _publish(
        self,
        sample: MonitorSample,
    ) -> None:
        """
        Publish a monitoring sample to the event bus.
        """
        if self._event_bus is None:
            return

        self._event_bus.publish(
            "monitor.sample",
            sample,
        )

    def _check_thresholds(
        self,
        sample: MonitorSample,
    ) -> None:
        """
        Check all configured thresholds and publish alerts.
        """
        alerts: list[dict[str, object]] = []

        if sample.cpu_percent >= self.thresholds.cpu_percent:
            alerts.append(
                {
                    "metric": "cpu_percent",
                    "value": sample.cpu_percent,
                    "threshold": self.thresholds.cpu_percent,
                    "severity": "warning",
                }
            )

        if sample.memory_percent >= self.thresholds.memory_percent:
            alerts.append(
                {
                    "metric": "memory_percent",
                    "value": sample.memory_percent,
                    "threshold": self.thresholds.memory_percent,
                    "severity": "warning",
                }
            )

        if sample.disk_percent >= self.thresholds.disk_percent:
            alerts.append(
                {
                    "metric": "disk_percent",
                    "value": sample.disk_percent,
                    "threshold": self.thresholds.disk_percent,
                    "severity": "warning",
                }
            )

        if sample.upload_bps >= self.thresholds.upload_bps:
            alerts.append(
                {
                    "metric": "upload_bps",
                    "value": sample.upload_bps,
                    "threshold": self.thresholds.upload_bps,
                    "severity": "info",
                }
            )

        if sample.download_bps >= self.thresholds.download_bps:
            alerts.append(
                {
                    "metric": "download_bps",
                    "value": sample.download_bps,
                    "threshold": self.thresholds.download_bps,
                    "severity": "info",
                }
            )

        if self._event_bus is None:
            return

        for alert in alerts:
            self._event_bus.publish(
                "monitor.alert",
                alert,
            )

    def summary(self) -> dict[str, object]:
        """
        Return a concise summary of the latest monitoring state.
        """
        sample = self.latest()

        if sample is None:
            return {
                "available": False,
            }

        return {
            "available": True,
            "timestamp": sample.timestamp.isoformat(),
            "cpu_percent": sample.cpu_percent,
            "memory_percent": sample.memory_percent,
            "disk_percent": sample.disk_percent,
            "upload_bps": sample.upload_bps,
            "download_bps": sample.download_bps,
            "active_connections": sample.active_connections,
        }

    def export(self) -> dict[str, object]:
        """
        Export monitoring data in a serializable format.
        """
        with self._lock:
            history = [
                {
                    "timestamp": sample.timestamp.isoformat(),
                    "cpu_percent": sample.cpu_percent,
                    "memory_percent": sample.memory_percent,
                    "disk_percent": sample.disk_percent,
                    "bytes_sent": sample.bytes_sent,
                    "bytes_received": sample.bytes_received,
                    "upload_bps": sample.upload_bps,
                    "download_bps": sample.download_bps,
                    "packets_sent": sample.packets_sent,
                    "packets_received": sample.packets_received,
                    "active_connections": sample.active_connections,
                }
                for sample in self._history
            ]

        return {
            "summary": self.summary(),
            "statistics": self.statistics(),
            "history": history,
        }

    def history_table(self) -> Table:
        """
        Build a Rich table containing recent monitoring samples.
        """
        table = Table(title="Monitoring History")

        table.add_column("Time")
        table.add_column("CPU")
        table.add_column("Memory")
        table.add_column("Download")
        table.add_column("Upload")
        table.add_column("Connections")

        with self._lock:
            for sample in self._history:
                table.add_row(
                    sample.timestamp.strftime("%H:%M:%S"),
                    f"{sample.cpu_percent:.1f}%",
                    f"{sample.memory_percent:.1f}%",
                    f"{sample.download_bps / 1024:.2f} KB/s",
                    f"{sample.upload_bps / 1024:.2f} KB/s",
                    str(sample.active_connections),
                )

        return table

    def cpu_trend(self) -> str:
        """
        Determine the CPU utilization trend.
        """
        with self._lock:
            if len(self._history) < 2:
                return "Stable"

            first = self._history[0].cpu_percent
            last = self._history[-1].cpu_percent

        if last > first * 1.05:
            return "Increasing"

        if last < first * 0.95:
            return "Decreasing"

        return "Stable"

    def memory_trend(self) -> str:
        """
        Determine the memory utilization trend.
        """
        with self._lock:
            if len(self._history) < 2:
                return "Stable"

            first = self._history[0].memory_percent
            last = self._history[-1].memory_percent

        if last > first * 1.05:
            return "Increasing"

        if last < first * 0.95:
            return "Decreasing"

        return "Stable"

    def download_trend(self) -> str:
        """
        Determine the download throughput trend.
        """
        with self._lock:
            if len(self._history) < 2:
                return "Stable"

            first = self._history[0].download_bps
            last = self._history[-1].download_bps

        if last > first * 1.05:
            return "Increasing"

        if last < first * 0.95:
            return "Decreasing"

        return "Stable"

    def upload_trend(self) -> str:
        """
        Determine the upload throughput trend.
        """
        with self._lock:
            if len(self._history) < 2:
                return "Stable"

            first = self._history[0].upload_bps
            last = self._history[-1].upload_bps

        if last > first * 1.05:
            return "Increasing"

        if last < first * 0.95:
            return "Decreasing"

        return "Stable"

    def peak_sample(self) -> MonitorSample | None:
        """
        Return the sample with the highest combined utilization.
        """
        with self._lock:
            if not self._history:
                return None

            return max(
                self._history,
                key=lambda sample: (
                    sample.cpu_percent
                    + sample.memory_percent
                    + sample.download_bps
                    + sample.upload_bps
                ),
            )

    def samples_between(
        self,
        start: datetime,
        end: datetime,
    ) -> list[MonitorSample]:
        """
        Return samples collected within the specified time range.
        """
        with self._lock:
            return [sample for sample in self._history if start <= sample.timestamp <= end]

    def last_samples(
        self,
        count: int = 10,
    ) -> list[MonitorSample]:
        """
        Return the most recent monitoring samples.
        """
        with self._lock:
            return list(self._history)[-count:]

    def health_score(self) -> float:
        """
        Compute an overall system health score.
        """
        sample = self.latest()

        if sample is None:
            return 0.0

        score = 100.0

        score -= sample.cpu_percent * 0.25
        score -= sample.memory_percent * 0.20
        score -= sample.disk_percent * 0.10

        if sample.download_bps > self.thresholds.download_bps:
            score -= 10

        if sample.upload_bps > self.thresholds.upload_bps:
            score -= 10

        return round(max(score, 0.0), 2)

    def reset_counters(self) -> None:
        """
        Reset throughput baseline counters.
        """
        counters = psutil.net_io_counters()

        self._previous_sent = counters.bytes_sent
        self._previous_received = counters.bytes_recv
        self._previous_time = time.perf_counter()

    def reset(self) -> None:
        """
        Reset monitoring history and counters.
        """
        self.clear()
        self.reset_counters()

    def run_all(self) -> dict[str, object]:
        """
        Collect a fresh sample and return a complete monitoring report.
        """
        sample = self.collect()

        with self._lock:
            self._history.append(sample)

        self._publish(sample)
        self._check_thresholds(sample)

        return {
            "summary": self.summary(),
            "statistics": self.statistics(),
            "health_score": self.health_score(),
            "trends": {
                "cpu": self.cpu_trend(),
                "memory": self.memory_trend(),
                "download": self.download_trend(),
                "upload": self.upload_trend(),
            },
            "packets": self.packet_statistics(),
            "connections": self.connection_statistics(),
            "history": self.export()["history"],
        }

    def latest_sample(self) -> MonitorSample | None:
        """
        Alias for the latest collected sample.
        """
        return self.latest()

    def has_samples(self) -> bool:
        """
        Return True if monitoring history contains samples.
        """
        with self._lock:
            return bool(self._history)

    def uptime(self) -> float:
        """
        Return the system uptime in seconds.
        """
        return time.time() - psutil.boot_time()

    def boot_time(self) -> datetime:
        """
        Return the system boot time.
        """
        return datetime.fromtimestamp(psutil.boot_time())

    def __iter__(self):
        """
        Iterate over monitoring samples.
        """
        with self._lock:
            return iter(tuple(self._history))

    def __len__(self) -> int:
        """
        Return the number of collected samples.
        """
        with self._lock:
            return len(self._history)

    def __getitem__(self, index: int) -> MonitorSample:
        """
        Return a sample by index.
        """
        with self._lock:
            return list(self._history)[index]

    def __contains__(self, item: MonitorSample) -> bool:
        """
        Return True if the specified sample exists.
        """
        with self._lock:
            return item in self._history

    def __bool__(self) -> bool:
        """
        Truthiness reflects whether monitoring data exists.
        """
        return self.has_samples()

    def __repr__(self) -> str:
        latest = self.latest()

        if latest is None:
            return f"{self.__class__.__name__}" "(samples=0)"

        return (
            f"{self.__class__.__name__}("
            f"samples={len(self)}, "
            f"cpu={latest.cpu_percent:.1f}%, "
            f"memory={latest.memory_percent:.1f}%, "
            f"download={latest.download_bps:.2f} B/s, "
            f"upload={latest.upload_bps:.2f} B/s)"
        )
