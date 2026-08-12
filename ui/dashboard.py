"""
The live terminal dashboard.

Renders every metric the spec calls for, refreshing once a second.

How it stays responsive
-----------------------
The background watchers in :mod:`monitoring` do all the work on their own
threads. The render loop only *reads* their most recent values, so a slow
``netsh`` call or a stalled DNS lookup delays that one watcher rather
than freezing the display.

Anything not covered by a watcher -- the public IP, the LAN device list --
is refreshed on a much longer interval by a single background thread, so
the frame rate never depends on the network.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime
from typing import Any

from rich.console import Group, RenderableType
from rich.layout import Layout
from rich.live import Live

from config import config
from core.alert_manager import AlertManager, alert_manager
from core.logger import Logger
from monitoring import WatcherGroup, create_monitors, event_logger
from monitoring.bandwidth_monitor import BandwidthMonitor
from monitoring.event_logger import EventLogger
from ui.console import console
from ui.panels import Panels
from ui.panels import panels as default_panels
from ui.tables import Tables
from ui.tables import tables as default_tables

logger = Logger.get(__name__)

#: How often the slow, network-bound extras are refreshed, in seconds.
SLOW_REFRESH = 30.0

#: How often the LAN device list is refreshed, in seconds. A sweep takes
#: several seconds, so this is deliberately infrequent.
DEVICE_REFRESH = 300.0


class Dashboard:
    """
    A live, auto-refreshing view of the network.

    Args:
        refresh_per_second: Display refresh rate.
        monitors: Watcher group to read from. One is created if omitted.
        show_devices: Include the LAN device panel.
        show_speedtest: Include the speed-test panel.
    """

    def __init__(
        self,
        refresh_per_second: float | None = None,
        monitors: WatcherGroup | None = None,
        alerts: AlertManager | None = None,
        events: EventLogger | None = None,
        panels: Panels | None = None,
        tables: Tables | None = None,
        show_devices: bool | None = None,
        show_speedtest: bool | None = None,
    ) -> None:
        settings = config.settings.dashboard

        self.refresh_per_second = refresh_per_second or settings.refresh_per_second
        self.event_lines = settings.event_log_lines
        self.show_devices = settings.show_devices if show_devices is None else show_devices
        self.show_speedtest = settings.show_speedtest if show_speedtest is None else show_speedtest

        self._monitors = create_monitors() if monitors is None else monitors
        self._alerts = alert_manager if alerts is None else alerts
        self._events = event_logger if events is None else events
        self._panels = default_panels if panels is None else panels
        self._tables = default_tables if tables is None else tables

        self._owns_monitors = monitors is None

        # Slow, network-bound data, refreshed off the render thread.
        self._connection: dict[str, Any] = {}
        self._diagnostics: dict[str, Any] = {}
        self._devices: list[Any] = []
        self._speedtest: Any = None
        self._capabilities: list[Any] = []
        self._slow_lock = threading.Lock()

        self._stop = threading.Event()
        self._slow_thread: threading.Thread | None = None
        self._started_at = datetime.now()
        self._frames = 0

    # -- watcher access ----------------------------------------------------

    def _watcher(self, name: str) -> Any:
        """Return a watcher from the group by class name."""
        return next(
            (item for item in self._monitors if type(item).__name__ == name),
            None,
        )

    # -- slow refresh ------------------------------------------------------

    def _refresh_slow(self) -> None:
        """
        Refresh the network-bound extras.

        Every call is guarded: this runs on a background thread, and an
        exception here would silently kill the refresher and freeze the
        affected panels at their last values with no indication why.
        """
        from core.connection_manager import ConnectionManager
        from core.dns_manager import DNSManager
        from utils.permissions import capabilities

        connection: dict[str, Any] = {}
        diagnostics: dict[str, Any] = {}

        try:
            manager = ConnectionManager()
            current = manager.connection()

            connection = {
                "connected": current.connected,
                "adapter": current.adapter,
                "local_ipv4": current.local_ipv4,
                "gateway": current.gateway,
                "public_ip": current.public_ip,
                "isp": current.isp,
                "latency_ms": manager.latency(),
            }
        except Exception as exc:
            logger.debug("Dashboard connection refresh failed: %s", exc)

        try:
            gateway = self._watcher("GatewayWatcher")
            internet = self._watcher("InternetListener")

            dns = DNSManager().summary()

            diagnostics = {
                "internet": internet.available if internet else None,
                "gateway_reachable": gateway.reachable if gateway else None,
                "dns_working": dns.get("working"),
                "dns_ms": dns.get("average_ms"),
                "packet_loss": connection.get("packet_loss"),
            }
        except Exception as exc:
            logger.debug("Dashboard diagnostics refresh failed: %s", exc)

        try:
            caps = capabilities()
        except Exception:
            caps = []

        with self._slow_lock:
            if connection:
                self._connection = connection

            if diagnostics:
                self._diagnostics = diagnostics

            self._capabilities = caps

    def _refresh_devices(self) -> None:
        """Refresh the LAN device list."""
        if not self.show_devices:
            return

        try:
            from core.device_discovery import DeviceDiscovery

            found = DeviceDiscovery().discover()
        except Exception as exc:
            logger.debug("Dashboard device refresh failed: %s", exc)

            return

        with self._slow_lock:
            self._devices = found

    def _slow_loop(self) -> None:
        """Refresh the slow data on its own cadence until stopped."""
        next_devices = 0.0

        while not self._stop.is_set():
            self._refresh_slow()

            now = time.monotonic()

            if now >= next_devices:
                self._refresh_devices()
                next_devices = now + DEVICE_REFRESH

            self._stop.wait(SLOW_REFRESH)

    def run_speedtest(self) -> Any:
        """
        Run a speed test and show it on the dashboard.

        Blocking and slow, so this is triggered explicitly rather than
        on a schedule.
        """
        from services.speedtest_service import SpeedTestService

        try:
            result = SpeedTestService().run()
        except Exception as exc:
            logger.error("Dashboard speed test failed: %s", exc)

            return None

        with self._slow_lock:
            self._speedtest = result

        return result

    # -- rendering ---------------------------------------------------------

    #: Terminal width below which the third column is dropped. Three
    #: columns on an 80-column terminal leaves ~24 characters each,
    #: which wraps every label and bar onto two lines.
    WIDE_THRESHOLD = 120

    def _layout(self) -> tuple[Layout, int]:
        """
        Build the layout skeleton, adapted to the terminal width.

        Returns:
            The layout and the number of body columns it has, so the
            caller knows where to place panels.
        """
        layout = Layout()

        layout.split_column(
            Layout(name="header", size=3),
            Layout(name="body"),
            Layout(name="footer", size=3),
        )

        columns = 3 if console.width >= self.WIDE_THRESHOLD else 2

        if columns == 3:
            layout["body"].split_row(
                Layout(name="left", ratio=1),
                Layout(name="middle", ratio=1),
                Layout(name="right", ratio=1),
            )
        else:
            layout["body"].split_row(
                Layout(name="left", ratio=1),
                Layout(name="middle", ratio=1),
            )

        return layout, columns

    def render(self) -> RenderableType:
        """Build one frame."""
        self._frames += 1

        with self._slow_lock:
            connection = dict(self._connection)
            diagnostics = dict(self._diagnostics)
            devices = list(self._devices)
            speedtest = self._speedtest
            caps = list(self._capabilities)

        bandwidth: BandwidthMonitor | None = self._watcher("BandwidthMonitor")
        signal = self._watcher("SignalMonitor")

        monitor_sample = self._system_sample()

        layout, columns = self._layout()

        uptime = (datetime.now() - self._started_at).total_seconds()

        layout["header"].update(
            self._panels.header(f"{datetime.now():%Y-%m-%d %H:%M:%S}  ·  up {int(uptime)}s")
        )

        # This machine.
        left: list[RenderableType] = [
            self._panels.resources(monitor_sample),
            self._panels.throughput(
                bandwidth.value if bandwidth else None,
                bandwidth.history[-40:] if bandwidth else (),
                bandwidth.utilization() if bandwidth else None,
            ),
        ]

        # The connection.
        middle: list[RenderableType] = [
            self._panels.connection(connection),
            self._panels.wireless(self._wireless_summary()),
            self._panels.diagnostics(diagnostics),
        ]

        if self.show_speedtest:
            middle.append(self._panels.speedtest(speedtest))

        # What is happening.
        right: list[RenderableType] = [
            self._panels.alerts(self._alerts.active()),
            self._tables.events(self._events.events(self.event_lines)),
        ]

        if signal is not None and signal.history:
            right.append(self._panels.signal_history(signal.history[-60:], signal.trend()))

        if self.show_devices:
            right.append(self._tables.devices(devices[:8], compact=True))

        if caps:
            left.append(self._panels.capabilities(caps))

        # The body gets whatever the header and footer leave behind.
        # Panels are listed in priority order, so trimming to fit drops
        # the least important rather than letting Rich clip the bottom
        # of a panel mid-row.
        budget = max(6, console.height - 6)

        if columns == 3:
            layout["left"].update(Group(*self._fit(left, budget)))
            layout["middle"].update(Group(*self._fit(middle, budget)))
            layout["right"].update(Group(*self._fit(right, budget)))
        else:
            # Two columns: fold the status column in beneath the machine
            # panels rather than dropping it entirely.
            layout["left"].update(Group(*self._fit([*left, *right], budget)))
            layout["middle"].update(Group(*self._fit(middle, budget)))

        layout["footer"].update(
            self._panels.footer(
                f"Ctrl+C to exit  ·  {len(self._monitors)} monitors  ·  "
                f"{len(self._events)} events  ·  frame {self._frames}"
            )
        )

        return layout

    def _fit(self, renderables: list[RenderableType], budget: int) -> list[RenderableType]:
        """
        Return as many renderables as fit within ``budget`` rows.

        Measured with Rich's own measurement rather than estimated, so
        a wrapped ISP name or a multi-line permission message is
        accounted for accurately. Panels are kept in the order given,
        which is priority order, so what gets dropped is always the
        least important.
        """
        kept: list[RenderableType] = []
        used = 0

        for renderable in renderables:
            try:
                height = len(console.render_lines(renderable, console.options, pad=False))
            except Exception:
                # Measurement is best-effort; a panel that cannot be
                # measured is shown rather than silently discarded.
                height = 3

            if used + height > budget and kept:
                break

            kept.append(renderable)
            used += height

        return kept

    def _system_sample(self) -> Any:
        """
        Take a CPU, memory and disk reading for this frame.

        Read directly rather than from a watcher: psutil's system
        counters are cheap and local, and a dedicated watcher thread for
        them would add no value.
        """
        try:
            import psutil

            from models.monitor import MonitorSample

            return MonitorSample(
                timestamp=datetime.now(),
                cpu_percent=psutil.cpu_percent(),
                memory_percent=psutil.virtual_memory().percent,
                disk_percent=psutil.disk_usage("/").percent,
                bytes_sent=0,
                bytes_received=0,
                upload_bps=0.0,
                download_bps=0.0,
                packets_sent=0,
                packets_received=0,
                active_connections=len(psutil.net_connections(kind="inet")),
            )
        except Exception as exc:
            logger.debug("Could not sample system resources: %s", exc)

            return None

    def _wireless_summary(self) -> dict[str, Any]:
        """Build the wireless panel's data from the signal watcher."""
        watcher = self._watcher("SignalMonitor")

        if watcher is None:
            return {"connected": False, "status_message": "Wireless monitoring is disabled"}

        sample = watcher.value

        if sample is None or not sample.ssid:
            message = ""

            wifi = getattr(watcher, "_wifi", None)

            if wifi is not None:
                try:
                    message = wifi.status_message()
                except Exception:
                    message = ""

            return {
                "connected": False,
                "status_message": message or "Not connected to a wireless network",
            }

        return {
            "connected": True,
            "ssid": sample.ssid,
            "signal_percent": sample.quality,
            "rssi_dbm": sample.rssi,
            "band": sample.band,
            "channel": sample.channel,
            "radio_type": sample.radio_type,
            "authentication": "",
            "status_message": "",
        }

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        """Start the watchers, the event logger and the slow refresher."""
        self._events.start()

        if self._owns_monitors:
            self._monitors.start()

        self._stop.clear()

        # Populate the slow panels once before the first frame, so the
        # dashboard does not open showing empty boxes for 30 seconds.
        self._refresh_slow()

        self._slow_thread = threading.Thread(
            target=self._slow_loop,
            daemon=True,
            name="DashboardRefresh",
        )
        self._slow_thread.start()

    def stop(self) -> None:
        """Stop everything this dashboard started."""
        self._stop.set()

        if self._slow_thread is not None:
            self._slow_thread.join(timeout=3.0)

        if self._owns_monitors:
            self._monitors.stop()

        self._events.stop()

    def run(self, duration: float | None = None) -> None:
        """
        Run the dashboard until interrupted.

        Args:
            duration: Stop after this many seconds. ``None`` runs until
                Ctrl+C, which is the interactive case.
        """
        self.start()

        deadline = None if duration is None else time.monotonic() + duration

        try:
            with Live(
                self.render(),
                console=console,
                refresh_per_second=self.refresh_per_second,
                screen=True,
                transient=False,
            ) as live:
                while not self._stop.is_set():
                    if deadline is not None and time.monotonic() >= deadline:
                        break

                    time.sleep(1.0 / max(self.refresh_per_second, 0.1))

                    live.update(self.render())
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def snapshot(self) -> None:
        """
        Print a single frame and return.

        Used by ``--once`` and for capturing the dashboard into a file,
        where a live-updating region would be meaningless.
        """
        self.start()

        try:
            # Give the fast watchers one interval to produce a reading,
            # otherwise the first frame is mostly empty.
            time.sleep(1.5)
            console.print(self.render())
        finally:
            self.stop()


def run_dashboard(duration: float | None = None) -> None:
    """Build and run a dashboard with the configured defaults."""
    Dashboard().run(duration)
