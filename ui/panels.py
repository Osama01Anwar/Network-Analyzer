"""
Rich panel builders for the dashboard.

Each function turns one manager's summary into a bordered panel. They
take plain data rather than manager objects, so the dashboard can gather
everything once per frame and the panels stay trivially testable.
"""

from __future__ import annotations

from typing import Any, Sequence

from rich.align import Align
from rich.console import Group, RenderableType
from rich.panel import Panel
from rich.text import Text

from ui.charts import dual_sparkline, sparkline
from ui.formatter import Formatter
from ui.formatter import formatter as default_formatter
from utils.constants import APP_NAME, APP_VERSION


def _panel(content: RenderableType, title: str, style: str = "border") -> Panel:
    """Wrap content in a titled panel with the house style."""
    return Panel(
        content,
        title=f"[heading]{title}[/heading]",
        border_style=style,
        padding=(0, 1),
    )


def _rows(pairs: Sequence[tuple[str, str]]) -> Text:
    """
    Render label/value pairs as aligned text.

    Rendered as a single :class:`~rich.text.Text` rather than a table:
    panels are narrow and a table's own padding wastes columns that the
    values need.
    """
    if not pairs:
        return Text("")

    width = max(len(label) for label, _ in pairs)

    body = Text()

    for index, (label, value) in enumerate(pairs):
        if index:
            body.append("\n")

        body.append_text(Text.from_markup(f"[label]{label:<{width}}[/label]  {value}"))

    return body


class Panels:
    """Builds the dashboard's panels."""

    def __init__(self, formatter: Formatter | None = None) -> None:
        self.formatter = default_formatter if formatter is None else formatter

    # -- header and footer -------------------------------------------------

    def header(self, subtitle: str = "") -> Panel:
        """Build the dashboard header."""
        title = Text.from_markup(f"[heading]{APP_NAME}[/heading] [muted]v{APP_VERSION}[/muted]")

        if subtitle:
            title.append_text(Text.from_markup(f"  [muted]{subtitle}[/muted]"))

        return Panel(Align.center(title), border_style="border", padding=(0, 1))

    def footer(self, message: str) -> Panel:
        """Build the dashboard footer, used for hints and status."""
        return Panel(
            Text.from_markup(f"[muted]{message}[/muted]"),
            border_style="border",
            padding=(0, 1),
        )

    # -- system ------------------------------------------------------------

    def resources(self, sample: Any) -> Panel:
        """Build the CPU, memory and disk panel."""
        fmt = self.formatter

        if sample is None:
            return _panel(Text.from_markup("[muted]no data[/muted]"), "Resources")

        pairs = [
            ("CPU", fmt.metric(sample.cpu_percent)),
            ("Memory", fmt.metric(sample.memory_percent)),
            ("Disk", fmt.metric(sample.disk_percent)),
            ("Sockets", str(sample.active_connections)),
        ]

        return _panel(_rows(pairs), "Resources")

    def throughput(
        self,
        sample: Any,
        history: Sequence[Any] = (),
        utilization: float | None = None,
    ) -> Panel:
        """Build the bandwidth panel, with sparklines when history exists."""
        fmt = self.formatter

        if sample is None:
            return _panel(Text.from_markup("[muted]no data[/muted]"), "Throughput")

        pairs = [
            ("Download", fmt.rate(sample.download_bps)),
            ("Upload", fmt.rate(sample.upload_bps)),
        ]

        if utilization is not None:
            pairs.append(("Link use", fmt.metric(utilization)))

        body: list[RenderableType] = [_rows(pairs)]

        if len(history) >= 2:
            body.append(
                Text.from_markup(
                    dual_sparkline(
                        [s.upload_bps for s in history],
                        [s.download_bps for s in history],
                        width=28,
                    )
                )
            )

        return _panel(Group(*body), "Throughput")

    # -- network -----------------------------------------------------------

    def connection(self, summary: dict[str, Any]) -> Panel:
        """Build the connection panel."""
        fmt = self.formatter

        pairs = [
            ("Status", fmt.status(summary.get("connected"))),
            ("Adapter", fmt.text(summary.get("adapter"))),
            ("Local IP", fmt.text(summary.get("local_ipv4"))),
            ("Gateway", fmt.text(summary.get("gateway"))),
            ("Public IP", fmt.text(summary.get("public_ip"))),
            ("ISP", fmt.truncate(str(summary.get("isp") or "-"), 28)),
            ("Latency", fmt.latency(summary.get("latency_ms"))),
        ]

        return _panel(_rows(pairs), "Connection")

    def wireless(self, summary: dict[str, Any]) -> Panel:
        """
        Build the wireless panel.

        When Wi-Fi is unavailable the panel shows the reason rather than
        a column of dashes, since the reason is usually actionable.
        """
        fmt = self.formatter

        message = summary.get("status_message")

        if message and not summary.get("connected"):
            return _panel(
                Text.from_markup(f"[warn]{fmt.truncate(str(message), 220)}[/warn]"),
                "Wireless",
                style="warn",
            )

        pairs = [
            ("SSID", fmt.text(summary.get("ssid"))),
            ("Signal", fmt.signal(summary.get("signal_percent"), summary.get("rssi_dbm"))),
            ("Band", fmt.text(summary.get("band"))),
            ("Channel", fmt.text(summary.get("channel"))),
            ("Mode", fmt.text(summary.get("radio_type"))),
            ("Security", fmt.text(summary.get("authentication"))),
        ]

        return _panel(_rows(pairs), "Wireless")

    def diagnostics(self, summary: dict[str, Any]) -> Panel:
        """Build the diagnostics panel."""
        fmt = self.formatter

        pairs = [
            ("Internet", fmt.status(summary.get("internet"))),
            ("Gateway", fmt.status(summary.get("gateway_reachable"), "Reachable", "Down")),
            ("DNS", fmt.status(summary.get("dns_working"), "Working", "Failing")),
            ("DNS time", fmt.latency(summary.get("dns_ms"))),
            ("Packet loss", fmt.loss(summary.get("packet_loss"))),
        ]

        return _panel(_rows(pairs), "Diagnostics")

    def speedtest(self, result: Any) -> Panel:
        """Build the speed-test panel."""
        fmt = self.formatter

        if result is None:
            return _panel(
                Text.from_markup("[muted]no speed test run[/muted]"),
                "Speed Test",
            )

        pairs = [
            ("Download", f"{result.download_mbps:.2f} Mbps"),
            ("Upload", f"{result.upload_mbps:.2f} Mbps"),
            ("Ping", fmt.latency(result.ping_ms)),
            ("Jitter", fmt.latency(result.jitter_ms)),
            ("Loss", fmt.loss(result.packet_loss_percent)),
            ("Server", fmt.truncate(result.sponsor or result.server_name or "-", 26)),
        ]

        return _panel(_rows(pairs), "Speed Test")

    def signal_history(self, samples: Sequence[Any], trend: str = "") -> Panel:
        """Build a panel showing wireless signal over time."""
        fmt = self.formatter

        connected = [s for s in samples if getattr(s, "ssid", "")]

        if len(connected) < 2:
            return _panel(
                Text.from_markup("[muted]collecting samples…[/muted]"),
                "Signal History",
            )

        chart = sparkline([s.quality for s in connected], width=30, minimum=0, maximum=100)

        body = Group(
            Text.from_markup(f"[info]{chart}[/info]"),
            _rows(
                [
                    ("Now", fmt.percent(connected[-1].quality, higher_is_worse=False)),
                    ("Trend", fmt.trend(trend) if trend else fmt.unknown()),
                ]
            ),
        )

        return _panel(body, "Signal History")

    # -- status ------------------------------------------------------------

    def alerts(self, alerts: Sequence[Any], limit: int = 6) -> Panel:
        """Build the active-alerts panel, bordered by worst severity."""
        fmt = self.formatter

        if not alerts:
            return _panel(
                Text.from_markup("[good]No active alerts[/good]"),
                "Alerts",
                style="good",
            )

        body = Text()

        for index, alert in enumerate(list(alerts)[:limit]):
            if index:
                body.append("\n")

            body.append_text(
                Text.from_markup(
                    f"{fmt.severity(alert.severity)} "
                    f"[heading]{alert.title}[/heading] "
                    f"[muted]{fmt.truncate(alert.message, 44)}[/muted]"
                )
            )

        worst = max(alerts, key=lambda item: item.rank)
        border = fmt.theme.severity(worst.severity).replace("bold ", "")

        return _panel(body, f"Alerts ({len(alerts)})", style=border)

    def capabilities(self, items: Sequence[Any]) -> Panel:
        """Build a panel listing privilege-gated feature availability."""
        fmt = self.formatter

        pairs = [
            (
                item.name,
                fmt.boolean(item.available, "Available", "Unavailable"),
            )
            for item in items
        ]

        return _panel(_rows(pairs), "Capabilities")

    def summary(self, data: dict[str, Any], title: str = "Summary") -> Panel:
        """Build a generic panel from a mapping."""
        pairs = [(key, self.formatter.text(value)) for key, value in data.items()]

        return _panel(_rows(pairs), title)


#: Shared panel builder.
panels = Panels()
