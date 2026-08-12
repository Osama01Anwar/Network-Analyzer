"""
Rich table builders.

One builder per domain object, so the adapter table looks the same
whether it is rendered by the dashboard, the CLI or an interactive menu.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from rich import box
from rich.table import Table

from models.adapter import Adapter
from models.device import NetworkDevice
from models.wifi_network import WiFiNetwork
from ui.formatter import Formatter
from ui.formatter import formatter as default_formatter


def _table(title: str = "", compact: bool = False, **kwargs: Any) -> Table:
    """Build a table with the house style."""
    return Table(
        title=title or None,
        box=box.SIMPLE_HEAD if compact else box.ROUNDED,
        border_style="border",
        header_style="heading",
        title_style="heading",
        expand=kwargs.pop("expand", False),
        padding=(0, 1),
        **kwargs,
    )


class Tables:
    """Builds Rich tables for the application's domain objects."""

    def __init__(self, formatter: Formatter | None = None) -> None:
        self.formatter = default_formatter if formatter is None else formatter

    # -- adapters ----------------------------------------------------------

    def adapters(self, adapters: Sequence[Adapter], compact: bool = False) -> Table:
        """Build a table of network adapters."""
        fmt = self.formatter
        table = _table("Network Adapters", compact)

        table.add_column("Adapter", overflow="ellipsis", max_width=26)
        table.add_column("Type")
        table.add_column("Status")
        table.add_column("IPv4")

        if not compact:
            table.add_column("Gateway")
            table.add_column("MAC")
            table.add_column("Speed", justify="right")

        if not adapters:
            table.add_row(fmt.unknown(), "", "", "")

            return table

        for adapter in adapters:
            row = [
                adapter.name,
                adapter.adapter_type,
                fmt.boolean(adapter.is_connected(), "Up", "Down"),
                ", ".join(adapter.ipv4) or fmt.unknown(),
            ]

            if not compact:
                row += [
                    adapter.gateway or fmt.unknown(),
                    adapter.mac_address or fmt.unknown(),
                    fmt.speed(adapter.speed_mbps),
                ]

            table.add_row(*row)

        return table

    # -- wireless ----------------------------------------------------------

    def networks(self, networks: Sequence[WiFiNetwork], limit: int = 0) -> Table:
        """Build a table of visible wireless networks."""
        fmt = self.formatter
        table = _table("Wireless Networks")

        table.add_column("", width=1)
        table.add_column("SSID", overflow="ellipsis", max_width=24)
        table.add_column("Band")
        table.add_column("Ch", justify="right")
        table.add_column("Signal", justify="right")
        table.add_column("Security")

        shown = networks[:limit] if limit else networks

        for network in shown:
            marker = "*" if network.connected else ("+" if network.saved else "")

            table.add_row(
                marker,
                network.ssid or "[muted]<hidden>[/muted]",
                network.band,
                str(network.channel or "-"),
                fmt.signal(network.quality),
                network.auth or ("Open" if not network.is_secure else "-"),
            )

        if not shown:
            table.add_row("", fmt.unknown(), "", "", "", "")

        return table

    def profiles(self, profiles: Sequence[Any]) -> Table:
        """Build a table of saved wireless profiles."""
        table = _table("Saved Wi-Fi Profiles")

        table.add_column("Profile", overflow="ellipsis", max_width=32)
        table.add_column("Authentication")
        table.add_column("Encryption")
        table.add_column("Auto")

        for profile in profiles:
            table.add_row(
                profile.name,
                profile.authentication or "-",
                profile.encryption or "-",
                self.formatter.boolean(profile.auto_connect),
            )

        return table

    # -- devices -----------------------------------------------------------

    def devices(self, devices: Sequence[NetworkDevice], compact: bool = False) -> Table:
        """Build a table of discovered LAN devices."""
        fmt = self.formatter
        table = _table("Network Devices", compact)

        table.add_column("IP", no_wrap=True)
        table.add_column("Hostname", overflow="ellipsis", max_width=22)

        if not compact:
            table.add_column("MAC", no_wrap=True)
            table.add_column("Vendor", overflow="ellipsis", max_width=18)
            table.add_column("OS", overflow="ellipsis", max_width=16)

        table.add_column("Latency", justify="right")

        if not devices:
            table.add_row(fmt.unknown(), "", *([""] * (3 if not compact else 0)))

            return table

        for device in devices:
            marker = " [accent](gw)[/accent]" if device.is_gateway else ""

            row = [f"{device.ip}{marker}", device.hostname or fmt.unknown()]

            if not compact:
                row += [
                    device.mac or fmt.unknown(),
                    device.vendor or fmt.unknown(),
                    device.os,
                ]

            row.append(fmt.latency(device.response_time))

            table.add_row(*row)

        return table

    # -- alerts and events -------------------------------------------------

    def alerts(self, alerts: Sequence[Any], limit: int = 10) -> Table:
        """Build a table of alerts."""
        fmt = self.formatter
        table = _table("Alerts", compact=True)

        table.add_column("Severity")
        table.add_column("Alert", overflow="ellipsis", max_width=30)
        table.add_column("Detail", overflow="ellipsis")
        table.add_column("Since", justify="right")

        shown = list(alerts)[:limit]

        if not shown:
            table.add_row("[good]None[/good]", "No active alerts", "", "")

            return table

        for alert in shown:
            table.add_row(
                fmt.severity(alert.severity),
                alert.title,
                alert.message,
                fmt.duration(alert.duration_seconds),
            )

        return table

    def events(self, events: Sequence[Any], limit: int = 12) -> Table:
        """Build a table of recent events."""
        fmt = self.formatter
        table = _table("Recent Events", compact=True)

        table.add_column("Time", no_wrap=True)
        table.add_column("Source", overflow="ellipsis", max_width=18)
        table.add_column("Event", overflow="ellipsis")

        shown = list(events)[:limit]

        if not shown:
            table.add_row(fmt.unknown(), "", "[muted]no events recorded[/muted]")

            return table

        for event in shown:
            table.add_row(
                fmt.timestamp(event.timestamp),
                event.source,
                fmt.text(event.message, fmt.theme.severity(event.severity)),
            )

        return table

    # -- diagnostics -------------------------------------------------------

    def ports(self, ports: dict[int, str], title: str = "Open Ports") -> Table:
        """Build a table of open ports and their services."""
        table = _table(title, compact=True)

        table.add_column("Port", justify="right")
        table.add_column("Service")

        for port, service in sorted(ports.items()):
            table.add_row(str(port), service)

        if not ports:
            table.add_row(self.formatter.unknown(), "[muted]none found[/muted]")

        return table

    def key_values(self, data: dict[str, Any], title: str = "") -> Table:
        """
        Build a two-column table from a mapping.

        Used for summaries where the keys vary at runtime, so no
        purpose-built builder can exist.
        """
        table = _table(title, compact=True, show_header=False)

        table.add_column("Field", style="label", no_wrap=True)
        table.add_column("Value")

        for key, value in data.items():
            table.add_row(key, self.formatter.text(value))

        return table

    def hops(self, hops: Sequence[Any]) -> Table:
        """Build a table of traceroute hops."""
        fmt = self.formatter
        table = _table("Route", compact=True)

        table.add_column("#", justify="right")
        table.add_column("Address", no_wrap=True)
        table.add_column("Hostname", overflow="ellipsis", max_width=32)
        table.add_column("Latency", justify="right")

        for hop in hops:
            table.add_row(
                str(hop.hop),
                hop.address or "[muted]*[/muted]",
                hop.hostname or "",
                fmt.latency(hop.latency),
            )

        return table

    def watchers(self, statistics: Sequence[dict[str, Any]]) -> Table:
        """Build a table showing the health of the background watchers."""
        fmt = self.formatter
        table = _table("Monitors", compact=True)

        table.add_column("Monitor", overflow="ellipsis", max_width=20)
        table.add_column("State")
        table.add_column("Polls", justify="right")
        table.add_column("Changes", justify="right")
        table.add_column("Failures", justify="right")

        for stats in statistics:
            table.add_row(
                stats["name"],
                fmt.boolean(stats["healthy"], "OK", "Failing"),
                str(stats["polls"]),
                str(stats["changes"]),
                str(stats["failures"]),
            )

        return table


#: Shared table builder.
tables = Tables()
