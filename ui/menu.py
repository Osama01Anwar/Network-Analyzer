"""
Interactive menu.

The alternative front end to the CLI subcommands, for exploring the
application without memorising flags. Every entry calls the same managers
the CLI does.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from rich.prompt import Confirm, IntPrompt, Prompt

from core.logger import Logger
from ui.console import console, print_error, print_info, print_success, rule
from ui.progress import run_with_progress, spinner
from ui.tables import tables
from utils.exceptions import NetworkAnalyzerError

logger = Logger.get(__name__)


@dataclass(slots=True)
class MenuItem:
    """One selectable menu entry."""

    key: str
    label: str
    action: Callable[[], Any]
    description: str = ""


@dataclass(slots=True)
class Menu:
    """
    A numbered menu of actions.

    Args:
        title: Heading shown above the entries.
        items: The selectable entries.
    """

    title: str = "Menu"
    items: list[MenuItem] = field(default_factory=list)

    def add(
        self,
        label: str,
        action: Callable[[], Any],
        description: str = "",
    ) -> MenuItem:
        """Append an entry, numbering it automatically."""
        item = MenuItem(
            key=str(len(self.items) + 1),
            label=label,
            action=action,
            description=description,
        )

        self.items.append(item)

        return item

    def render(self) -> None:
        """Print the menu."""
        rule(self.title)

        for item in self.items:
            detail = f"  [muted]{item.description}[/muted]" if item.description else ""
            console.print(f"  [accent]{item.key:>2}[/accent]  {item.label}{detail}")

        console.print("  [accent] 0[/accent]  Exit")

    def run(self) -> None:
        """
        Show the menu and act on selections until the user exits.

        A failing action is reported and the menu continues: an
        interactive session should not end because one scan failed.
        """
        while True:
            self.render()

            try:
                choice = Prompt.ask("\nSelect", default="0").strip()
            except (EOFError, KeyboardInterrupt):
                console.print()

                return

            if choice in {"0", "q", "quit", "exit"}:
                return

            item = next((entry for entry in self.items if entry.key == choice), None)

            if item is None:
                print_error(f"{choice!r} is not one of the options")

                continue

            console.print()

            try:
                item.action()
            except NetworkAnalyzerError as exc:
                print_error(str(exc))
            except KeyboardInterrupt:
                console.print("\n[muted]cancelled[/muted]")
            except Exception as exc:
                logger.exception("Menu action %r failed", item.label)
                print_error(f"{item.label} failed: {exc}")

            console.print()


def build_main_menu() -> Menu:
    """Build the application's main menu."""
    menu = Menu(title="Network Analyzer")

    menu.add("Adapters", _show_adapters, "list every network interface")
    menu.add("Connection", _show_connection, "current connection and public IP")
    menu.add("Wi-Fi", _show_wifi, "signal, networks and saved profiles")
    menu.add("Scan LAN", _scan_devices, "discover devices on this network")
    menu.add("Diagnostics", _run_diagnostics, "gateway, DNS and latency")
    menu.add("Speed test", _run_speedtest, "measure throughput and jitter")
    menu.add("Dashboard", _run_dashboard, "live monitoring view")
    menu.add("Export report", _export_report, "write a report to exports/")

    return menu


# -- menu actions ---------------------------------------------------------


def _show_adapters() -> None:
    """Print the adapter inventory."""
    from core.adapter_manager import AdapterManager

    adapters = run_with_progress(
        lambda: AdapterManager().adapters(),
        "Reading adapters",
    )

    console.print(tables.adapters(adapters))


def _show_connection() -> None:
    """Print the current connection summary."""
    from core.connection_manager import ConnectionManager

    manager = ConnectionManager()
    connection = run_with_progress(manager.connection, "Checking connection")

    console.print(
        tables.key_values(
            {
                "Status": "Online" if connection.connected else "Offline",
                "Adapter": connection.adapter,
                "Local IPv4": connection.local_ipv4,
                "Gateway": connection.gateway or "-",
                "DNS": ", ".join(connection.dns_servers) or "-",
                "Public IP": connection.public_ip or "-",
                "ISP": connection.isp or "-",
                "Location": connection.location or "-",
                "Health score": manager.health_score(),
            },
            title="Connection",
        )
    )


def _show_wifi() -> None:
    """Print wireless status, visible networks and saved profiles."""
    from core.wifi_manager import WiFiManager

    wifi = WiFiManager()

    message = wifi.status_message()

    if message:
        print_error("Wireless data is unavailable", message)

    summary = wifi.summary()

    console.print(
        tables.key_values(
            {
                "Connected": summary["connected"],
                "SSID": summary["ssid"] or "-",
                "Signal": f"{summary['signal_percent']}%" if summary["signal_percent"] else "-",
                "Band": summary["band"] or "-",
                "Channel": summary["channel"] or "-",
                "Saved profiles": summary["saved_profiles"],
            },
            title="Wireless",
        )
    )

    with spinner("Scanning for networks"):
        networks = wifi.scan()

    if networks:
        console.print(tables.networks(networks, limit=20))

    profiles = wifi.profiles()

    if profiles:
        console.print(tables.profiles(profiles[:20]))


def _scan_devices() -> None:
    """Discover and print LAN devices."""
    from core.device_discovery import DeviceDiscovery

    discovery = DeviceDiscovery()
    network = discovery.local_network()

    if not network:
        print_error("No local network could be determined")

        return

    deep = Confirm.ask(f"Also probe TCP ports on {network}?", default=False)

    with spinner(f"Scanning {network}"):
        devices = discovery.discover(deep=deep)

    console.print(tables.devices(devices))
    print_success(f"Found {len(devices)} device(s) on {network}")


def _run_diagnostics() -> None:
    """Run and print connectivity diagnostics."""
    from core.dns_manager import DNSManager
    from core.gateway_manager import GatewayManager
    from core.ping_manager import PingManager

    with spinner("Running diagnostics"):
        gateway = GatewayManager().test()
        ping = PingManager().summary()
        dns = DNSManager().summary()

    console.print(
        tables.key_values(
            {
                "Gateway": gateway.address if gateway else "-",
                "Gateway reachable": gateway.reachable if gateway else False,
                "Gateway latency": f"{gateway.latency_ms} ms" if gateway else "-",
                "Internet reachable": ping["reachable"],
                "Average latency": f"{ping.get('average_ms')} ms",
                "Packet loss": f"{ping.get('packet_loss_percent')}%",
                "DNS working": dns["working"],
                "DNS latency": f"{dns.get('average_ms')} ms",
                "DNS servers": ", ".join(dns["servers"][:3]),
            },
            title="Diagnostics",
        )
    )


def _run_speedtest() -> None:
    """Run a speed test and print the result."""
    from services.speedtest_service import SpeedTestService

    print_info("This takes about 30 seconds.")

    with spinner("Measuring throughput"):
        result = SpeedTestService().run()

    console.print(
        tables.key_values(
            {
                "Download": f"{result.download_mbps:.2f} Mbps",
                "Upload": f"{result.upload_mbps:.2f} Mbps",
                "Ping": f"{result.ping_ms:.1f} ms",
                "Jitter": f"{result.jitter_ms} ms" if result.jitter_ms else "-",
                "Packet loss": (
                    f"{result.packet_loss_percent}%"
                    if result.packet_loss_percent is not None
                    else "-"
                ),
                "Server": f"{result.sponsor} ({result.server_name})",
                "ISP": result.isp,
            },
            title="Speed Test",
        )
    )


def _run_dashboard() -> None:
    """Launch the live dashboard."""
    from ui.dashboard import Dashboard

    seconds = IntPrompt.ask("Run for how many seconds? (0 = until Ctrl+C)", default=0)

    Dashboard().run(duration=seconds or None)


def _export_report() -> None:
    """Build a report and export it."""
    from core.export_manager import ExportManager
    from core.report_manager import ReportManager

    formats = ExportManager.formats()

    console.print(f"[muted]Available formats: {', '.join(formats)}[/muted]")

    chosen = Prompt.ask("Formats (comma separated)", default="html,json")
    wanted = [item.strip() for item in chosen.split(",") if item.strip()]

    full = Confirm.ask("Include a LAN scan? (slower)", default=False)

    with spinner("Building report"):
        written = ReportManager().generate(formats=wanted, full=full, include_devices=full)

    for name, path in written.items():
        print_success(f"{name}: {path}")
