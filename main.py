"""
Windows Network Analyzer -- command-line entry point.

Run without arguments for the interactive menu, or with a subcommand for
scripted use::

    python main.py adapters
    python main.py wifi --scan
    python main.py scan --network 192.168.0.0/24
    python main.py diagnose --host 8.8.8.8
    python main.py monitor --duration 60
    python main.py report --format html,pdf

Every subcommand returns 0 on success and 1 on failure, so it can be used
from a script or a scheduled task.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any

from config import ConfigurationError, config
from core.logger import Logger
from ui.console import console, print_error, print_info, print_success
from ui.tables import tables
from utils.constants import APP_DESCRIPTION, APP_NAME, APP_VERSION
from utils.exceptions import NetworkAnalyzerError

logger = Logger.get(__name__)

EXIT_OK = 0
EXIT_FAILURE = 1


# --------------------------------------------------------------------------
# Subcommands
# --------------------------------------------------------------------------


def cmd_adapters(args: argparse.Namespace) -> int:
    """List network adapters."""
    from core.adapter_manager import AdapterManager

    manager = AdapterManager()

    adapters = manager.adapters()

    if args.connected:
        adapters = [adapter for adapter in adapters if adapter.is_connected()]

    if args.physical:
        adapters = [
            adapter
            for adapter in adapters
            if not (adapter.is_loopback or adapter.is_virtual or adapter.is_vpn)
        ]

    console.print(tables.adapters(adapters))

    active = manager.active_adapter()

    if active is not None:
        print_info(f"Active adapter: {active.name}")

    return EXIT_OK


def cmd_connection(args: argparse.Namespace) -> int:
    """Show the current connection."""
    from core.connection_manager import ConnectionManager

    manager = ConnectionManager()
    connection = manager.connection()

    console.print(
        tables.key_values(
            {
                "Status": "Online" if connection.connected else "Offline",
                "Adapter": connection.adapter,
                "Type": connection.interface_type,
                "Local IPv4": connection.local_ipv4,
                "Local IPv6": connection.local_ipv6 or "-",
                "Gateway": connection.gateway or "-",
                "DNS": ", ".join(connection.dns_servers) or "-",
                "MAC": connection.mac_address,
                "Public IP": connection.public_ip or "-",
                "ISP": connection.isp or "-",
                "Location": connection.location or "-",
                "Latency": f"{manager.latency()} ms",
                "Health score": manager.health_score(),
                "Quality": manager.connection_quality(),
            },
            title="Connection",
        )
    )

    return EXIT_OK if connection.connected else EXIT_FAILURE


def cmd_wifi(args: argparse.Namespace) -> int:
    """Show wireless status, or scan, or manage profiles."""
    from core.wifi_manager import WiFiManager

    wifi = WiFiManager()

    # Saved profiles are read with `netsh wlan show profiles`, which does
    # not require Location Services. Warning about it here would send the
    # user to fix a setting that is not blocking anything.
    if args.profiles:
        profiles = wifi.profiles()

        console.print(tables.profiles(profiles))
        print_info(f"{len(profiles)} saved profile(s)")

        return EXIT_OK

    message = wifi.status_message()

    if message:
        print_error("Wireless data is unavailable", message)

    if args.scan:
        networks = wifi.scan()

        console.print(tables.networks(networks))

        if networks:
            congested = wifi.congested_channels()

            print_info(f"{len(networks)} access point(s) visible")

            if congested:
                busy = ", ".join(f"ch {ch} ({n})" for ch, n in congested.items())
                print_info(f"Congested channels: {busy}")

        return EXIT_OK if networks else EXIT_FAILURE

    summary = wifi.summary()

    console.print(
        tables.key_values(
            {
                "Available": summary["available"],
                "Connected": summary["connected"],
                "SSID": summary["ssid"] or "-",
                "BSSID": summary["bssid"] or "-",
                "Signal": f"{summary['signal_percent']}%" if summary["signal_percent"] else "-",
                "RSSI": f"{summary['rssi_dbm']} dBm" if summary["rssi_dbm"] else "-",
                "Rating": summary["rating"],
                "Band": summary["band"] or "-",
                "Channel": summary["channel"] or "-",
                "Mode": summary["radio_type"] or "-",
                "Security": summary["authentication"] or "-",
                "Saved profiles": summary["saved_profiles"],
            },
            title="Wireless",
        )
    )

    return EXIT_OK if summary["available"] else EXIT_FAILURE


def cmd_scan(args: argparse.Namespace) -> int:
    """Discover devices on the local network."""
    from core.device_discovery import DeviceDiscovery
    from ui.progress import spinner

    discovery = DeviceDiscovery()
    network = args.network or discovery.local_network()

    if not network:
        print_error(
            "No target network could be determined",
            "Pass one explicitly, e.g. --network 192.168.0.0/24",
        )

        return EXIT_FAILURE

    print_info(f"Scanning {network} using {', '.join(discovery.best_methods())}")

    with spinner(f"Scanning {network}"):
        devices = discovery.discover(network, deep=args.deep)

    console.print(tables.devices(devices))

    if args.ports and devices:
        for device in devices:
            with spinner(f"Scanning ports on {device.ip}"):
                discovery.scan_ports(device)

            if device.open_ports:
                console.print(tables.ports(device.services, f"Open ports on {device.ip}"))

    print_success(f"Found {len(devices)} device(s)")

    return EXIT_OK if devices else EXIT_FAILURE


def cmd_diagnose(args: argparse.Namespace) -> int:
    """Run connectivity diagnostics."""
    from core.dns_manager import DNSManager
    from core.gateway_manager import GatewayManager
    from core.ping_manager import PingManager
    from ui.progress import spinner

    with spinner("Running diagnostics"):
        gateway = GatewayManager().test()
        ping = PingManager().summary(args.host)
        dns = DNSManager().summary()

    console.print(
        tables.key_values(
            {
                "Gateway": gateway.address if gateway else "-",
                "Gateway reachable": gateway.reachable if gateway else False,
                "Gateway latency": f"{gateway.latency_ms} ms" if gateway else "-",
                "Gateway MAC": gateway.mac_address if gateway else "-",
                "Target": ping["host"],
                "Target reachable": ping["reachable"],
                "Latency (avg)": f"{ping.get('average_ms')} ms",
                "Latency (min/max)": f"{ping.get('min_ms')} / {ping.get('max_ms')} ms",
                "Packet loss": f"{ping.get('packet_loss_percent')}%",
                "DNS working": dns["working"],
                "DNS latency": f"{dns.get('average_ms')} ms",
                "DNS servers": ", ".join(dns["servers"][:4]) or "-",
            },
            title="Diagnostics",
        )
    )

    if args.trace:
        from core.traceroute_manager import TracerouteManager

        with spinner(f"Tracing route to {args.host}"):
            analysis = TracerouteManager().analyse(args.host)

        console.print(tables.hops(TracerouteManager().trace(args.host)))

        if analysis["biggest_jump"]:
            jump = analysis["biggest_jump"]
            print_info(
                f"Largest latency increase at hop {jump['hop']} "
                f"({jump['address']}): +{jump['added_ms']} ms"
            )

    healthy = bool(ping["reachable"] and dns["working"])

    return EXIT_OK if healthy else EXIT_FAILURE


def cmd_speedtest(args: argparse.Namespace) -> int:
    """Run an internet speed test."""
    from services.speedtest_service import SpeedTestService
    from ui.progress import spinner

    print_info("Measuring throughput; this takes about 30 seconds.")

    with spinner("Running speed test"):
        result = SpeedTestService().run(measure_quality=not args.quick)

    console.print(
        tables.key_values(
            {
                "Download": f"{result.download_mbps:.2f} Mbps ({result.download_rating})",
                "Upload": f"{result.upload_mbps:.2f} Mbps ({result.upload_rating})",
                "Ping": f"{result.ping_ms:.1f} ms ({result.ping_rating})",
                "Jitter": f"{result.jitter_ms} ms" if result.jitter_ms is not None else "-",
                "Packet loss": (
                    f"{result.packet_loss_percent}%"
                    if result.packet_loss_percent is not None
                    else "-"
                ),
                "Server": f"{result.sponsor} - {result.server_name}",
                "Distance": (
                    f"{result.server_distance_km:.0f} km" if result.server_distance_km else "-"
                ),
                "ISP": result.isp,
                "Duration": f"{result.elapsed_seconds:.1f} s",
            },
            title="Speed Test",
        )
    )

    return EXIT_OK


def cmd_monitor(args: argparse.Namespace) -> int:
    """Run the live dashboard."""
    from ui.dashboard import Dashboard

    dashboard = Dashboard(
        show_devices=not args.no_devices,
        show_speedtest=not args.no_speedtest,
    )

    if args.once:
        dashboard.snapshot()

        return EXIT_OK

    dashboard.run(duration=args.duration)

    return EXIT_OK


def cmd_report(args: argparse.Namespace) -> int:
    """Generate and export a report."""
    from core.export_manager import ExportManager
    from core.report_manager import ReportManager
    from ui.progress import spinner

    formats = [item.strip() for item in args.format.split(",") if item.strip()]

    unknown = [name for name in formats if not ExportManager.supports(name)]

    if unknown:
        print_error(
            f"Unknown format(s): {', '.join(unknown)}",
            f"Available: {', '.join(ExportManager.formats())}",
        )

        return EXIT_FAILURE

    with spinner("Building report"):
        written = ReportManager().generate(
            formats=formats,
            full=not args.quick,
            name=args.name,
            include_devices=args.devices,
        )

    for name, path in written.items():
        print_success(f"{name:<5} {path}")

    return EXIT_OK if written else EXIT_FAILURE


def cmd_devices(args: argparse.Namespace) -> int:
    """Show the ARP table."""
    from core.arp_manager import ARPManager

    manager = ARPManager()

    entries = manager.refresh() if args.refresh else manager.entries()

    console.print(
        tables.key_values(
            {entry.ip: f"{entry.mac} {entry.vendor}".strip() for entry in entries},
            title="ARP Table",
        )
    )

    for warning in manager.suspicious():
        print_error("Suspicious ARP entry", warning)

    return EXIT_OK


def cmd_info(args: argparse.Namespace) -> int:
    """Show environment and capability information."""
    from ui import splash

    splash.show(compact=args.compact)

    from core.hostname_manager import HostnameManager
    from core.route_manager import RouteManager
    from plugins.proxy import proxy_detector

    identity = HostnameManager().summary()
    route = RouteManager().default_route()
    proxy = proxy_detector.detect()

    console.print(
        tables.key_values(
            {
                "Hostname": identity["hostname"],
                "FQDN": identity["fqdn"],
                "Domain": identity["domain"],
                "OS": f"{identity['platform']['system']} {identity['platform']['release']}",
                "Default route": str(route) if route else "-",
                "Proxy": str(proxy),
            },
            title="System",
        )
    )

    return EXIT_OK


def cmd_menu(args: argparse.Namespace) -> int:
    """Run the interactive menu."""
    from ui.menu import build_main_menu

    build_main_menu().run()

    return EXIT_OK


# --------------------------------------------------------------------------
# Argument parsing
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser."""
    parser = argparse.ArgumentParser(
        prog="network-analyzer",
        description=f"{APP_NAME} -- {APP_DESCRIPTION}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Run with no subcommand for the interactive menu.",
    )

    parser.add_argument("--version", action="version", version=f"{APP_NAME} {APP_VERSION}")
    parser.add_argument("--theme", choices=("dark", "light", "mono"), help="colour palette")
    parser.add_argument("--profile", help="settings profile from config/profiles.json")
    parser.add_argument("--quiet", action="store_true", help="suppress console logging")
    parser.add_argument("--debug", action="store_true", help="verbose logging")

    sub = parser.add_subparsers(dest="command", metavar="<command>")

    adapters = sub.add_parser("adapters", help="list network adapters")
    adapters.add_argument("--connected", action="store_true", help="only connected adapters")
    adapters.add_argument("--physical", action="store_true", help="exclude virtual and VPN")
    adapters.set_defaults(func=cmd_adapters)

    connection = sub.add_parser("connection", help="show the current connection")
    connection.set_defaults(func=cmd_connection)

    wifi = sub.add_parser("wifi", help="wireless status, scanning and profiles")
    wifi.add_argument("--scan", action="store_true", help="scan for visible networks")
    wifi.add_argument("--profiles", action="store_true", help="list saved profiles")
    wifi.set_defaults(func=cmd_wifi)

    scan = sub.add_parser("scan", help="discover devices on the local network")
    scan.add_argument("--network", help="target subnet in CIDR notation")
    scan.add_argument("--deep", action="store_true", help="also run a TCP sweep")
    scan.add_argument("--ports", action="store_true", help="scan ports on each device")
    scan.set_defaults(func=cmd_scan)

    diagnose = sub.add_parser("diagnose", help="run connectivity diagnostics")
    diagnose.add_argument("--host", default="8.8.8.8", help="target host")
    diagnose.add_argument("--trace", action="store_true", help="also trace the route")
    diagnose.set_defaults(func=cmd_diagnose)

    speedtest = sub.add_parser("speedtest", help="measure internet throughput")
    speedtest.add_argument("--quick", action="store_true", help="skip jitter and loss")
    speedtest.set_defaults(func=cmd_speedtest)

    monitor = sub.add_parser("monitor", help="live dashboard")
    monitor.add_argument("--duration", type=float, help="stop after N seconds")
    monitor.add_argument("--once", action="store_true", help="print one frame and exit")
    monitor.add_argument("--no-devices", action="store_true", help="hide the device panel")
    monitor.add_argument("--no-speedtest", action="store_true", help="hide the speed panel")
    monitor.set_defaults(func=cmd_monitor)

    report = sub.add_parser("report", help="generate and export a report")
    report.add_argument("--format", default="html", help="comma-separated formats")
    report.add_argument("--name", default="", help="base filename")
    report.add_argument("--quick", action="store_true", help="skip the slow sections")
    report.add_argument("--devices", action="store_true", help="include a LAN scan")
    report.set_defaults(func=cmd_report)

    devices = sub.add_parser("devices", help="show the ARP table")
    devices.add_argument("--refresh", action="store_true", help="sweep first to populate it")
    devices.set_defaults(func=cmd_devices)

    info = sub.add_parser("info", help="environment and capability information")
    info.add_argument("--compact", action="store_true", help="omit the banner art")
    info.set_defaults(func=cmd_info)

    menu = sub.add_parser("menu", help="interactive menu")
    menu.set_defaults(func=cmd_menu)

    return parser


def configure(args: argparse.Namespace) -> None:
    """Apply the global options before running a subcommand."""
    settings = config.logging.model_dump()

    if args.quiet:
        settings["console"] = False

    if args.debug:
        settings["level"] = "DEBUG"
        settings["console_level"] = "DEBUG"

    Logger.initialize(settings, force=True)

    if args.profile:
        config.apply_profile(args.profile)
        logger.info("Applied settings profile %r", args.profile)

    if args.theme:
        from ui.console import set_theme

        set_theme(args.theme)


def main(argv: list[str] | None = None) -> int:
    """
    Application entry point.

    Args:
        argv: Argument list. Defaults to ``sys.argv[1:]``.

    Returns:
        A process exit code.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    config.create_directories()

    try:
        configure(args)
    except ConfigurationError as exc:
        print_error(str(exc))

        return EXIT_FAILURE

    handler: Any = getattr(args, "func", None)

    if handler is None:
        from ui import splash
        from ui.menu import build_main_menu

        splash.show(compact=True, show_environment=False)
        build_main_menu().run()

        return EXIT_OK

    try:
        return int(handler(args))
    except KeyboardInterrupt:
        console.print("\n[muted]interrupted[/muted]")

        return EXIT_FAILURE
    except NetworkAnalyzerError as exc:
        print_error(str(exc))

        return EXIT_FAILURE
    except Exception as exc:
        logger.exception("Command %r failed", args.command)
        print_error(f"{args.command} failed: {exc}")

        return EXIT_FAILURE


if __name__ == "__main__":
    sys.exit(main())
