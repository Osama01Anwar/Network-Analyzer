"""
Report assembly.

Gathers data from the managers into a :class:`~models.report.Report`,
which the exporters then render. Collection is separated from rendering
so every output format shows the same figures, taken at the same moment.

Each section is collected defensively: one manager failing -- Wi-Fi
blocked by Location Services, ARP blocked by a missing Npcap -- degrades
that section to a note explaining why, rather than losing the whole
report.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from core.export_manager import ExportManager
from core.logger import Logger
from models.report import Report, ReportSection
from utils.helpers import hostname

logger = Logger.get(__name__)


class ReportManager:
    """Builds reports from the analyzer's managers."""

    def __init__(self, exporter: ExportManager | None = None) -> None:
        self._exports = ExportManager() if exporter is None else exporter

    @staticmethod
    def _collect(
        report: Report,
        title: str,
        gather: Callable[[], dict[str, Any] | list[dict[str, Any]]],
        description: str = "",
    ) -> ReportSection:
        """
        Add a section, capturing any failure as a note inside it.

        A report is most valuable precisely when something is broken, so
        a manager raising must not remove its section from the output --
        the reason it failed is itself a finding.
        """
        try:
            data = gather()
        except Exception as exc:
            logger.warning("Could not collect %r for the report: %s", title, exc)

            return report.add_section(
                title,
                data={"error": f"Could not be collected: {exc}"},
                description=description,
            )

        if isinstance(data, list):
            return report.add_section(title, rows=data, description=description)

        return report.add_section(title, data=data, description=description)

    # -- section builders -------------------------------------------------

    def adapters_section(self, report: Report) -> ReportSection:
        """Add the network adapter inventory."""
        from core.adapter_manager import AdapterManager

        def gather() -> list[dict[str, Any]]:
            return [
                {
                    "Name": adapter.name,
                    "Type": adapter.adapter_type,
                    "Status": adapter.status,
                    "MAC": adapter.mac_address,
                    "IPv4": adapter.ipv4,
                    "Gateway": adapter.gateway or "",
                    "DNS": adapter.dns_servers,
                    "MTU": adapter.mtu,
                    "Speed (Mbps)": adapter.speed_mbps,
                    "Description": adapter.description,
                }
                for adapter in AdapterManager().adapters()
            ]

        return self._collect(
            report,
            "Network Adapters",
            gather,
            "Every network interface Windows reports, including virtual and VPN adapters.",
        )

    def connection_section(self, report: Report) -> ReportSection:
        """Add the active connection summary."""
        from core.connection_manager import ConnectionManager

        def gather() -> dict[str, Any]:
            manager = ConnectionManager()
            connection = manager.connection()

            return {
                "Connected": connection.connected,
                "Adapter": connection.adapter,
                "Interface type": connection.interface_type,
                "Local IPv4": connection.local_ipv4,
                "Gateway": connection.gateway or "",
                "DNS servers": connection.dns_servers,
                "Public IP": connection.public_ip,
                "ISP": connection.isp,
                "Location": connection.location,
                "Latency (ms)": manager.latency(),
                "Health score": manager.health_score(),
                "Quality": manager.connection_quality(),
            }

        return self._collect(report, "Connection", gather)

    def wifi_section(self, report: Report) -> ReportSection:
        """Add the wireless summary."""
        from core.wifi_manager import WiFiManager

        return self._collect(
            report,
            "Wireless",
            lambda: WiFiManager().summary(),
            "Wi-Fi requires Location Services; the status message explains any gap.",
        )

    def wifi_networks_section(self, report: Report) -> ReportSection:
        """Add the visible wireless networks."""
        from core.wifi_manager import WiFiManager

        def gather() -> list[dict[str, Any]]:
            return [
                {
                    "SSID": network.ssid or "<hidden>",
                    "BSSID": network.bssid,
                    "Band": network.band,
                    "Channel": network.channel,
                    "Signal (%)": network.quality,
                    "Rating": network.rating,
                    "Security": network.auth or "Open",
                    "Saved": network.saved,
                }
                for network in WiFiManager().scan()
            ]

        return self._collect(report, "Visible Networks", gather)

    def devices_section(self, report: Report, network: str | None = None) -> ReportSection:
        """Add discovered LAN devices."""
        from core.device_discovery import DeviceDiscovery

        def gather() -> list[dict[str, Any]]:
            return [
                {
                    "IP": device.ip,
                    "MAC": device.mac,
                    "Hostname": device.hostname,
                    "Vendor": device.vendor,
                    "OS (guess)": device.os,
                    "Latency (ms)": device.response_time,
                    "Open ports": device.open_ports,
                    "Gateway": device.is_gateway,
                }
                for device in DeviceDiscovery().discover(network)
            ]

        return self._collect(
            report,
            "LAN Devices",
            gather,
            "Discovered by ICMP sweep; ARP is used additionally when privileges allow.",
        )

    def diagnostics_section(self, report: Report) -> ReportSection:
        """Add connectivity diagnostics."""
        from core.dns_manager import DNSManager
        from core.gateway_manager import GatewayManager
        from core.ping_manager import PingManager

        def gather() -> dict[str, Any]:
            gateway = GatewayManager().test()
            ping = PingManager().summary()
            dns = DNSManager().summary()

            return {
                "Gateway": gateway.address if gateway else "",
                "Gateway reachable": gateway.reachable if gateway else False,
                "Gateway latency (ms)": gateway.latency_ms if gateway else None,
                "Internet host": ping.get("host"),
                "Internet reachable": ping.get("reachable"),
                "Latency avg (ms)": ping.get("average_ms"),
                "Packet loss (%)": ping.get("packet_loss_percent"),
                "DNS servers": dns.get("servers"),
                "DNS working": dns.get("working"),
                "DNS avg (ms)": dns.get("average_ms"),
            }

        return self._collect(report, "Diagnostics", gather)

    def system_section(self, report: Report) -> ReportSection:
        """Add host identity and capability information."""
        from core.hostname_manager import HostnameManager
        from utils.permissions import capabilities

        def gather() -> dict[str, Any]:
            identity = HostnameManager().summary()

            return {
                "Hostname": identity["hostname"],
                "FQDN": identity["fqdn"],
                "Domain": identity["domain"],
                "Domain joined": identity["domain_joined"],
                "OS": f"{identity['platform']['system']} {identity['platform']['release']}",
                "Version": identity["platform"]["version"],
                "Machine": identity["platform"]["machine"],
                "Capabilities": [str(item) for item in capabilities()],
            }

        return self._collect(report, "System", gather)

    def monitor_section(self, report: Report, monitor: Any = None) -> ReportSection:
        """Add resource-utilisation statistics from a monitor."""

        def gather() -> dict[str, Any]:
            source = monitor

            if source is None:
                from core.monitor import Monitor

                source = Monitor()
                source.collect()

            return {"Samples": len(source.history), **source.statistics()}

        return self._collect(report, "Resource Usage", gather)

    def alerts_section(self, report: Report, manager: Any = None) -> ReportSection:
        """Add active and recent alerts."""

        def gather() -> list[dict[str, Any]]:
            source = manager

            if source is None:
                from core.alert_manager import alert_manager

                source = alert_manager

            return [
                {
                    "Severity": alert.severity,
                    "Title": alert.title,
                    "Message": alert.message,
                    "Category": alert.category,
                    "Raised": alert.raised_at.strftime("%Y-%m-%d %H:%M:%S"),
                    "Active": alert.active,
                }
                for alert in source.recent(50)
            ]

        return self._collect(report, "Alerts", gather)

    # -- assembled reports -------------------------------------------------

    def quick_report(self) -> Report:
        """
        Build a fast report: adapters, connection and diagnostics.

        Runs no LAN scan or wireless scan, so it completes in a couple of
        seconds and is suitable for a scripted health check.
        """
        report = Report(title="Network Status Report", hostname=hostname())

        self.system_section(report)
        self.connection_section(report)
        self.adapters_section(report)
        self.diagnostics_section(report)

        report.summary = self._summarize(report)

        return report

    def full_report(
        self,
        network: str | None = None,
        include_devices: bool = True,
        include_wifi: bool = True,
        monitor: Any = None,
    ) -> Report:
        """
        Build a complete report.

        Args:
            network: Subnet to scan for devices. Defaults to the local one.
            include_devices: Run a LAN discovery sweep, which is the
                slowest part of the report.
            include_wifi: Include a wireless scan.
            monitor: An existing monitor to read statistics from, so a
                running session's history is used rather than a single
                fresh sample.
        """
        report = Report(title="Full Network Analysis Report", hostname=hostname())

        self.system_section(report)
        self.connection_section(report)
        self.adapters_section(report)
        self.diagnostics_section(report)

        if include_wifi:
            self.wifi_section(report)
            self.wifi_networks_section(report)

        if include_devices:
            self.devices_section(report, network)

        self.monitor_section(report, monitor)
        self.alerts_section(report)

        report.summary = self._summarize(report)

        return report

    @staticmethod
    def _summarize(report: Report) -> dict[str, Any]:
        """Derive a headline summary from the collected sections."""
        summary: dict[str, Any] = {
            "Sections": len(report.sections),
            "Generated": report.generated_at.strftime("%Y-%m-%d %H:%M:%S"),
        }

        connection = report.section("Connection")

        if connection is not None and connection.data:
            summary["Connected"] = connection.data.get("Connected")
            summary["Public IP"] = connection.data.get("Public IP")
            summary["ISP"] = connection.data.get("ISP")
            summary["Health score"] = connection.data.get("Health score")

        adapters = report.section("Network Adapters")

        if adapters is not None:
            summary["Adapters"] = len(adapters.rows)

        devices = report.section("LAN Devices")

        if devices is not None:
            summary["Devices found"] = len(devices.rows)

        problems = [
            section.title for section in report.sections if section.data and "error" in section.data
        ]

        if problems:
            summary["Incomplete sections"] = problems

        return summary

    # -- export -----------------------------------------------------------

    def generate(
        self,
        formats: list[str] | None = None,
        full: bool = True,
        name: str = "",
        **kwargs: Any,
    ) -> dict[str, Path]:
        """
        Build a report and export it.

        Args:
            formats: Formats to write. Defaults to the configured one.
            full: Build the full report rather than the quick one.
            name: Base filename, without extension.
            **kwargs: Passed through to :meth:`full_report`.

        Returns:
            Format name to written path.
        """
        report = self.full_report(**kwargs) if full else self.quick_report()

        targets = formats or [self._exports.formats()[0]]

        return self._exports.export_many(report, targets, name=name or "network_report")
