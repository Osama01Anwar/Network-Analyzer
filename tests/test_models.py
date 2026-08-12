"""Tests for the data models."""

from __future__ import annotations

from datetime import datetime

import pytest

from models.connection import Connection
from models.device import NetworkDevice
from models.monitor import MonitorSample, MonitorThresholds
from models.report import Report, ReportSection
from models.signal import SignalSample
from models.speedtest import SpeedTestHistory, SpeedTestResult
from models.wifi_network import WiFiNetwork


class TestWiFiNetwork:
    """Wireless network model."""

    def test_derives_channel_and_quality(self):
        network = WiFiNetwork(ssid="Home", bssid="aa-bb-cc-dd-ee-ff", signal=-55, frequency=5180)

        assert network.channel == 36
        assert network.band == "5 GHz"
        assert network.quality == 90
        assert network.bssid == "AA:BB:CC:DD:EE:FF"

    @pytest.mark.parametrize(
        ("auth", "encryption", "secure"),
        [
            ("WPA2-Personal", "CCMP", True),
            ("WPA3-Personal", "CCMP", True),
            ("Open", "None", False),
            ("", "", False),
        ],
    )
    def test_security_classification(self, auth, encryption, secure):
        """An unknown security state is treated as insecure, not secure."""
        network = WiFiNetwork(ssid="X", auth=auth, encryption=encryption)

        assert network.is_secure is secure

    @pytest.mark.parametrize(
        ("percent", "rating"),
        [(95, "Excellent"), (70, "Good"), (45, "Fair"), (25, "Weak"), (5, "Very Weak")],
    )
    def test_rating_tiers(self, percent, rating):
        network = WiFiNetwork(ssid="X", signal_percent=percent)

        assert network.rating == rating

    def test_hidden_network_displays_a_placeholder(self):
        network = WiFiNetwork(ssid="", hidden=True)

        assert "<hidden>" in str(network)
        assert network.as_dict()["ssid"] == "<hidden>"


class TestNetworkDevice:
    """Discovered LAN device model."""

    def test_normalises_the_mac(self):
        device = NetworkDevice(ip="192.168.0.1", mac="ec-22-80-c5-54-19")

        assert device.mac == "EC:22:80:C5:54:19"
        assert device.vendor_prefix == "EC2280"

    def test_display_name_prefers_hostname(self):
        assert NetworkDevice(ip="1.2.3.4", hostname="router").display_name == "router"
        assert NetworkDevice(ip="1.2.3.4", vendor="Acme").display_name == "Acme"
        assert NetworkDevice(ip="1.2.3.4").display_name == "1.2.3.4"

    def test_services_map_open_ports(self):
        device = NetworkDevice(ip="1.2.3.4", open_ports=[443, 80])

        assert device.services == {80: "HTTP", 443: "HTTPS"}
        assert device.has_open_ports


class TestConnection:
    """Connection model."""

    def test_accepts_every_field_the_manager_assigns(self):
        """
        Guards the bug where the manager set fields the slotted model
        never declared, so the first assignment raised AttributeError.
        """
        connection = Connection()

        for field in (
            "platform",
            "adapter",
            "ipv4",
            "ipv6",
            "interface_speed",
            "is_wireless",
            "is_virtual",
            "is_vpn",
            "organization",
            "region",
            "postal",
            "timezone",
            "latitude",
            "longitude",
            "wifi_connected",
        ):
            setattr(connection, field, None)

    def test_derived_properties(self):
        connection = Connection(
            ipv4=["192.168.0.51"],
            ipv6=["fe80::1", "2001:db8::1"],
            city="Lahore",
            country="PK",
            is_wireless=True,
        )

        assert connection.local_ipv4 == "192.168.0.51"
        assert connection.interface_type == "Wireless"
        assert connection.location == "Lahore, PK"

    def test_link_local_ipv6_does_not_count_as_ipv6(self):
        """Every interface has an fe80:: address whether IPv6 works or not."""
        assert not Connection(ipv6=["fe80::1"]).has_ipv6
        assert Connection(ipv6=["fe80::1", "2001:db8::1"]).has_ipv6

    def test_vpn_wins_over_wireless_for_display(self):
        connection = Connection(is_wireless=True, is_vpn=True)

        assert connection.interface_type == "VPN"


class TestSignalSample:
    """Wireless signal sample."""

    def test_disconnected_sample_is_not_excellent(self):
        """
        A disconnected sample carries rssi=0, which is numerically
        stronger than every threshold.
        """
        sample = SignalSample()

        assert not sample.connected
        assert sample.rating == "Disconnected"
        assert not sample.is_weak

    @pytest.mark.parametrize(
        ("rssi", "rating"),
        [(-45, "Excellent"), (-55, "Good"), (-65, "Fair"), (-75, "Weak"), (-90, "Very Weak")],
    )
    def test_rating_tiers_when_connected(self, rssi, rating):
        sample = SignalSample(ssid="Home", rssi=rssi)

        assert sample.rating == rating

    def test_quality_is_derived_from_rssi(self):
        assert SignalSample(ssid="Home", rssi=-75).quality == 50


class TestMonitorSample:
    """Resource-utilisation sample."""

    def test_rate_conversions(self, sample: MonitorSample):
        assert sample.download_mbps == 4.0
        assert sample.upload_mbps == 0.8
        assert sample.total_bytes == 6_000_000

    def test_utilization_needs_a_known_link_speed(self, sample: MonitorSample):
        """Utilisation without a capacity would be an invented number."""
        assert sample.utilization(None) is None
        assert sample.utilization(0) is None
        assert sample.utilization(100) == 4.0

    def test_utilization_is_capped_at_100(self, sample: MonitorSample):
        assert sample.utilization(1) == 100.0

    def test_thresholds_report_breaches(self, sample: MonitorSample):
        thresholds = MonitorThresholds(cpu_percent=20.0, memory_percent=90.0)

        breaches = thresholds.breaches(sample)

        assert "cpu_percent" in breaches
        assert "memory_percent" not in breaches


class TestSpeedTest:
    """Speed-test result and history."""

    def test_ratings(self, speedtest_result: SpeedTestResult):
        assert speedtest_result.download_rating == "Good"
        assert speedtest_result.upload_rating == "Good"
        # 18.2 ms falls in the sub-20 ms tier.
        assert speedtest_result.ping_rating == "Excellent"

    @pytest.mark.parametrize(
        ("ping_ms", "rating"),
        [(10, "Excellent"), (35, "Very Good"), (80, "Good"), (120, "Fair"), (300, "Poor")],
    )
    def test_ping_rating_tiers(self, ping_ms, rating):
        result = SpeedTestResult(
            timestamp=datetime.now(),
            download_mbps=50.0,
            upload_mbps=10.0,
            ping_ms=ping_ms,
        )

        assert result.ping_rating == rating

    def test_history_is_bounded(self):
        history = SpeedTestHistory(max_size=3)

        for index in range(5):
            history.add(
                SpeedTestResult(
                    timestamp=datetime.now(),
                    download_mbps=float(index),
                    upload_mbps=1.0,
                    ping_ms=10.0,
                )
            )

        assert len(history) == 3
        assert history.latest is not None
        assert history.latest.download_mbps == 4.0

    def test_averages_of_an_empty_history_are_none(self):
        history = SpeedTestHistory()

        assert history.average_download() is None
        assert history.latest is None


class TestReport:
    """Report assembly."""

    def test_columns_span_every_row(self):
        """
        Derived from all rows, not the first: heterogeneous sources
        would otherwise silently drop a column from the export.
        """
        section = ReportSection(
            title="X",
            rows=[{"a": 1}, {"a": 2, "b": 3}],
        )

        assert section.columns == ["a", "b"]

    def test_sections_are_addressable(self, report: Report):
        assert report.section("Adapters") is not None
        assert report.section("Nope") is None
        assert len(report) == 2

    def test_empty_section_is_detected(self):
        assert ReportSection(title="X").is_empty
        assert not ReportSection(title="X", data={"a": 1}).is_empty

    def test_serialises(self, report: Report):
        data = report.as_dict()

        assert data["title"] == "Test Report"
        assert len(data["sections"]) == 2
        assert data["sections"][0]["columns"] == ["Name", "IPv4", "Up"]
