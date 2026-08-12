"""
Tests for the terminal UI.

Rendering is verified by capturing console output rather than by
inspecting Rich objects, so these test what a user would actually see.
"""

from __future__ import annotations

from datetime import datetime

import pytest
from rich.console import Console

from ui import charts, splash
from ui.formatter import UNKNOWN, Formatter
from ui.notifications import Notifier
from ui.panels import Panels
from ui.tables import Tables
from ui.theme import DARK, LIGHT, MONOCHROME, Theme_, get_theme
from utils.constants import SEVERITY_CRITICAL, SEVERITY_INFO, SEVERITY_WARNING


@pytest.fixture
def capture() -> Console:
    """
    A console that records output instead of writing to a terminal.

    Carries the application theme, because the tables and panels use
    semantic style names (``border``, ``heading``, ``muted``) that only
    a themed console can resolve. This mirrors real usage, where
    everything renders through :data:`ui.console.console`.
    """
    return Console(
        width=100,
        record=True,
        force_terminal=False,
        no_color=True,
        theme=get_theme("dark").rich_theme(),
    )


def rendered(console: Console, renderable) -> str:
    """Render something and return the plain text."""
    console.print(renderable)

    return console.export_text()


class TestTheme:
    """Value-to-style mapping."""

    def test_named_palettes(self):
        assert get_theme("dark").palette is DARK
        assert get_theme("light").palette is LIGHT
        assert get_theme("mono").palette is MONOCHROME

    def test_unknown_palette_falls_back(self):
        """A bad theme setting must not stop the application."""
        assert get_theme("chartreuse").palette is DARK

    def test_severity_styles_are_distinct(self):
        theme = Theme_()

        styles = {
            theme.severity(level)
            for level in (SEVERITY_INFO, SEVERITY_WARNING, SEVERITY_CRITICAL)
        }

        assert len(styles) == 3

    def test_unmeasured_values_are_muted_not_bad(self):
        """"Not measured" is different from "failing"."""
        theme = Theme_()

        assert theme.boolean(None) == theme.palette.muted
        assert theme.scale(None, 10, 20) == theme.palette.muted

    @pytest.mark.parametrize(
        ("value", "expected"),
        [(10, "good"), (80, "warn"), (95, "bad")],
    )
    def test_percentage_thresholds(self, value, expected):
        theme = Theme_()
        colours = {"good": theme.palette.good, "warn": theme.palette.warn, "bad": theme.palette.bad}

        assert theme.percentage(value) == colours[expected]

    def test_signal_inverts_the_scale(self):
        """Low signal is bad; low CPU is good."""
        theme = Theme_()

        assert theme.signal(90) == theme.palette.good
        assert theme.signal(10) == theme.palette.bad

    def test_bar_distinguishes_no_data_from_zero(self):
        theme = Theme_()

        assert "█" not in theme.bar(None, width=10)
        assert "░" in theme.bar(0, width=10)

    def test_bar_is_clamped(self):
        theme = Theme_()

        assert theme.bar(500, width=10, maximum=100).count("█") == 10
        assert theme.bar(-5, width=10, maximum=100).count("█") == 0

    def test_rich_theme_defines_every_style_used(self):
        styles = Theme_().rich_theme().styles

        for name in ("good", "warn", "bad", "muted", "accent", "heading", "label", "border"):
            assert name in styles


class TestFormatter:
    """Value formatting."""

    @pytest.fixture
    def fmt(self) -> Formatter:
        return Formatter()

    @pytest.mark.parametrize(
        "method",
        ["percent", "latency", "loss", "rate", "size", "duration", "speed", "timestamp"],
    )
    def test_none_renders_as_the_placeholder(self, fmt: Formatter, method: str):
        """Zero packet loss is good news; unmeasured packet loss is not news."""
        assert UNKNOWN in getattr(fmt, method)(None)

    def test_empty_text_renders_as_the_placeholder(self, fmt: Formatter):
        assert UNKNOWN in fmt.text("")
        assert UNKNOWN in fmt.text(None)
        assert "value" in fmt.text("value")

    def test_boolean_labels_can_be_overridden(self, fmt: Formatter):
        assert "Up" in fmt.boolean(True, "Up", "Down")
        assert "Down" in fmt.boolean(False, "Up", "Down")
        assert UNKNOWN in fmt.boolean(None)

    def test_signal_shows_dbm_alongside_percent(self, fmt: Formatter):
        text = fmt.signal(92, -54)

        assert "92%" in text
        assert "-54 dBm" in text

    def test_metric_fits_one_line(self, fmt: Formatter):
        """A wider bar pushes the number onto a second row in a panel."""
        from rich.text import Text

        plain = Text.from_markup(fmt.metric(50.0)).plain

        assert "\n" not in plain
        assert len(plain) <= 20

    def test_truncate_adds_an_ellipsis(self, fmt: Formatter):
        assert fmt.truncate("abcdefghij", 5) == "abcd…"
        assert fmt.truncate("abc", 5) == "abc"

    def test_trend_arrows(self, fmt: Formatter):
        assert "↑" in fmt.trend("Improving")
        assert "↓" in fmt.trend("Weakening")
        assert "→" in fmt.trend("Stable")
        assert fmt.trend("Unknown") == "Unknown"


class TestCharts:
    """Text charts."""

    def test_sparkline_length_matches_the_series(self):
        assert len(charts.sparkline([1, 2, 3, 4, 5])) == 5

    def test_sparkline_downsamples_long_series(self):
        assert len(charts.sparkline(list(range(500)), width=20)) == 20

    def test_empty_series_renders_nothing(self):
        assert charts.sparkline([]) == ""

    def test_flat_series_renders_at_the_midpoint(self):
        """Drawing a flat line at the bottom would imply zero."""
        line = charts.sparkline([5, 5, 5, 5])

        assert len(set(line)) == 1
        assert line[0] not in (charts.BLOCKS[0], charts.BLOCKS[-1])

    def test_sparkline_tracks_magnitude(self):
        line = charts.sparkline([1, 10])

        assert charts.BLOCKS.index(line[0]) < charts.BLOCKS.index(line[1])

    def test_bar_respects_the_maximum(self):
        assert "█" * 10 in charts.bar(100, 100, width=10)
        assert charts.bar(0, 100, width=10).count("█") == 0

    def test_bar_handles_a_zero_maximum(self):
        assert charts.bar(5, 0, width=10)

    def test_bar_chart_orders_by_size(self):
        text = charts.bar_chart({"small": 1, "large": 100})

        assert text.index("large") < text.index("small")

    def test_bar_chart_of_nothing(self):
        assert charts.bar_chart({}) == ""

    def test_histogram_preserves_bucket_order(self):
        """A histogram sorted by frequency is no longer a histogram."""
        text = charts.histogram([1, 1, 1, 9], buckets=2)
        lines = text.splitlines()

        assert len(lines) == 2
        assert float(lines[0].split("-")[0].strip()) < float(lines[1].split("-")[0].strip())

    def test_histogram_of_identical_values(self):
        assert "all 3 samples" in charts.histogram([5, 5, 5])

    def test_dual_sparkline_shares_a_scale(self):
        """
        Drawn independently, a 1 Mbps upload and a 100 Mbps download
        would look identical.
        """
        text = charts.dual_sparkline([1, 1, 1], [100, 100, 100], width=3)

        up_line, down_line = text.splitlines()

        assert charts.BLOCKS[0] in up_line
        assert charts.BLOCKS[-1] in down_line

    def test_dual_sparkline_of_nothing(self):
        assert charts.dual_sparkline([], []) == ""


class TestTables:
    """Table builders."""

    @pytest.fixture
    def builder(self) -> Tables:
        return Tables()

    def test_adapters(self, builder: Tables, adapters, capture: Console):
        text = rendered(capture, builder.adapters(adapters))

        assert "Wi-Fi" in text
        assert "192.168.0.51" in text
        assert "Up" in text

    def test_adapters_compact_hides_columns(self, builder: Tables, adapters, capture: Console):
        text = rendered(capture, builder.adapters(adapters, compact=True))

        assert "Wi-Fi" in text
        assert "Gateway" not in text

    def test_empty_adapters_still_renders(self, builder: Tables, capture: Console):
        assert "Network Adapters" in rendered(capture, builder.adapters([]))

    def test_networks_marks_connected_and_saved(self, builder: Tables, networks, capture):
        networks[0].connected = True
        networks[1].saved = True

        text = rendered(capture, builder.networks(networks))

        assert "Marwat-5G-" in text
        assert "hidden" in text

    def test_devices(self, builder: Tables, device, capture: Console):
        text = rendered(capture, builder.devices([device]))

        assert "192.168.0.1" in text
        assert "router.local" in text
        assert "gw" in text

    def test_no_alerts_says_so(self, builder: Tables, capture: Console):
        assert "No active alerts" in rendered(capture, builder.alerts([]))

    def test_alerts(self, builder: Tables, alerts, capture: Console):
        alerts.check_system(cpu=95.0)

        text = rendered(capture, builder.alerts(alerts.active()))

        assert "High CPU" in text
        assert "CRITICAL" in text

    def test_no_events_says_so(self, builder: Tables, capture: Console):
        assert "no events" in rendered(capture, builder.events([]))

    def test_key_values(self, builder: Tables, capture: Console):
        text = rendered(capture, builder.key_values({"Gateway": "192.168.0.1"}, "Test"))

        assert "Gateway" in text
        assert "192.168.0.1" in text

    def test_ports(self, builder: Tables, capture: Console):
        text = rendered(capture, builder.ports({80: "HTTP", 443: "HTTPS"}))

        assert "HTTP" in text
        assert "443" in text

    def test_watchers(self, builder: Tables, capture: Console):
        stats = [
            {"name": "AdapterListener", "healthy": True, "polls": 5, "changes": 1, "failures": 0}
        ]

        text = rendered(capture, builder.watchers(stats))

        assert "AdapterListener" in text
        assert "OK" in text


class TestPanels:
    """Panel builders."""

    @pytest.fixture
    def builder(self) -> Panels:
        return Panels()

    def test_resources(self, builder: Panels, sample, capture: Console):
        text = rendered(capture, builder.resources(sample))

        assert "CPU" in text
        assert "25.0" in text

    def test_resources_without_data(self, builder: Panels, capture: Console):
        assert "no data" in rendered(capture, builder.resources(None))

    def test_throughput_includes_a_sparkline_with_history(self, builder: Panels, capture):
        from monitoring.bandwidth_monitor import BandwidthSample

        history = [BandwidthSample(upload_bps=i * 1000, download_bps=i * 2000) for i in range(10)]

        text = rendered(capture, builder.throughput(history[-1], history))

        assert "Download" in text
        assert "up" in text

    def test_connection(self, builder: Panels, capture: Console):
        text = rendered(
            capture,
            builder.connection({"connected": True, "adapter": "Wi-Fi", "latency_ms": 20.0}),
        )

        assert "Online" in text
        assert "Wi-Fi" in text

    def test_wireless_shows_the_reason_when_unavailable(self, builder: Panels, capture):
        """
        The reason is usually actionable, so it beats a column of
        dashes.
        """
        text = rendered(
            capture,
            builder.wireless({"connected": False, "status_message": "Location Services is off"}),
        )

        assert "Location Services is off" in text

    def test_wireless_when_connected(self, builder: Panels, capture: Console):
        text = rendered(
            capture,
            builder.wireless(
                {"connected": True, "ssid": "Home", "signal_percent": 90, "band": "5 GHz"}
            ),
        )

        assert "Home" in text
        assert "5 GHz" in text

    def test_speedtest(self, builder: Panels, speedtest_result, capture: Console):
        text = rendered(capture, builder.speedtest(speedtest_result))

        assert "120.50 Mbps" in text

    def test_speedtest_without_a_result(self, builder: Panels, capture: Console):
        assert "no speed test" in rendered(capture, builder.speedtest(None))

    def test_alerts_panel_is_green_when_clear(self, builder: Panels, capture: Console):
        assert "No active alerts" in rendered(capture, builder.alerts([]))

    def test_alerts_panel_lists_alerts(self, builder: Panels, alerts, capture: Console):
        alerts.check_system(cpu=95.0)

        text = rendered(capture, builder.alerts(alerts.active()))

        assert "High CPU" in text

    def test_header_and_footer(self, builder: Panels, capture: Console):
        assert "Network Analyzer" in rendered(capture, builder.header("subtitle"))
        assert "hint" in rendered(capture, builder.footer("hint"))

    def test_signal_history_needs_samples(self, builder: Panels, capture: Console):
        assert "collecting" in rendered(capture, builder.signal_history([]))

    def test_signal_history_renders(self, builder: Panels, capture: Console):
        from models.signal import SignalSample

        samples = [SignalSample(ssid="Home", rssi=-55 - i) for i in range(10)]

        text = rendered(capture, builder.signal_history(samples, "Stable"))

        assert "Now" in text


class TestNotifier:
    """In-terminal notifications."""

    def test_records_without_printing_when_quiet(self):
        notifier = Notifier(quiet=True)

        notifier.info("hello")
        notifier.warn("careful")
        notifier.critical("bad")

        assert len(notifier) == 3

    def test_history_is_newest_first(self):
        notifier = Notifier(quiet=True)

        notifier.info("first")
        notifier.info("second")

        assert notifier.history()[0][2] == "second"

    def test_attaches_to_an_alert_manager(self, alerts):
        notifier = Notifier(quiet=True)
        notifier.attach(alerts)

        alerts.check_system(cpu=95.0)

        assert len(notifier) == 1

        notifier.detach(alerts)
        alerts.resolve("cpu_percent")
        alerts.check_system(cpu=99.0)

        assert len(notifier) == 1

    def test_clear(self):
        notifier = Notifier(quiet=True)
        notifier.info("x")
        notifier.clear()

        assert len(notifier) == 0

    def test_banner_reflects_severity(self, alerts, capture: Console):
        alerts.check_system(cpu=95.0)

        text = rendered(capture, Notifier(quiet=True).banner(alerts.active()[0]))

        assert "CRITICAL" in text


class TestSplash:
    """Startup banner."""

    def test_logo_falls_back_when_missing(self, tmp_path):
        assert splash.load_logo(tmp_path / "nope.txt").strip()

    def test_logo_is_read_when_present(self, tmp_path):
        target = tmp_path / "logo.txt"
        target.write_text("CUSTOM LOGO", encoding="utf-8")

        assert splash.load_logo(target) == "CUSTOM LOGO"

    def test_empty_logo_falls_back(self, tmp_path):
        target = tmp_path / "logo.txt"
        target.write_text("   \n  ", encoding="utf-8")

        assert "CUSTOM" not in splash.load_logo(target)

    def test_banner_renders(self, capture: Console):
        assert "Network Analyzer" in rendered(capture, splash.banner(compact=True))

    def test_environment_lists_capabilities(self, capture: Console):
        text = rendered(capture, splash.environment())

        assert "Administrator" in text
