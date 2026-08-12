"""Tests for the utils package."""

from __future__ import annotations

import time

import pytest

from utils import converters, helpers, timers, validators
from utils.decorators import cached, handle_errors, retry, timed
from utils.exceptions import InvalidNetworkError, NetworkAnalyzerError


class TestConverters:
    """Unit conversion and formatting."""

    @pytest.mark.parametrize(
        ("value", "expected"),
        [(0, "0.00 B"), (1023, "1023.00 B"), (1024, "1.00 KB"), (1536, "1.50 KB")],
    )
    def test_bytes_use_binary_units(self, value, expected):
        assert converters.bytes_to_human(value) == expected

    @pytest.mark.parametrize(
        ("value", "expected"),
        [(999, "999.00 bps"), (1000, "1.00 Kbps"), (1_500_000, "1.50 Mbps")],
    )
    def test_bits_use_decimal_units(self, value, expected):
        """Link speeds are quoted in decimal units, not binary ones."""
        assert converters.bits_to_human(value) == expected

    def test_negative_sizes_keep_their_sign(self):
        assert converters.bytes_to_human(-1536) == "-1.50 KB"

    @pytest.mark.parametrize(
        ("seconds", "expected"),
        [(0, "0s"), (59, "59s"), (60, "1m 0s"), (3661, "1h 1m 1s"), (90061, "1d 1h 1m 1s")],
    )
    def test_seconds_omit_leading_zero_units(self, seconds, expected):
        assert converters.seconds_to_human(seconds) == expected

    def test_negative_duration_is_zero(self):
        assert converters.seconds_to_human(-5) == "0s"

    @pytest.mark.parametrize(
        ("rssi", "percent"),
        [(-40, 100), (-50, 100), (-75, 50), (-100, 0), (-120, 0)],
    )
    def test_signal_maps_to_windows_percentage(self, rssi, percent):
        assert converters.signal_to_percent(rssi) == percent

    def test_signal_conversion_round_trips(self):
        for rssi in range(-95, -50, 5):
            assert converters.percent_to_signal(converters.signal_to_percent(rssi)) == rssi

    @pytest.mark.parametrize(
        ("frequency", "channel"),
        [(2412, 1), (2437, 6), (2472, 13), (2484, 14), (5180, 36), (5825, 165), (6135, 37)],
    )
    def test_frequency_maps_to_channel(self, frequency, channel):
        assert converters.frequency_to_channel(frequency) == channel

    def test_unknown_frequency_has_no_channel(self):
        assert converters.frequency_to_channel(1000) is None

    @pytest.mark.parametrize(
        ("frequency", "band"),
        [(2437, "2.4 GHz"), (5180, "5 GHz"), (6135, "6 GHz"), (100, "Unknown")],
    )
    def test_frequency_maps_to_band(self, frequency, band):
        assert converters.frequency_to_band(frequency) == band

    def test_prefix_and_netmask_round_trip(self):
        for prefix in (8, 16, 24, 30):
            mask = converters.prefix_to_netmask(prefix)
            assert converters.netmask_to_prefix(mask) == prefix

    def test_invalid_prefix_is_rejected(self):
        with pytest.raises(ValueError):
            converters.prefix_to_netmask(33)

    def test_cidr_is_derived_from_address_and_mask(self):
        assert converters.to_cidr("192.168.0.51", "255.255.255.0") == "192.168.0.0/24"

    def test_mac_is_normalised_to_colons(self):
        assert converters.normalize_mac("6c-0b-5e-16-31-57") == "6C:0B:5E:16:31:57"

    def test_oui_is_the_first_three_octets(self):
        assert converters.mac_to_oui("6C-0B-5E-16-31-57") == "6C0B5E"


class TestValidators:
    """Input validation."""

    @pytest.mark.parametrize(
        "mac", ["6C:0B:5E:16:31:57", "6c-0b-5e-16-31-57", "00:00:00:00:00:00"]
    )
    def test_valid_macs_accepted(self, mac):
        assert validators.validate_mac(mac)

    @pytest.mark.parametrize("mac", ["", "6C:0B:5E:16:31", "zz:zz:zz:zz:zz:zz", "6C0B5E163157"])
    def test_invalid_macs_rejected(self, mac):
        assert not validators.validate_mac(mac)

    def test_network_must_not_have_host_bits_set(self):
        """A scan target names a network, not an address inside one."""
        assert validators.validate_network("192.168.0.0/24")
        assert not validators.validate_network("192.168.0.51/24")

    def test_require_network_raises_with_guidance(self):
        with pytest.raises(InvalidNetworkError, match="CIDR"):
            validators.require_network("not-a-network")

    @pytest.mark.parametrize("port", [1, 80, 65535])
    def test_valid_ports_accepted(self, port):
        assert validators.validate_port(port)

    @pytest.mark.parametrize("port", [0, -1, 65536])
    def test_invalid_ports_rejected(self, port):
        assert not validators.validate_port(port)

    def test_require_port_raises(self):
        with pytest.raises(NetworkAnalyzerError):
            validators.require_port(0)

    @pytest.mark.parametrize("name", ["google.com", "a.b.c.d", "host-1.example.org"])
    def test_valid_hostnames_accepted(self, name):
        assert validators.validate_hostname(name)

    @pytest.mark.parametrize("name", ["", "-bad.com", "bad-.com", "a" * 64 + ".com"])
    def test_invalid_hostnames_rejected(self, name):
        assert not validators.validate_hostname(name)

    def test_ssid_limit_is_bytes_not_characters(self):
        """802.11 caps the SSID at 32 bytes; UTF-8 makes that fewer chars."""
        assert validators.validate_ssid("a" * 32)
        assert not validators.validate_ssid("a" * 33)
        assert not validators.validate_ssid("é" * 17)

    def test_link_local_detects_failed_dhcp(self):
        assert validators.is_link_local_ip("169.254.1.1")
        assert not validators.is_link_local_ip("192.168.0.1")

    def test_same_subnet(self):
        assert validators.is_same_subnet("192.168.0.5", "192.168.0.9", "255.255.255.0")
        assert not validators.is_same_subnet("192.168.0.5", "192.168.1.9", "255.255.255.0")


class TestTimers:
    """Timing primitives."""

    def test_timer_measures_elapsed_time(self):
        with timers.Timer() as timer:
            time.sleep(0.02)

        assert timer.elapsed >= 0.02
        assert timer.elapsed_ms >= 20
        assert not timer.running

    def test_stopping_an_unstarted_timer_raises(self):
        with pytest.raises(RuntimeError):
            timers.Timer().stop()

    def test_rate_limiter_allows_up_to_the_limit(self):
        limiter = timers.RateLimiter(limit=2, period=60)

        assert limiter.allow()
        assert limiter.allow()
        assert not limiter.allow()
        assert limiter.remaining == 0

    def test_rate_limiter_resets(self):
        limiter = timers.RateLimiter(limit=1, period=60)
        limiter.allow()
        limiter.reset()

        assert limiter.allow()

    def test_interval_consume_is_atomic(self):
        """Two callers must not both observe the same elapsed interval."""
        interval = timers.Interval(seconds=0.0)

        assert interval.consume()

        interval.seconds = 60.0

        assert not interval.consume()

    def test_stopwatch_accumulates_across_pauses(self):
        watch = timers.Stopwatch()
        watch.start()
        time.sleep(0.01)
        watch.pause()

        first = watch.total

        time.sleep(0.01)

        assert watch.total == pytest.approx(first, abs=0.005)


class TestDecorators:
    """Cross-cutting decorators."""

    def test_retry_succeeds_after_transient_failures(self):
        attempts = {"n": 0}

        @retry(attempts=3, delay=0.001)
        def flaky():
            attempts["n"] += 1

            if attempts["n"] < 3:
                raise ValueError("transient")

            return "ok"

        assert flaky() == "ok"
        assert attempts["n"] == 3

    def test_retry_reraises_the_last_error(self):
        @retry(attempts=2, delay=0.001)
        def always_fails():
            raise ValueError("permanent")

        with pytest.raises(ValueError, match="permanent"):
            always_fails()

    def test_retry_rejects_zero_attempts(self):
        with pytest.raises(ValueError):
            retry(attempts=0)

    def test_cached_reuses_results_within_the_ttl(self):
        calls = {"n": 0}

        @cached(ttl=60)
        def expensive(value):
            calls["n"] += 1

            return value * 2

        assert expensive(5) == 10
        assert expensive(5) == 10
        assert calls["n"] == 1

        assert expensive(6) == 12
        assert calls["n"] == 2

    def test_cached_expires(self):
        calls = {"n": 0}

        @cached(ttl=0.01)
        def expensive():
            calls["n"] += 1

            return calls["n"]

        expensive()
        time.sleep(0.02)
        expensive()

        assert calls["n"] == 2

    def test_cache_can_be_cleared(self):
        @cached(ttl=60)
        def value():
            return object()

        first = value()
        value.cache_clear()

        assert value() is not first

    def test_handle_errors_returns_the_default(self):
        @handle_errors(default="fallback")
        def boom():
            raise RuntimeError("x")

        assert boom() == "fallback"

    def test_handle_errors_can_reraise_as_a_typed_error(self):
        @handle_errors(reraise_as=NetworkAnalyzerError)
        def boom():
            raise RuntimeError("x")

        with pytest.raises(NetworkAnalyzerError):
            boom()

    def test_timed_returns_the_value(self):
        @timed()
        def work():
            return 42

        assert work() == 42


class TestHelpers:
    """General helpers."""

    def test_chunked_splits_evenly_and_keeps_the_remainder(self):
        assert list(helpers.chunked(range(5), 2)) == [[0, 1], [2, 3], [4]]

    def test_chunked_rejects_a_zero_size(self):
        with pytest.raises(ValueError):
            list(helpers.chunked([1, 2], 0))

    def test_safe_get_walks_a_dotted_path(self):
        data = {"a": {"b": {"c": 1}}}

        assert helpers.safe_get(data, "a.b.c") == 1
        assert helpers.safe_get(data, "a.x.c", "default") == "default"

    def test_percentage_handles_a_zero_whole(self):
        assert helpers.percentage(5, 0) == 0.0
        assert helpers.percentage(1, 4) == 25.0

    def test_clamp(self):
        assert helpers.clamp(5, 0, 10) == 5
        assert helpers.clamp(-1, 0, 10) == 0
        assert helpers.clamp(11, 0, 10) == 10

    def test_truncate_adds_an_ellipsis(self):
        assert helpers.truncate("abcdef", 4) == "a..."
        assert helpers.truncate("abc", 10) == "abc"

    def test_run_command_reports_a_missing_binary(self):
        """A missing executable is a failure, not an exception."""
        code, _, stderr = helpers.run_command(["definitely-not-a-real-binary"])

        assert code == -1
        assert "not found" in stderr

    def test_run_command_captures_output(self):
        code, stdout, _ = helpers.run_command(["cmd", "/c", "echo", "hello"])

        assert code == 0
        assert "hello" in stdout
