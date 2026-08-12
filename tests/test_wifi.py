"""
Tests for the wireless stack.

These matter more than most: Location Services is disabled on the
development machine, so the netsh parsers cannot be verified against live
hardware. The fixtures in :mod:`tests.fixtures` are captured Windows
output, and these tests are what actually prove the parsing.
"""

from __future__ import annotations

import pytest

from services.netsh_service import NetshService, _channel_to_frequency
from tests import fixtures
from tests.conftest import FakeNetsh
from utils.exceptions import PermissionDeniedError


class TestChannelToFrequency:
    """Channel numbering is ambiguous without the band."""

    @pytest.mark.parametrize(
        ("channel", "band", "expected"),
        [
            (1, "2.4 GHz", 2412),
            (6, "2.4 GHz", 2437),
            (14, "2.4 GHz", 2484),
            (36, "5 GHz", 5180),
            (165, "5 GHz", 5825),
        ],
    )
    def test_known_channels(self, channel, band, expected):
        assert _channel_to_frequency(channel, band) == expected

    def test_channel_37_differs_by_band(self):
        """
        The bug this guards: channel 37 is 5185 MHz in the 5 GHz band but
        6135 MHz in 6 GHz. Reading the band first is what makes it right.
        """
        assert _channel_to_frequency(37, "5 GHz") == 5185
        assert _channel_to_frequency(37, "6 GHz") == 6135

    def test_missing_channel_yields_zero(self):
        assert _channel_to_frequency(None, "5 GHz") == 0


class TestNetshInterfaceParsing:
    """`netsh wlan show interfaces` parsing."""

    def test_parses_a_connected_interface(self, netsh: NetshService):
        interface = netsh.interface()

        assert interface is not None
        assert interface.name == "Wi-Fi"
        assert interface.ssid == "Marwat-5G-"
        assert interface.bssid == "aa:bb:cc:dd:ee:ff"
        assert interface.connected
        assert interface.signal == 92
        assert interface.channel == 36
        assert interface.band == "5 GHz"
        assert interface.radio_type == "802.11ax"
        assert interface.authentication == "WPA3-Personal"
        assert interface.cipher == "CCMP"
        assert interface.rx_rate == 1201.0
        assert interface.tx_rate == 1201.0

    def test_derives_rssi_and_frequency(self, netsh: NetshService):
        interface = netsh.interface()

        assert interface is not None
        assert interface.rssi == -54
        assert interface.frequency_mhz == 5180

    def test_parses_a_disconnected_interface(self):
        service = NetshService()
        service._run = FakeNetsh(interfaces=fixtures.NETSH_INTERFACES_DISCONNECTED)

        interface = service.interface()

        assert interface is not None
        assert not interface.connected
        assert interface.ssid == ""

    @pytest.fixture
    def denied(self, monkeypatch: pytest.MonkeyPatch) -> NetshService:
        """
        A service whose underlying command reports a location denial.

        Patched at ``run_command`` rather than at ``_run``, so the real
        detection logic is what runs.
        """
        import services.netsh_service as module

        monkeypatch.setattr(
            module,
            "run_command",
            lambda *args, **kwargs: (0, fixtures.NETSH_LOCATION_DENIED, ""),
        )

        return NetshService()

    def test_location_denial_raises_with_guidance(self, denied: NetshService):
        """
        The failure users actually hit. It must be distinguishable from
        "no adapter", and the message must say what to turn on.
        """
        with pytest.raises(PermissionDeniedError, match="Location"):
            denied.interfaces()

    def test_location_denial_is_reported_as_unavailable(self, denied: NetshService):
        """The predicates degrade instead of propagating the exception."""
        assert denied.location_permitted() is False
        assert denied.is_available() is False

    def test_profiles_still_work_when_location_is_denied(self):
        """
        `show profiles` needs no location permission, so profile
        management keeps working when scanning does not.
        """
        service = NetshService()
        service._run = FakeNetsh()

        assert len(service.profile_names()) == 4


class TestNetshNetworkParsing:
    """`netsh wlan show networks mode=bssid` parsing."""

    def test_one_entry_per_access_point(self, netsh: NetshService):
        """
        An SSID broadcast by two radios yields two entries, so the
        channel and signal shown belong to a specific AP rather than
        being averaged into a meaningless figure.
        """
        networks = netsh.scan()

        assert len(networks) == 4

        marwat = [item for item in networks if item.ssid == "Marwat-5G-"]

        assert len(marwat) == 2
        assert {item.channel for item in marwat} == {36, 6}

    def test_band_is_resolved_before_frequency(self, netsh: NetshService):
        """Windows emits Band before Channel; the 6 GHz entry proves it."""
        networks = netsh.scan()

        six = next(item for item in networks if item.channel == 37)

        assert six.frequency == 6135
        assert six.band == "6 GHz"

    def test_hidden_network_is_flagged(self, netsh: NetshService):
        networks = netsh.scan()

        hidden = [item for item in networks if item.hidden]

        assert len(hidden) == 1
        assert hidden[0].ssid == ""
        assert hidden[0].bssid == "99:88:77:66:55:44"

    def test_security_is_inherited_from_the_ssid_block(self, netsh: NetshService):
        networks = netsh.scan()

        guest = next(item for item in networks if item.ssid == "Guest")

        assert guest.auth == "Open"
        assert not guest.is_secure

        secured = next(item for item in networks if item.ssid == "Marwat-5G-")

        assert secured.auth == "WPA3-Personal"
        assert secured.is_secure

    def test_signal_percentage_becomes_rssi(self, netsh: NetshService):
        networks = netsh.scan()

        strongest = max(networks, key=lambda item: item.quality)

        assert strongest.quality == 92
        assert strongest.signal == -54


class TestNetshProfileParsing:
    """`netsh wlan show profiles` parsing."""

    def test_lists_every_saved_profile(self, netsh: NetshService):
        names = netsh.profile_names()

        assert names == ["Marwat-2.4G", "Marwat-5G-", "Adnan’s iPhone", "Guest"]

    def test_handles_typographic_apostrophes(self, netsh: NetshService):
        """A real profile name on the development machine."""
        assert "Adnan’s iPhone" in netsh.profile_names()

    def test_profile_detail_is_parsed(self):
        service = NetshService()
        service._run = FakeNetsh(profiles=fixtures.NETSH_PROFILE_DETAIL)

        profile = service.profile("Marwat-5G-")

        assert profile is not None
        assert profile.authentication == "WPA3-Personal"
        assert profile.encryption == "CCMP"
        assert profile.auto_connect
        assert profile.has_key

    def test_profile_dict_never_contains_the_key(self):
        """A profile listing must not leak the passphrase into a report."""
        service = NetshService()
        service._run = FakeNetsh(profiles=fixtures.NETSH_PROFILE_DETAIL)

        profile = service.profile("Marwat-5G-", include_key=True)

        assert profile is not None
        assert profile.key == "hunter2hunter2"
        assert "key" not in profile.as_dict()
        assert "hunter2hunter2" not in str(profile.as_dict())


class TestWiFiManager:
    """The manager layered over the netsh backend."""

    @pytest.fixture
    def wifi(self, netsh: NetshService):
        from core.wifi_manager import WiFiManager

        return WiFiManager(netsh=netsh)

    def test_reports_the_current_connection(self, wifi):
        assert wifi.connected()
        assert wifi.ssid() == "Marwat-5G-"
        assert wifi.signal_quality() == 92
        assert wifi.signal_rating() == "Excellent"
        assert wifi.band() == "5 GHz"

    def test_connected_network_comes_from_the_interface(self, wifi):
        """
        Built from the interface query rather than by searching scan
        results, so it stays correct when several APs share the SSID.
        """
        current = wifi.connected_network()

        assert current is not None
        assert current.bssid == "AA:BB:CC:DD:EE:FF"
        assert current.connected

    def test_scan_marks_saved_and_connected(self, wifi):
        networks = wifi.scan()

        connected = [item for item in networks if item.connected]
        saved = [item for item in networks if item.saved]

        assert len(connected) == 1
        assert connected[0].bssid == "AA:BB:CC:DD:EE:FF"
        assert {item.ssid for item in saved} == {"Marwat-5G-", "Guest"}

    def test_scan_is_sorted_strongest_first(self, wifi):
        qualities = [item.quality for item in wifi.scan()]

        assert qualities == sorted(qualities, reverse=True)

    def test_filters(self, wifi):
        wifi.scan()

        assert len(wifi.open_networks()) == 1
        assert len(wifi.secure_networks()) == 3
        assert len(wifi.hidden_networks()) == 1
        assert {item.ssid for item in wifi.filter_band("2.4")} == {"Marwat-5G-", "Guest"}
        assert len(wifi.filter_band("6")) == 1

    def test_unknown_band_returns_nothing(self, wifi):
        wifi.scan()

        assert wifi.filter_band("60") == []

    def test_congestion_counts_shared_channels(self, wifi):
        wifi.scan()

        assert wifi.congested_channels(minimum=2) == {6: 2}

    def test_statistics(self, wifi):
        wifi.scan()

        stats = wifi.statistics()

        assert stats["visible"] == 4
        assert stats["open"] == 1
        assert stats["hidden"] == 1
        assert stats["unique_ssids"] == 2
        assert stats["band_6ghz"] == 1

    def test_find_returns_the_strongest_matching_ap(self, wifi):
        wifi.scan()

        found = wifi.find("marwat-5g-")

        assert found is not None
        assert found.quality == 92

    def test_interface_is_cached(self, wifi, netsh):
        """Each miss spawns a netsh process; the accessors call it often."""
        wifi.interface()
        wifi.interface()
        wifi.interface()

        interface_calls = [c for c in netsh._run.calls if "interfaces" in c]

        assert len(interface_calls) == 1

    def test_refresh_clears_the_cache(self, wifi, netsh):
        wifi.interface()
        wifi.refresh()
        wifi.interface()

        interface_calls = [c for c in netsh._run.calls if "interfaces" in c]

        assert len(interface_calls) == 2
