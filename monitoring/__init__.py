"""
Background monitoring.

Each watcher polls one aspect of the system, detects change, publishes an
event and -- where relevant -- raises an alert. All derive from
:class:`~monitoring.watcher.BaseWatcher`, which owns the threading and
error handling.

``*_listener.py`` and ``*_monitor.py`` hold the implementations; the
``*_watcher.py`` names are re-export shims for the project's historical
layout.

Use :func:`create_monitors` to build the standard set from configuration,
and the returned :class:`~monitoring.watcher.WatcherGroup` to start and
stop them together.
"""

from __future__ import annotations

from config import config
from monitoring.adapter_listener import ADAPTER_CHANGED, AdapterListener
from monitoring.bandwidth_monitor import (
    BANDWIDTH_SAMPLED,
    BandwidthMonitor,
    BandwidthSample,
)
from monitoring.connection_listener import (
    CONNECTION_CHANGED,
    ConnectionListener,
    ConnectionSnapshot,
)
from monitoring.dns_watcher import DNS_CHANGED, DNSWatcher
from monitoring.event_logger import EventLogger, event_logger
from monitoring.gateway_watcher import GATEWAY_CHANGED, GatewayState, GatewayWatcher
from monitoring.internet_listener import INTERNET_CHANGED, InternetListener
from monitoring.profile_listener import PROFILE_CHANGED, ProfileListener
from monitoring.signal_monitor import SIGNAL_CHANGED, SignalMonitor
from monitoring.watcher import BaseWatcher, WatcherGroup

__all__ = [
    "ADAPTER_CHANGED",
    "BANDWIDTH_SAMPLED",
    "CONNECTION_CHANGED",
    "DNS_CHANGED",
    "GATEWAY_CHANGED",
    "INTERNET_CHANGED",
    "PROFILE_CHANGED",
    "SIGNAL_CHANGED",
    "AdapterListener",
    "BandwidthMonitor",
    "BandwidthSample",
    "BaseWatcher",
    "ConnectionListener",
    "ConnectionSnapshot",
    "DNSWatcher",
    "EventLogger",
    "GatewayState",
    "GatewayWatcher",
    "InternetListener",
    "ProfileListener",
    "SignalMonitor",
    "WatcherGroup",
    "create_monitors",
    "event_logger",
]


def create_monitors(include_wifi: bool = True) -> WatcherGroup:
    """
    Build the standard watcher set from ``config/settings.json``.

    Args:
        include_wifi: Include the wireless watchers. Set this to
            ``False`` on a machine with no wireless adapter, or where
            Location Services is disabled, to avoid two watchers polling
            something that can never succeed.

    Returns:
        A group containing every configured watcher, not yet started.
    """
    intervals = config.settings.listeners

    group = WatcherGroup(
        AdapterListener(interval=intervals.adapter_interval_seconds),
        ConnectionListener(interval=intervals.connection_interval_seconds),
        InternetListener(interval=intervals.internet_interval_seconds),
        BandwidthMonitor(interval=intervals.bandwidth_interval_seconds),
        GatewayWatcher(interval=intervals.gateway_interval_seconds),
        DNSWatcher(interval=intervals.dns_interval_seconds),
    )

    if include_wifi:
        group.add(SignalMonitor(interval=intervals.signal_interval_seconds))
        group.add(ProfileListener(interval=intervals.profile_interval_seconds))

    return group
