"""
DNS resolver health monitoring.

Watches whether name resolution actually works, which is distinct from
whether DNS servers are *configured* -- a configured but unreachable
resolver is the classic "internet is up but nothing loads" fault, and
:mod:`monitoring.connection_listener` would not catch it because the
server list has not changed.
"""

from __future__ import annotations

from typing import Any

from core.alert_manager import AlertManager, alert_manager
from core.event_bus import EventBus
from core.logger import Logger
from monitoring.watcher import BaseWatcher
from services.dns_service import DNSService
from utils.constants import SEVERITY_CRITICAL

logger = Logger.get(__name__)

DNS_CHANGED = "dns.health.changed"


class DNSWatcher(BaseWatcher[bool]):
    """
    Watches whether DNS resolution is working.

    Args:
        interval: Seconds between checks.
    """

    event_name = DNS_CHANGED
    label = "DNS resolution"

    def __init__(
        self,
        interval: float = 30.0,
        service: DNSService | None = None,
        alerts: AlertManager | None = None,
        bus: EventBus | None = None,
    ) -> None:
        super().__init__(interval=interval, bus=bus)

        self._dns = DNSService() if service is None else service
        self._alerts = alert_manager if alerts is None else alerts

        self._failures = 0
        self._last_latency: float | None = None

    def read(self) -> bool:
        """
        Probe whether DNS resolution works, recording latency.

        Uses the full health check rather than a single lookup, so one
        unreachable domain is not mistaken for a broken resolver.
        """
        health = self._dns.health()

        self._last_latency = health.get("average_ms")

        return bool(health.get("working"))

    def describe(self, previous: bool | None, current: bool | None) -> str:
        """Describe the transition."""
        if current:
            latency = (
                f" ({self._last_latency:.0f} ms average)" if self._last_latency is not None else ""
            )

            return f"DNS resolution restored{latency}"

        return "DNS resolution is failing"

    def on_change(self, previous: bool | None, current: bool | None) -> None:
        """Raise or clear the DNS failure alert."""
        if current:
            self._alerts.resolve("dns")

            return

        self._failures += 1

        self._alerts.raise_alert(
            key="dns",
            title="DNS resolution failing",
            message="No test hostname could be resolved; the configured DNS servers "
            "may be unreachable",
            severity=SEVERITY_CRITICAL,
            category="network",
            servers=self._dns.servers(),
        )

    @property
    def working(self) -> bool:
        """Whether resolution worked at the last poll."""
        return bool(self.value)

    @property
    def latency_ms(self) -> float | None:
        """Average resolution latency at the last poll."""
        return self._last_latency

    def summary(self) -> dict[str, Any]:
        """A compact summary of resolver health."""
        return {
            "working": self.working,
            "average_ms": self._last_latency,
            "servers": self._dns.servers(),
            "failures": self._failures,
            **self.statistics(),
        }
