"""
Internet availability monitoring.

Tracks whether the machine can actually reach the internet, as distinct
from merely having a link and an address.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from core.alert_manager import AlertManager, alert_manager
from core.event_bus import EventBus
from core.logger import Logger
from monitoring.watcher import BaseWatcher
from services.requests_service import RequestsService

logger = Logger.get(__name__)

INTERNET_CHANGED = "internet.changed"


class InternetListener(BaseWatcher[bool]):
    """
    Watches internet reachability.

    A single failed probe is not treated as an outage. Wi-Fi roaming, a
    DHCP renewal or a momentarily busy endpoint all produce one-off
    failures, and alerting on each would train the user to ignore the
    alerts. The configured number of consecutive failures must accumulate
    first -- but the *recovery* is reported immediately, since a return
    to service needs no corroboration.
    """

    event_name = INTERNET_CHANGED
    label = "internet availability"

    def __init__(
        self,
        interval: float = 10.0,
        service: RequestsService | None = None,
        alerts: AlertManager | None = None,
        bus: EventBus | None = None,
    ) -> None:
        super().__init__(interval=interval, bus=bus)

        self._requests = RequestsService() if service is None else service
        self._alerts = alert_manager if alerts is None else alerts

        self._consecutive_down = 0
        self._outages = 0
        self._down_since: datetime | None = None
        self._last_outage_seconds: float | None = None

    def read(self) -> bool:
        """Probe whether the internet is reachable."""
        available = self._requests.is_internet_available()

        if available:
            self._consecutive_down = 0
        else:
            self._consecutive_down += 1

        return available

    def describe(self, previous: bool | None, current: bool | None) -> str:
        """Describe the transition, including outage duration on recovery."""
        if current:
            if self._last_outage_seconds is not None:
                return f"internet restored after {self._last_outage_seconds:.0f}s"

            return "internet restored"

        return "internet unavailable"

    def poll(self) -> bool | None:
        """
        Poll, then evaluate the outage alert.

        The alert is evaluated on *every* poll rather than only on
        transitions. ``on_change`` fires when availability flips, and at
        that instant exactly one probe has failed -- so a configured
        threshold of two consecutive failures could never be reached and
        the alert would never fire at all. Counting on each poll is what
        makes ``consecutive_failures_before_alert`` mean anything.
        """
        value = super().poll()

        if value is False:
            self._alerts.internet_lost(self._consecutive_down)

        return value

    def on_change(self, previous: bool | None, current: bool | None) -> None:
        """Record outage bookkeeping and clear the alert on recovery."""
        if current:
            if self._down_since is not None:
                self._last_outage_seconds = (datetime.now() - self._down_since).total_seconds()
                self._down_since = None

            self._alerts.internet_restored()

            return

        self._outages += 1
        self._down_since = datetime.now()

    @property
    def available(self) -> bool:
        """Whether the internet was reachable at the last poll."""
        return bool(self.value)

    @property
    def outage_seconds(self) -> float | None:
        """How long the current outage has lasted, or ``None`` if online."""
        if self._down_since is None:
            return None

        return (datetime.now() - self._down_since).total_seconds()

    def summary(self) -> dict[str, Any]:
        """A compact summary of connectivity."""
        return {
            "available": self.available,
            "outages": self._outages,
            "consecutive_failures": self._consecutive_down,
            "outage_seconds": self.outage_seconds,
            "last_outage_seconds": self._last_outage_seconds,
            **self.statistics(),
        }
