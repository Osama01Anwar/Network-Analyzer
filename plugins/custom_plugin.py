"""
Template for a custom plugin.

Copy this file, rename the class, and implement :meth:`Plugin.collect`.
Anything returning a JSON-serialisable mapping can be folded into a
report or shown on the dashboard.

A plugin is deliberately a plain class rather than a registered entry
point: the value of this application is in what it measures, and a
plugin system that requires configuration before it runs is a barrier to
that.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ClassVar

from core.logger import Logger

logger = Logger.get(__name__)


class Plugin(ABC):
    """
    Base class for a plugin.

    Subclasses set :attr:`name` and implement :meth:`collect`.
    """

    name: ClassVar[str] = "custom"
    description: ClassVar[str] = ""

    def available(self) -> bool:
        """
        Whether this plugin can run on this machine.

        Override where the plugin depends on optional hardware or
        privileges, so the caller can skip it rather than collect an
        error.
        """
        return True

    @abstractmethod
    def collect(self) -> dict[str, Any]:
        """
        Gather this plugin's data.

        Returns:
            A JSON-serialisable mapping.
        """

    def safe_collect(self) -> dict[str, Any]:
        """
        Collect, converting any failure into a reported error.

        A plugin is third-party by nature; one raising must not take down
        the report that included it.
        """
        if not self.available():
            return {"available": False, "error": "not available on this machine"}

        try:
            data = self.collect()
        except Exception as exc:
            logger.warning("Plugin %r failed: %s", self.name, exc)

            return {"available": True, "error": str(exc)}

        return {"available": True, **data}

    def __repr__(self) -> str:
        return f"{type(self).__name__}(name={self.name!r})"


class ExamplePlugin(Plugin):
    """
    A worked example: counts established connections by remote country.

    Demonstrates composing existing managers rather than reimplementing
    anything -- which is how a plugin should be written.
    """

    name: ClassVar[str] = "traffic_geography"
    description: ClassVar[str] = "Where this machine's established connections terminate"

    def collect(self) -> dict[str, Any]:
        """Count established connections by the remote peer's country."""
        from core.process_network import ProcessNetworkManager
        from plugins.geoip import geoip

        remotes = list(ProcessNetworkManager().remote_hosts())

        if not remotes:
            return {"connections": 0, "countries": {}}

        # Bounded: geolocation is rate-limited, and the busiest handful
        # of peers is enough to characterise where traffic is going.
        countries = geoip.countries(remotes[:20])

        return {
            "connections": len(remotes),
            "countries": countries,
            "distinct_countries": len(countries),
        }


def run_all(plugins: list[Plugin] | None = None) -> dict[str, dict[str, Any]]:
    """
    Run several plugins and collect their results.

    Args:
        plugins: Plugins to run. Defaults to the example.

    Returns:
        Plugin name to its collected data.
    """
    selected = [ExamplePlugin()] if plugins is None else plugins

    return {plugin.name: plugin.safe_collect() for plugin in selected}
