"""
Speed-test execution, wrapping ``speedtest-cli``.

Adds the measurements the spec requires but the library does not provide:
jitter and packet loss. ``speedtest-cli`` reports a single latency figure
with no variance, so jitter is measured separately from a burst of pings
to the chosen server.

The library is unmaintained and its servers intermittently reject
clients, so every entry point converts failures into
:class:`~utils.exceptions.SpeedTestError` with a usable message rather
than letting an opaque exception escape.
"""

from __future__ import annotations

import statistics
import time
from datetime import datetime
from typing import Any, Final

from core.logger import Logger
from models.speedtest import SpeedTestResult, SpeedTestServer
from utils.exceptions import NoServersError, SpeedTestError
from utils.helpers import run_command

logger = Logger.get(__name__)

#: Pings used to estimate jitter. Enough for a stable standard deviation
#: without adding noticeable time to the test.
JITTER_SAMPLES: Final = 10


class SpeedTestService:
    """
    Runs internet speed tests and measures link quality.

    Args:
        timeout: Seconds to allow for server discovery and setup.
        secure: Use HTTPS when talking to test servers.
    """

    def __init__(self, timeout: int = 30, secure: bool = True) -> None:
        self.timeout = timeout
        self.secure = secure

        self._client: Any = None

    def _connect(self) -> Any:
        """
        Build and cache a speedtest client.

        Raises:
            SpeedTestError: If the client could not be created, which
                usually means the service is unreachable.
        """
        if self._client is not None:
            return self._client

        try:
            import speedtest

            self._client = speedtest.Speedtest(secure=self.secure, timeout=self.timeout)
        except Exception as exc:
            raise SpeedTestError(f"Could not reach the speed-test service: {exc}") from exc

        return self._client

    def reset(self) -> None:
        """Discard the cached client so the next run re-discovers servers."""
        self._client = None

    # -- servers ----------------------------------------------------------

    def servers(self, limit: int = 10) -> list[SpeedTestServer]:
        """
        Return nearby test servers, closest first.

        Args:
            limit: Maximum number of servers to return.

        Raises:
            NoServersError: If no server could be found.
        """
        client = self._connect()

        try:
            client.get_servers()
            closest = client.get_closest_servers()
        except Exception as exc:
            raise NoServersError(f"No speed-test servers available: {exc}") from exc

        if not closest:
            raise NoServersError("No speed-test servers available")

        return [
            SpeedTestServer(
                id=str(server.get("id", "")),
                name=server.get("name", ""),
                country=server.get("country", ""),
                sponsor=server.get("sponsor", ""),
                host=server.get("host", ""),
                distance_km=round(server["d"], 1) if server.get("d") is not None else None,
                latency_ms=server.get("latency"),
            )
            for server in closest[:limit]
        ]

    def best_server(self) -> SpeedTestServer:
        """
        Select the fastest server by latency.

        Raises:
            NoServersError: If no server could be selected.
        """
        client = self._connect()

        try:
            client.get_servers()
            chosen = client.get_best_server()
        except Exception as exc:
            raise NoServersError(f"Could not select a speed-test server: {exc}") from exc

        return SpeedTestServer(
            id=str(chosen.get("id", "")),
            name=chosen.get("name", ""),
            country=chosen.get("country", ""),
            sponsor=chosen.get("sponsor", ""),
            host=chosen.get("host", ""),
            distance_km=round(chosen["d"], 1) if chosen.get("d") is not None else None,
            latency_ms=chosen.get("latency"),
        )

    # -- quality measurements ---------------------------------------------

    @staticmethod
    def measure_jitter(
        host: str,
        samples: int = JITTER_SAMPLES,
    ) -> tuple[float | None, float | None]:
        """
        Measure jitter and packet loss with a burst of pings.

        Jitter is the mean absolute difference between consecutive
        round-trip times -- the RFC 3550 definition -- not the standard
        deviation. Consecutive variation is what degrades voice and video
        calls; a link can have high deviation yet low jitter if latency
        drifts smoothly.

        Args:
            host: Target hostname or IP.
            samples: Number of echo requests to send.

        Returns:
            ``(jitter_ms, packet_loss_percent)``. Jitter is ``None`` when
            fewer than two replies arrived.
        """
        import re

        returncode, stdout, _ = run_command(
            ["ping", "-n", str(samples), host],
            timeout=samples * 2 + 10,
        )

        if returncode != 0 and not stdout:
            return None, None

        times = [float(value) for value in re.findall(r"[=<]\s*(\d+(?:\.\d+)?)\s*ms", stdout)]

        # Windows prints "Average = 12ms" in the summary block, which is
        # not a sample and would skew both figures if counted.
        replies = times[:samples]

        loss = round((samples - len(replies)) / samples * 100, 1) if samples else None

        if len(replies) < 2:
            return None, loss

        deltas = [abs(replies[i] - replies[i - 1]) for i in range(1, len(replies))]

        return round(statistics.fmean(deltas), 2), loss

    # -- full test --------------------------------------------------------

    def run(
        self,
        measure_quality: bool = True,
        server_id: str | None = None,
    ) -> SpeedTestResult:
        """
        Run a full speed test.

        Args:
            measure_quality: Also measure jitter and packet loss. Adds a
                few seconds.
            server_id: Pin the test to a specific server. Defaults to the
                lowest-latency one.

        Returns:
            The completed :class:`~models.speedtest.SpeedTestResult`.

        Raises:
            SpeedTestError: If the test could not be completed.
        """
        client = self._connect()
        started = time.perf_counter()

        try:
            client.get_servers([int(server_id)] if server_id else None)
            client.get_best_server()
        except Exception as exc:
            raise NoServersError(f"Could not select a speed-test server: {exc}") from exc

        try:
            download_bps = client.download()
            upload_bps = client.upload(pre_allocate=False)
        except Exception as exc:
            raise SpeedTestError(f"The speed test failed: {exc}") from exc

        elapsed = time.perf_counter() - started

        server = client.results.server or {}
        client_info = client.results.client or {}

        jitter: float | None = None
        loss: float | None = None

        if measure_quality:
            host = (server.get("host") or "").split(":")[0]

            if host:
                jitter, loss = self.measure_jitter(host)

        result = SpeedTestResult(
            timestamp=datetime.now(),
            download_mbps=round(download_bps / 1_000_000, 2),
            upload_mbps=round(upload_bps / 1_000_000, 2),
            ping_ms=round(client.results.ping, 2),
            server_id=str(server.get("id", "")),
            server_name=server.get("name", ""),
            server_country=server.get("country", ""),
            sponsor=server.get("sponsor", ""),
            server_distance_km=round(server["d"], 1) if server.get("d") is not None else None,
            isp=client_info.get("isp", ""),
            external_ip=client_info.get("ip", ""),
            bytes_received=int(client.results.bytes_received),
            bytes_sent=int(client.results.bytes_sent),
            elapsed_seconds=round(elapsed, 2),
            jitter_ms=jitter,
            packet_loss_percent=loss,
        )

        logger.info(
            "Speed test: %.2f Mbps down, %.2f Mbps up, %.1f ms",
            result.download_mbps,
            result.upload_mbps,
            result.ping_ms,
        )

        return result

    def ping_only(self) -> float | None:
        """
        Measure latency to the best server without a throughput test.

        Cheap enough to run on a schedule, unlike a full test.
        """
        try:
            return self.best_server().latency_ms
        except (SpeedTestError, NoServersError) as exc:
            logger.debug("Latency probe failed: %s", exc)

            return None
