"""
Internet speed testing, backed by ``speedtest-cli``.

Keeps a bounded result history so the dashboard and reports can show
trends rather than a single reading.
"""

from __future__ import annotations

import time
from datetime import datetime
from statistics import mean, pstdev

import speedtest
from rich.table import Table

# Defined in models/ so exporters and reports can consume results
# without importing this manager and its network work.
from models.speedtest import SpeedTestResult

__all__ = ["SpeedTestManager", "SpeedTestResult"]


class SpeedTestManager:
    """
    Internet speed test manager.
    """

    def __init__(self) -> None:
        self._history: list[SpeedTestResult] = []

    @staticmethod
    def _mbps(bits: float) -> float:
        """
        Convert bits/sec to Mbps.
        """
        return round(bits / 1_000_000, 2)

    def run(self) -> SpeedTestResult:
        """
        Execute a speed test.
        """
        tester = speedtest.Speedtest()

        start = time.perf_counter()

        tester.get_best_server()

        download = tester.download()
        upload = tester.upload(pre_allocate=False)

        elapsed = time.perf_counter() - start

        server = tester.results.server
        client = tester.results.client

        result = SpeedTestResult(
            timestamp=datetime.now(),
            download_mbps=self._mbps(download),
            upload_mbps=self._mbps(upload),
            ping_ms=round(
                tester.results.ping,
                2,
            ),
            server_name=server.get("name", ""),
            server_country=server.get("country", ""),
            sponsor=server.get("sponsor", ""),
            isp=client.get("isp", ""),
            external_ip=client.get("ip", ""),
            bytes_received=int(download / 8),
            bytes_sent=int(upload / 8),
            elapsed_seconds=round(elapsed, 2),
        )

        self._history.append(result)

        return result

    def latest(self) -> SpeedTestResult | None:
        """
        Return the most recent test.
        """
        if not self._history:
            return None

        return self._history[-1]

    def history(self) -> list[SpeedTestResult]:
        """
        Return all completed tests.
        """
        return list(self._history)

    def clear(self) -> None:
        """
        Clear history.
        """
        self._history.clear()

    def table(self) -> Table:
        """
        Build a Rich table for the latest result.
        """
        result = self.latest()

        table = Table(title="Internet Speed Test")

        table.add_column("Metric")
        table.add_column("Value")

        if result is None:
            table.add_row("Status", "No results")
            return table

        rows = (
            ("Download", f"{result.download_mbps:.2f} Mbps"),
            ("Upload", f"{result.upload_mbps:.2f} Mbps"),
            ("Ping", f"{result.ping_ms:.2f} ms"),
            ("ISP", result.isp),
            ("Server", result.server_name),
            ("Country", result.server_country),
            ("Sponsor", result.sponsor),
            ("Public IP", result.external_ip),
            ("Duration", f"{result.elapsed_seconds:.2f} s"),
        )

        for key, value in rows:
            table.add_row(key, value)

        return table

    def download_rating(self) -> str:
        """
        Return a qualitative download speed rating.
        """
        result = self.latest()

        if result is None:
            return "Unknown"

        speed = result.download_mbps

        if speed >= 1000:
            return "Excellent"

        if speed >= 500:
            return "Very Good"

        if speed >= 100:
            return "Good"

        if speed >= 25:
            return "Fair"

        if speed >= 10:
            return "Poor"

        return "Very Poor"

    def upload_rating(self) -> str:
        """
        Return a qualitative upload speed rating.
        """
        result = self.latest()

        if result is None:
            return "Unknown"

        speed = result.upload_mbps

        if speed >= 500:
            return "Excellent"

        if speed >= 100:
            return "Very Good"

        if speed >= 50:
            return "Good"

        if speed >= 10:
            return "Fair"

        if speed >= 5:
            return "Poor"

        return "Very Poor"

    def connection_grade(self) -> str:
        """
        Return an overall connection grade.
        """
        result = self.latest()

        if result is None:
            return "Unknown"

        if result.download_mbps >= 500 and result.upload_mbps >= 100 and result.ping_ms <= 20:
            return "A+"

        if result.download_mbps >= 200 and result.upload_mbps >= 50 and result.ping_ms <= 35:
            return "A"

        if result.download_mbps >= 100 and result.upload_mbps >= 25:
            return "B"

        if result.download_mbps >= 50:
            return "C"

        if result.download_mbps >= 10:
            return "D"

        return "F"

    def estimated_jitter(self) -> float | None:
        """
        Estimate jitter from historical ping values.
        """
        if len(self._history) < 2:
            return None

        pings = [result.ping_ms for result in self._history]

        return round(pstdev(pings), 2)

    def average_download(self) -> float | None:
        """
        Return the average download speed.
        """
        if not self._history:
            return None
        return round(
            mean(result.download_mbps for result in self._history),
            2,
        )

    def average_upload(self) -> float | None:
        """
        Return the average upload speed.
        """
        if not self._history:
            return None
        return round(
            mean(result.upload_mbps for result in self._history),
            2,
        )

    def average_ping(self) -> float | None:
        """
        Return the average ping.
        """
        if not self._history:
            return None
        return round(
            mean(result.ping_ms for result in self._history),
            2,
        )

    def fastest_download(self) -> SpeedTestResult | None:
        """
        Return the fastest download result.
        """
        if not self._history:
            return None
        return max(
            self._history,
            key=lambda result: result.download_mbps,
        )

    def fastest_upload(self) -> SpeedTestResult | None:
        """
        Return the fastest upload result.
        """
        if not self._history:
            return None
        return max(
            self._history,
            key=lambda result: result.upload_mbps,
        )

    def lowest_ping(self) -> SpeedTestResult | None:
        """
        Return the result with the lowest latency.
        """
        if not self._history:
            return None

        return min(
            self._history,
            key=lambda result: result.ping_ms,
        )

    def history_table(self) -> Table:
        """
        Build a Rich table containing all recorded speed tests.
        """
        table = Table(title="Speed Test History")

        table.add_column("Time")
        table.add_column("Download")
        table.add_column("Upload")
        table.add_column("Ping")
        table.add_column("Server")
        table.add_column("ISP")

        for result in self._history:
            table.add_row(
                result.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                f"{result.download_mbps:.2f} Mbps",
                f"{result.upload_mbps:.2f} Mbps",
                f"{result.ping_ms:.2f} ms",
                result.server_name,
                result.isp,
            )

        return table

    def statistics(self) -> dict[str, float | int | None]:
        """
        Return aggregate statistics for recorded tests.
        """
        if not self._history:
            return {
                "tests": 0,
                "average_download": None,
                "average_upload": None,
                "average_ping": None,
                "best_download": None,
                "best_upload": None,
                "lowest_ping": None,
            }

        best_download = self.fastest_download()
        best_upload = self.fastest_upload()
        lowest_ping = self.lowest_ping()

        return {
            "tests": len(self._history),
            "average_download": self.average_download(),
            "average_upload": self.average_upload(),
            "average_ping": self.average_ping(),
            "best_download": (best_download.download_mbps if best_download else None),
            "best_upload": (best_upload.upload_mbps if best_upload else None),
            "lowest_ping": (lowest_ping.ping_ms if lowest_ping else None),
            "estimated_jitter": self.estimated_jitter(),
        }

    def summary(self) -> dict[str, object]:
        """
        Return a concise summary of the latest result.
        """
        result = self.latest()

        if result is None:
            return {
                "available": False,
            }

        return {
            "available": True,
            "download_mbps": result.download_mbps,
            "upload_mbps": result.upload_mbps,
            "ping_ms": result.ping_ms,
            "grade": self.connection_grade(),
            "download_rating": self.download_rating(),
            "upload_rating": self.upload_rating(),
            "server": result.server_name,
            "isp": result.isp,
        }

    def export(self) -> dict[str, object]:
        """
        Export all results in a serializable format.
        """
        return {
            "summary": self.summary(),
            "statistics": self.statistics(),
            "history": [
                {
                    "timestamp": result.timestamp.isoformat(),
                    "download_mbps": result.download_mbps,
                    "upload_mbps": result.upload_mbps,
                    "ping_ms": result.ping_ms,
                    "server_name": result.server_name,
                    "server_country": result.server_country,
                    "sponsor": result.sponsor,
                    "isp": result.isp,
                    "external_ip": result.external_ip,
                    "bytes_received": result.bytes_received,
                    "bytes_sent": result.bytes_sent,
                    "elapsed_seconds": result.elapsed_seconds,
                }
                for result in self._history
            ],
        }

    def download_trend(self) -> str:
        """
        Determine the overall download speed trend.
        """
        if len(self._history) < 2:
            return "Stable"

        first = self._history[0].download_mbps
        last = self._history[-1].download_mbps

        if last > first * 1.05:
            return "Improving"

        if last < first * 0.95:
            return "Declining"

        return "Stable"

    def upload_trend(self) -> str:
        """
        Determine the overall upload speed trend.
        """
        if len(self._history) < 2:
            return "Stable"

        first = self._history[0].upload_mbps
        last = self._history[-1].upload_mbps

        if last > first * 1.05:
            return "Improving"

        if last < first * 0.95:
            return "Declining"

        return "Stable"

    def ping_trend(self) -> str:
        """
        Determine the overall latency trend.
        """
        if len(self._history) < 2:
            return "Stable"

        first = self._history[0].ping_ms
        last = self._history[-1].ping_ms

        if last < first * 0.95:
            return "Improving"

        if last > first * 1.05:
            return "Declining"

        return "Stable"

    def run_all(self) -> dict[str, object]:
        """
        Execute a speed test and return a complete report.
        """
        self.run()

        return {
            "summary": self.summary(),
            "statistics": self.statistics(),
            "trends": {
                "download": self.download_trend(),
                "upload": self.upload_trend(),
                "ping": self.ping_trend(),
            },
            "history": self.export()["history"],
        }

    def latest_table(self) -> Table:
        """
        Alias for the latest result table.
        """
        return self.table()

    def has_results(self) -> bool:
        """
        Return True if at least one test has been recorded.
        """
        return bool(self._history)

    def __iter__(self):
        """
        Iterate over recorded results.
        """
        return iter(self._history)

    def __len__(self) -> int:
        """
        Return the number of recorded tests.
        """
        return len(self._history)

    def __getitem__(self, index: int) -> SpeedTestResult:
        """
        Return a recorded result by index.
        """
        return self._history[index]

    def __contains__(self, item: SpeedTestResult) -> bool:
        """
        Return True if the specified result exists in history.
        """
        return item in self._history

    def __bool__(self) -> bool:
        """
        Truthiness reflects whether any results are available.
        """
        return self.has_results()

    def __repr__(self) -> str:
        latest = self.latest()

        if latest is None:
            return f"{self.__class__.__name__}" "(tests=0)"

        return (
            f"{self.__class__.__name__}("
            f"tests={len(self._history)}, "
            f"download={latest.download_mbps:.2f} Mbps, "
            f"upload={latest.upload_mbps:.2f} Mbps, "
            f"ping={latest.ping_ms:.2f} ms)"
        )
