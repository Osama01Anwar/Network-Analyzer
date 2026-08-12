"""
Packet capture and raw-frame operations, backed by scapy.

Everything here needs Administrator rights *and* a packet-capture driver
(Npcap), neither of which can be assumed. scapy is therefore imported
lazily and every entry point checks availability first, so a machine
without Npcap gets a clear explanation instead of an exception from deep
inside the library.

Use :meth:`ScapyService.available` before offering any of this in a UI,
and :meth:`ScapyService.unavailable_reason` to tell the user what to fix.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from config import CAPTURE_DIR
from core.logger import Logger
from models.device import NetworkDevice
from utils.converters import filename_timestamp
from utils.exceptions import DependencyMissingError
from utils.permissions import can_capture_packets, missing_capture_reason

logger = Logger.get(__name__)

__all__ = ["ScapyService", "PacketSummary", "CaptureSession"]


@dataclass(slots=True)
class PacketSummary:
    """A captured packet reduced to the fields worth displaying."""

    timestamp: datetime
    length: int
    protocol: str = ""
    source: str = ""
    destination: str = ""
    source_port: int | None = None
    destination_port: int | None = None
    info: str = ""

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "length": self.length,
            "protocol": self.protocol,
            "source": self.source,
            "destination": self.destination,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "info": self.info,
        }

    def __str__(self) -> str:
        source = f"{self.source}:{self.source_port}" if self.source_port else self.source
        target = (
            f"{self.destination}:{self.destination_port}"
            if self.destination_port
            else self.destination
        )

        return f"{self.protocol:<6} {source} -> {target} ({self.length} B)"


@dataclass(slots=True)
class CaptureSession:
    """Statistics for one capture run."""

    started_at: datetime = field(default_factory=datetime.now)
    ended_at: datetime | None = None
    packets: list[PacketSummary] = field(default_factory=list)
    interface: str = ""
    filter_expression: str = ""
    saved_to: Path | None = None

    @property
    def count(self) -> int:
        """Number of packets captured."""
        return len(self.packets)

    @property
    def total_bytes(self) -> int:
        """Total bytes captured."""
        return sum(packet.length for packet in self.packets)

    @property
    def duration_seconds(self) -> float:
        """How long the capture ran."""
        end = self.ended_at or datetime.now()

        return (end - self.started_at).total_seconds()

    def protocol_breakdown(self) -> dict[str, int]:
        """Packet counts by protocol, most frequent first."""
        counts: dict[str, int] = {}

        for packet in self.packets:
            counts[packet.protocol] = counts.get(packet.protocol, 0) + 1

        return dict(sorted(counts.items(), key=lambda item: item[1], reverse=True))

    def top_talkers(self, limit: int = 10) -> dict[str, int]:
        """Byte totals per source address, busiest first."""
        totals: dict[str, int] = {}

        for packet in self.packets:
            if packet.source:
                totals[packet.source] = totals.get(packet.source, 0) + packet.length

        ordered = sorted(totals.items(), key=lambda item: item[1], reverse=True)

        return dict(ordered[:limit])

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "started_at": self.started_at.isoformat(),
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
            "duration_seconds": round(self.duration_seconds, 2),
            "interface": self.interface,
            "filter": self.filter_expression,
            "packets": self.count,
            "total_bytes": self.total_bytes,
            "protocols": self.protocol_breakdown(),
            "top_talkers": self.top_talkers(),
            "saved_to": str(self.saved_to) if self.saved_to else None,
        }


class ScapyService:
    """
    Packet capture, ARP operations and raw-frame helpers.

    Capture runs on a background thread so the dashboard stays responsive.
    Use :meth:`start_capture` / :meth:`stop_capture` for live work, or
    :meth:`capture` for a bounded, blocking run.
    """

    def __init__(self) -> None:
        self._session: CaptureSession | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()

    # -- availability -----------------------------------------------------

    @staticmethod
    def available() -> bool:
        """Whether packet capture is possible right now."""
        if not can_capture_packets():
            return False

        return _load_scapy() is not None

    @staticmethod
    def unavailable_reason() -> str:
        """
        Why capture is unavailable, or an empty string if it is available.

        Intended to be shown to the user verbatim.
        """
        if not can_capture_packets():
            return missing_capture_reason()

        if _load_scapy() is None:
            return "scapy could not be imported"

        return ""

    def _require(self) -> Any:
        """
        Return the scapy module, raising if capture is unavailable.

        Raises:
            DependencyMissingError: If elevation or Npcap is missing.
        """
        reason = self.unavailable_reason()

        if reason:
            raise DependencyMissingError(f"Packet capture unavailable: {reason}")

        return _load_scapy()

    # -- interfaces -------------------------------------------------------

    def interfaces(self) -> list[str]:
        """
        Return the interface names scapy can capture on.

        Returns an empty list rather than raising when scapy is missing,
        so a UI can populate a picker without a guard.
        """
        scapy = _load_scapy()

        if scapy is None:
            return []

        try:
            return [str(name) for name in scapy.get_if_list()]
        except Exception as exc:
            logger.debug("Could not enumerate capture interfaces: %s", exc)

            return []

    # -- capture ----------------------------------------------------------

    @staticmethod
    def _summarize(packet: Any) -> PacketSummary:
        """Reduce a scapy packet to a :class:`PacketSummary`."""
        scapy = _load_scapy()

        summary = PacketSummary(
            timestamp=datetime.now(),
            length=len(packet),
        )

        if scapy is None:
            return summary

        if packet.haslayer(scapy.IP):
            layer = packet[scapy.IP]
            summary.source = layer.src
            summary.destination = layer.dst
            summary.protocol = "IP"
        elif packet.haslayer(scapy.IPv6):
            layer = packet[scapy.IPv6]
            summary.source = layer.src
            summary.destination = layer.dst
            summary.protocol = "IPv6"
        elif packet.haslayer(scapy.ARP):
            layer = packet[scapy.ARP]
            summary.source = layer.psrc
            summary.destination = layer.pdst
            summary.protocol = "ARP"

        if packet.haslayer(scapy.TCP):
            layer = packet[scapy.TCP]
            summary.protocol = "TCP"
            summary.source_port = int(layer.sport)
            summary.destination_port = int(layer.dport)
            summary.info = str(layer.flags)
        elif packet.haslayer(scapy.UDP):
            layer = packet[scapy.UDP]
            summary.protocol = "UDP"
            summary.source_port = int(layer.sport)
            summary.destination_port = int(layer.dport)
        elif packet.haslayer(scapy.ICMP):
            summary.protocol = "ICMP"

        return summary

    def capture(
        self,
        count: int = 100,
        timeout: float = 30.0,
        interface: str | None = None,
        filter_expression: str = "",
    ) -> CaptureSession:
        """
        Capture packets, blocking until the count or timeout is reached.

        Args:
            count: Maximum packets to capture. ``0`` means unlimited.
            timeout: Seconds to capture for.
            interface: Interface to capture on. Defaults to scapy's choice.
            filter_expression: A BPF filter, e.g. ``"tcp port 443"``.

        Returns:
            The completed :class:`CaptureSession`.

        Raises:
            DependencyMissingError: If elevation or Npcap is missing.
        """
        scapy = self._require()

        session = CaptureSession(
            interface=interface or "",
            filter_expression=filter_expression,
        )

        try:
            packets = scapy.sniff(
                count=count,
                timeout=timeout,
                iface=interface,
                filter=filter_expression or None,
            )
        except Exception as exc:
            logger.error("Packet capture failed: %s", exc)
            session.ended_at = datetime.now()

            return session

        session.packets = [self._summarize(packet) for packet in packets]
        session.ended_at = datetime.now()

        logger.info("Captured %s packets in %.1fs", session.count, session.duration_seconds)

        return session

    def start_capture(
        self,
        interface: str | None = None,
        filter_expression: str = "",
        on_packet: Callable[[PacketSummary], None] | None = None,
    ) -> None:
        """
        Begin capturing on a background thread.

        Args:
            interface: Interface to capture on.
            filter_expression: A BPF filter.
            on_packet: Called for each packet as it arrives.

        Raises:
            DependencyMissingError: If elevation or Npcap is missing.
        """
        scapy = self._require()

        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                logger.warning("A capture is already running")

                return

            self._stop.clear()
            self._session = CaptureSession(
                interface=interface or "",
                filter_expression=filter_expression,
            )

        session = self._session

        def handle(packet: Any) -> None:
            summary = self._summarize(packet)

            with self._lock:
                session.packets.append(summary)

            if on_packet is not None:
                try:
                    on_packet(summary)
                except Exception as exc:
                    logger.debug("Packet callback failed: %s", exc)

        def worker() -> None:
            try:
                scapy.sniff(
                    iface=interface,
                    filter=filter_expression or None,
                    prn=handle,
                    stop_filter=lambda _: self._stop.is_set(),
                    store=False,
                )
            except Exception as exc:
                logger.error("Live capture stopped: %s", exc)
            finally:
                with self._lock:
                    session.ended_at = datetime.now()

        self._thread = threading.Thread(target=worker, daemon=True, name="PacketCapture")
        self._thread.start()

        logger.info("Started packet capture on %s", interface or "the default interface")

    def stop_capture(self) -> CaptureSession | None:
        """
        Stop a running capture and return its session.

        Returns ``None`` if no capture was running.
        """
        self._stop.set()

        thread = self._thread

        if thread is not None:
            # scapy's stop_filter is only evaluated when a packet arrives,
            # so on an idle link the thread can outlive this call. It is a
            # daemon, so a bounded wait is correct rather than blocking
            # shutdown indefinitely.
            thread.join(timeout=3.0)

            if thread.is_alive():
                logger.debug("Capture thread still draining; it will exit on the next packet")

        with self._lock:
            session = self._session
            self._thread = None

        if session is not None:
            logger.info("Stopped capture after %s packets", session.count)

        return session

    @property
    def capturing(self) -> bool:
        """Whether a capture is currently running."""
        return self._thread is not None and self._thread.is_alive()

    @property
    def session(self) -> CaptureSession | None:
        """The current or most recent capture session."""
        return self._session

    def save(self, session: CaptureSession | None = None, name: str = "") -> Path | None:
        """
        Write a session's summary to ``captures/`` as JSON.

        The raw packets are not retained in memory, so this saves the
        summarised view rather than a pcap file.

        Args:
            session: Session to save. Defaults to the current one.
            name: Base filename. Defaults to a timestamp.

        Returns:
            The path written, or ``None`` if there was nothing to save.
        """
        import json

        target = session or self._session

        if target is None or not target.packets:
            return None

        CAPTURE_DIR.mkdir(parents=True, exist_ok=True)

        filename = f"{name or 'capture'}_{filename_timestamp()}.json"
        path = CAPTURE_DIR / filename

        payload = {
            **target.as_dict(),
            "packet_list": [packet.as_dict() for packet in target.packets],
        }

        try:
            path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except OSError as exc:
            logger.error("Could not save the capture: %s", exc)

            return None

        target.saved_to = path
        logger.info("Saved %s packets to %s", target.count, path.name)

        return path

    # -- ARP --------------------------------------------------------------

    def arp_sweep(self, network: str, timeout: float = 2.0) -> list[NetworkDevice]:
        """
        Sweep a subnet with ARP requests.

        More complete than an ICMP sweep, because a host cannot answer
        IP traffic without answering ARP, so firewalled devices still
        appear.

        Args:
            network: Target subnet in CIDR notation.
            timeout: Seconds to wait for replies.

        Raises:
            DependencyMissingError: If elevation or Npcap is missing.
        """
        scapy = self._require()

        request = scapy.Ether(dst="ff:ff:ff:ff:ff:ff") / scapy.ARP(pdst=network)

        try:
            answered, _ = scapy.srp(request, timeout=timeout, verbose=False)
        except Exception as exc:
            logger.error("ARP sweep of %s failed: %s", network, exc)

            return []

        return [
            NetworkDevice(ip=received.psrc, mac=received.hwsrc, discovery_method="arp")
            for _, received in answered
        ]


def _load_scapy() -> Any:
    """
    Import scapy on demand.

    Deferred because importing it emits a libpcap warning and costs about
    a second even when no capture is ever run.

    Returns:
        The ``scapy.all`` module, or ``None`` if it cannot be imported.
    """
    try:
        import scapy.all as scapy  # type: ignore[import]

        return scapy
    except (ImportError, OSError) as exc:
        logger.debug("scapy is unavailable: %s", exc)

        return None
