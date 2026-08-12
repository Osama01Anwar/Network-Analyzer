"""
Packet capture.

Re-exports :class:`~services.scapy_service.ScapyService` under the name
the project structure uses. The implementation lives in the service
layer, where the scapy dependency and its privilege requirements are
isolated behind an availability check.

Capture needs Administrator *and* Npcap. Check
:meth:`~services.scapy_service.ScapyService.available` before offering
it, and show :meth:`~services.scapy_service.ScapyService.unavailable_reason`
when it is not.
"""

from __future__ import annotations

from services.scapy_service import CaptureSession, PacketSummary, ScapyService

#: The capture implementation, named for this module's role.
PacketCapture = ScapyService

__all__ = [
    "PacketCapture",
    "ScapyService",
    "CaptureSession",
    "PacketSummary",
]
