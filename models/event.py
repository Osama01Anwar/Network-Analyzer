from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class Event:
    """
    Represents an application event.
    """

    name: str

    message: str

    source: str

    severity: str = "INFO"

    data: dict[str, Any] = field(default_factory=dict)

    timestamp: datetime = field(default_factory=datetime.now)

    def as_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "name": self.name,
            "message": self.message,
            "source": self.source,
            "severity": self.severity,
            "data": self.data,
        }

    def __str__(self) -> str:
        return (
            f"[{self.timestamp:%Y-%m-%d %H:%M:%S}] "
            f"{self.severity} "
            f"{self.source}: "
            f"{self.message}"
        )
