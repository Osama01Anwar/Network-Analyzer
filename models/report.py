"""
Report models.

A :class:`Report` is the format-neutral payload that every exporter in
:mod:`reports` consumes. Collecting the data once and rendering it many
ways is what lets JSON, CSV, Excel, HTML, PDF and TXT output stay
consistent with each other.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from utils.constants import APP_NAME, APP_VERSION


@dataclass(slots=True)
class ReportSection:
    """
    One titled section of a report.

    ``rows`` holds tabular data and ``data`` holds free-form key/value
    detail. A section may use either or both: the CSV and Excel exporters
    render ``rows``, while HTML and PDF render both.
    """

    title: str
    description: str = ""
    rows: list[dict[str, Any]] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)

    @property
    def columns(self) -> list[str]:
        """
        Column names across every row, in first-seen order.

        Derived from all rows rather than the first, because sections
        built from heterogeneous sources may not have identical keys and
        a missing column would silently drop data from the export.
        """
        seen: dict[str, None] = {}

        for row in self.rows:
            for key in row:
                seen.setdefault(key, None)

        return list(seen)

    @property
    def is_empty(self) -> bool:
        """Whether this section carries no data at all."""
        return not self.rows and not self.data

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "title": self.title,
            "description": self.description,
            "columns": self.columns,
            "rows": self.rows,
            "data": self.data,
        }


@dataclass(slots=True)
class Report:
    """A complete report, ready to be handed to any exporter."""

    title: str = "Network Analysis Report"
    generated_at: datetime = field(default_factory=datetime.now)
    hostname: str = ""
    generator: str = f"{APP_NAME} {APP_VERSION}"
    summary: dict[str, Any] = field(default_factory=dict)
    sections: list[ReportSection] = field(default_factory=list)

    def add_section(
        self,
        title: str,
        rows: list[dict[str, Any]] | None = None,
        data: dict[str, Any] | None = None,
        description: str = "",
    ) -> ReportSection:
        """
        Append a section and return it.

        Args:
            title: Section heading.
            rows: Tabular data.
            data: Free-form key/value detail.
            description: Optional explanatory text.
        """
        section = ReportSection(
            title=title,
            description=description,
            rows=rows or [],
            data=data or {},
        )

        self.sections.append(section)

        return section

    def section(self, title: str) -> ReportSection | None:
        """Return the section with the given title, if present."""
        for section in self.sections:
            if section.title == title:
                return section

        return None

    @property
    def is_empty(self) -> bool:
        """Whether every section is empty."""
        return all(section.is_empty for section in self.sections)

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "title": self.title,
            "generated_at": self.generated_at.isoformat(),
            "hostname": self.hostname,
            "generator": self.generator,
            "summary": self.summary,
            "sections": [section.as_dict() for section in self.sections],
        }

    def __len__(self) -> int:
        return len(self.sections)

    def __iter__(self) -> Any:
        return iter(self.sections)

    def __str__(self) -> str:
        return (
            f"{self.title} ({len(self.sections)} sections, "
            f"generated {self.generated_at:%Y-%m-%d %H:%M:%S})"
        )
