"""
Plain-text export.

Has no ``*_report.py`` counterpart, since the spec does not list a text
format; it is kept because a plain-text report is the one thing that can
be pasted into a support ticket or an email without conversion.
"""

from __future__ import annotations

from typing import Any, ClassVar

from models.report import Report
from reports.exporter import BaseExporter, register

WIDTH = 78


@register
class TextExporter(BaseExporter):
    """Renders a report as fixed-width plain text."""

    format_name: ClassVar[str] = "txt"
    extension: ClassVar[str] = "txt"

    @staticmethod
    def _rule(character: str = "-") -> str:
        """A horizontal rule the width of the report."""
        return character * WIDTH

    def _table(self, columns: list[str], rows: list[dict[str, Any]]) -> list[str]:
        """
        Render rows as an aligned text table.

        Column widths are computed from the content so values are not
        truncated, which matters because addresses and adapter names are
        the fields most often copied out of these reports.
        """
        widths = {
            column: max(len(column), *(len(self.flatten(row.get(column))) for row in rows))
            for column in columns
        }

        header = "  ".join(column.ljust(widths[column]) for column in columns)

        lines = [header, "  ".join("-" * widths[column] for column in columns)]

        for row in rows:
            lines.append(
                "  ".join(self.flatten(row.get(column)).ljust(widths[column]) for column in columns)
            )

        return lines

    def render(self, report: Report) -> str:
        """Render the whole report as plain text."""
        lines: list[str] = [
            self._rule("="),
            report.title.center(WIDTH),
            self._rule("="),
            f"Generated : {report.generated_at:%Y-%m-%d %H:%M:%S}",
            f"Host      : {report.hostname}",
            f"Generator : {report.generator}",
            "",
        ]

        if report.summary:
            lines.append("SUMMARY")
            lines.append(self._rule())

            width = max(len(key) for key in report.summary)

            for key, value in report.summary.items():
                lines.append(f"  {key.ljust(width)} : {self.flatten(value)}")

            lines.append("")

        for section in report.sections:
            lines.append(section.title.upper())
            lines.append(self._rule())

            if section.description:
                lines.extend([section.description, ""])

            if section.data:
                width = max(len(key) for key in section.data)

                for key, value in section.data.items():
                    lines.append(f"  {key.ljust(width)} : {self.flatten(value)}")

                lines.append("")

            if section.rows:
                lines.extend(self._table(section.columns, section.rows))
                lines.append("")

            if section.is_empty:
                lines.extend(["  (no data)", ""])

        lines.append(self._rule("="))

        return "\n".join(lines) + "\n"
