"""
PDF export.

Built with reportlab's platypus flowables so tables paginate properly.
Long tables -- a device list or a routing table -- would otherwise run off
the first page and lose everything below the fold.
"""

from __future__ import annotations

import io
from typing import Any, ClassVar

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from models.report import Report
from reports.exporter import BaseExporter, register

ACCENT = colors.HexColor("#0B6BCB")
LINE = colors.HexColor("#DFE3E8")
MUTED = colors.HexColor("#5B6570")

#: Beyond this many columns a table is unreadable in portrait, so the
#: page is switched to landscape for the whole document.
LANDSCAPE_COLUMN_THRESHOLD = 6


@register
class PDFExporter(BaseExporter):
    """Renders a report as a paginated PDF."""

    format_name: ClassVar[str] = "pdf"
    extension: ClassVar[str] = "pdf"
    binary: ClassVar[bool] = True

    @staticmethod
    def _styles() -> dict[str, ParagraphStyle]:
        """Paragraph styles used throughout the document."""
        base = getSampleStyleSheet()

        return {
            "title": ParagraphStyle(
                "ReportTitle",
                parent=base["Title"],
                fontSize=19,
                spaceAfter=4,
                alignment=TA_LEFT,
            ),
            "meta": ParagraphStyle(
                "ReportMeta",
                parent=base["Normal"],
                fontSize=8.5,
                textColor=MUTED,
                spaceAfter=14,
            ),
            "heading": ParagraphStyle(
                "SectionHeading",
                parent=base["Heading2"],
                fontSize=12,
                textColor=ACCENT,
                spaceBefore=10,
                spaceAfter=6,
            ),
            "body": ParagraphStyle(
                "Body",
                parent=base["Normal"],
                fontSize=8.5,
                leading=11,
            ),
            "note": ParagraphStyle(
                "Note",
                parent=base["Normal"],
                fontSize=8.5,
                textColor=MUTED,
                spaceAfter=6,
            ),
        }

    def _key_values(self, data: dict[str, Any], styles: dict[str, Any]) -> Table:
        """Render a mapping as a two-column table."""
        rows = [
            [
                Paragraph(f"<b>{key}</b>", styles["body"]),
                Paragraph(self.flatten(value), styles["body"]),
            ]
            for key, value in data.items()
        ]

        table = Table(rows, colWidths=[45 * mm, None], hAlign="LEFT")
        table.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LINEBELOW", (0, 0), (-1, -2), 0.25, LINE),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )

        return table

    def _data_table(
        self,
        columns: list[str],
        rows: list[dict[str, Any]],
        styles: dict[str, Any],
    ) -> Table:
        """Render rows as a bordered, repeating-header table."""
        header = [Paragraph(f"<b>{column}</b>", styles["body"]) for column in columns]

        body = [
            [Paragraph(self.flatten(row.get(column)), styles["body"]) for column in columns]
            for row in rows
        ]

        table = Table([header, *body], repeatRows=1, hAlign="LEFT")
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), ACCENT),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("GRID", (0, 0), (-1, -1), 0.25, LINE),
                    (
                        "ROWBACKGROUNDS",
                        (0, 1),
                        (-1, -1),
                        [colors.white, colors.HexColor("#F6F7F9")],
                    ),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )

        return table

    def render(self, report: Report) -> bytes:
        """Render the report as a PDF."""
        styles = self._styles()

        widest = max(
            (len(section.columns) for section in report.sections),
            default=0,
        )

        pagesize = landscape(A4) if widest > LANDSCAPE_COLUMN_THRESHOLD else A4

        buffer = io.BytesIO()

        document = SimpleDocTemplate(
            buffer,
            pagesize=pagesize,
            leftMargin=15 * mm,
            rightMargin=15 * mm,
            topMargin=15 * mm,
            bottomMargin=15 * mm,
            title=report.title,
            author=report.generator,
        )

        story: list[Any] = [
            Paragraph(report.title, styles["title"]),
            Paragraph(
                f"{report.generated_at:%Y-%m-%d %H:%M:%S} &nbsp;·&nbsp; "
                f"{report.hostname} &nbsp;·&nbsp; {report.generator}",
                styles["meta"],
            ),
        ]

        if report.summary:
            story.append(Paragraph("Summary", styles["heading"]))
            story.append(self._key_values(report.summary, styles))
            story.append(Spacer(1, 8))

        for index, section in enumerate(report.sections):
            heading: list[Any] = [Paragraph(section.title, styles["heading"])]

            if section.description:
                heading.append(Paragraph(section.description, styles["note"]))

            # Keep a heading with the start of its content so a section
            # title never sits alone at the foot of a page.
            story.append(KeepTogether(heading))

            if section.data:
                story.append(self._key_values(section.data, styles))
                story.append(Spacer(1, 6))

            if section.rows:
                story.append(self._data_table(section.columns, section.rows, styles))

            if section.is_empty:
                story.append(Paragraph("No data.", styles["note"]))

            story.append(Spacer(1, 10))

            # Very long tables get their own page so they do not straddle
            # a break in the middle of a run of rows.
            if len(section.rows) > 25 and index < len(report.sections) - 1:
                story.append(PageBreak())

        document.build(story)

        return buffer.getvalue()
