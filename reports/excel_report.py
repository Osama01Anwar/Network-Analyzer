"""
Excel export.

Each report section becomes its own worksheet, which is the format's real
advantage over CSV: a reader can sort and filter adapters independently
of devices.
"""

from __future__ import annotations

import io
import re
from typing import ClassVar

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

from models.report import Report
from reports.exporter import BaseExporter, register

HEADER_FILL = PatternFill("solid", start_color="FF0B6BCB")
HEADER_FONT = Font(color="FFFFFFFF", bold=True)
TITLE_FONT = Font(size=13, bold=True)

#: Excel forbids these in sheet names, and caps names at 31 characters.
_INVALID_SHEET_CHARS = re.compile(r"[\\/*?:\[\]]")
MAX_SHEET_NAME = 31
MAX_COLUMN_WIDTH = 60


@register
class ExcelExporter(BaseExporter):
    """Renders a report as an .xlsx workbook."""

    format_name: ClassVar[str] = "xlsx"
    extension: ClassVar[str] = "xlsx"
    binary: ClassVar[bool] = True

    @staticmethod
    def _sheet_name(title: str, used: set[str]) -> str:
        """
        Build a valid, unique worksheet name.

        Excel rejects several characters and silently truncates past 31,
        which would collide two long section titles into one sheet and
        lose data.
        """
        cleaned = _INVALID_SHEET_CHARS.sub("-", title).strip() or "Sheet"
        name = cleaned[:MAX_SHEET_NAME]

        if name not in used:
            used.add(name)

            return name

        for index in range(2, 100):
            suffix = f" ({index})"
            candidate = f"{name[: MAX_SHEET_NAME - len(suffix)]}{suffix}"

            if candidate not in used:
                used.add(candidate)

                return candidate

        used.add(cleaned[:MAX_SHEET_NAME])

        return cleaned[:MAX_SHEET_NAME]

    @staticmethod
    def _autofit(sheet: Worksheet) -> None:
        """Widen columns to fit their content, within a sensible cap."""
        widths: dict[int, int] = {}

        for row in sheet.iter_rows():
            for cell in row:
                if cell.value is None:
                    continue

                longest = max(len(line) for line in str(cell.value).split("\n"))
                widths[cell.column] = max(widths.get(cell.column, 0), longest)

        for column, width in widths.items():
            sheet.column_dimensions[get_column_letter(column)].width = min(
                width + 2, MAX_COLUMN_WIDTH
            )

    def render(self, report: Report) -> bytes:
        """Render the report as an xlsx workbook."""
        workbook = Workbook()
        used: set[str] = set()

        overview = workbook.active
        overview.title = self._sheet_name("Overview", used)

        overview.append([report.title])
        overview["A1"].font = TITLE_FONT
        overview.append(["Generated", report.generated_at.strftime("%Y-%m-%d %H:%M:%S")])
        overview.append(["Host", report.hostname])
        overview.append(["Generator", report.generator])
        overview.append([])

        if report.summary:
            overview.append(["Summary"])
            overview[f"A{overview.max_row}"].font = TITLE_FONT

            for key, value in report.summary.items():
                overview.append([key, self.flatten(value)])

        self._autofit(overview)

        for section in report.sections:
            sheet = workbook.create_sheet(self._sheet_name(section.title, used))

            sheet.append([section.title])
            sheet["A1"].font = TITLE_FONT

            if section.description:
                sheet.append([section.description])

            sheet.append([])

            if section.data:
                for key, value in section.data.items():
                    sheet.append([key, self.flatten(value)])

                sheet.append([])

            if section.rows:
                columns = section.columns
                header_row = sheet.max_row + 1

                sheet.append(columns)

                for index in range(1, len(columns) + 1):
                    cell = sheet.cell(row=header_row, column=index)
                    cell.fill = HEADER_FILL
                    cell.font = HEADER_FONT
                    cell.alignment = Alignment(horizontal="left")

                for row in section.rows:
                    sheet.append([self.flatten(row.get(column)) for column in columns])

                # Freeze the header so long device lists stay readable.
                sheet.freeze_panes = sheet.cell(row=header_row + 1, column=1)
                sheet.auto_filter.ref = (
                    f"A{header_row}:{get_column_letter(len(columns))}{sheet.max_row}"
                )

            self._autofit(sheet)

        buffer = io.BytesIO()
        workbook.save(buffer)

        return buffer.getvalue()
