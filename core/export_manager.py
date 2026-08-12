"""
Export orchestration.

Dispatches a :class:`~models.report.Report` to one or many formats. The
rendering itself lives in :mod:`reports`; this module owns format
resolution, batch behaviour and partial-failure policy.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from config import EXPORT_DIR, config
from core.logger import Logger
from models.report import Report
from reports.exporter import available_formats, get_exporter
from utils.exceptions import ExportError, UnsupportedFormatError

logger = Logger.get(__name__)


class ExportManager:
    """
    Writes reports to disk in one or more formats.

    Args:
        directory: Output directory. Defaults to ``exports/``.
    """

    def __init__(self, directory: Path | None = None) -> None:
        self.directory = directory or EXPORT_DIR

    @staticmethod
    def formats() -> list[str]:
        """Every export format this build supports."""
        return available_formats()

    @staticmethod
    def supports(format_name: str) -> bool:
        """Whether a format name is recognised."""
        return format_name.casefold() in available_formats()

    def export(
        self,
        report: Report,
        format_name: str | None = None,
        name: str = "",
        timestamped: bool | None = None,
    ) -> Path:
        """
        Export a report in one format.

        Args:
            report: The report to export.
            format_name: Target format. Defaults to the configured one.
            name: Base filename, without extension.
            timestamped: Append a timestamp. Defaults to the configured
                setting.

        Returns:
            The path written.

        Raises:
            UnsupportedFormatError: If the format is unknown.
            ExportError: If rendering or writing failed.
        """
        settings = config.settings.export

        target = (format_name or settings.default_format).casefold()
        stamp = settings.timestamp_filenames if timestamped is None else timestamped

        exporter = get_exporter(target, self.directory)

        return exporter.export(report, name=name, timestamped=stamp)

    def export_many(
        self,
        report: Report,
        formats: list[str],
        name: str = "",
        timestamped: bool | None = None,
    ) -> dict[str, Path]:
        """
        Export a report in several formats.

        One failing format does not abort the rest: a missing PDF font or
        a locked Excel file should not cost the user their JSON export
        too. Failures are logged and omitted from the result.

        Args:
            report: The report to export.
            formats: Format names to write.
            name: Base filename, without extension.
            timestamped: Append a timestamp to each filename.

        Returns:
            Format name to written path, for the formats that succeeded.

        Raises:
            ExportError: Only if *every* requested format failed.
        """
        written: dict[str, Path] = {}
        failures: dict[str, str] = {}

        for format_name in formats:
            try:
                written[format_name] = self.export(
                    report,
                    format_name,
                    name=name,
                    timestamped=timestamped,
                )
            except (ExportError, UnsupportedFormatError) as exc:
                failures[format_name] = str(exc)
                logger.error("Export to %s failed: %s", format_name, exc)

        if failures and not written:
            detail = "; ".join(f"{key}: {value}" for key, value in failures.items())

            raise ExportError(f"Every export failed -- {detail}")

        if failures:
            logger.warning(
                "Exported %s of %s formats; failed: %s",
                len(written),
                len(formats),
                ", ".join(failures),
            )

        return written

    def export_all(
        self,
        report: Report,
        name: str = "",
        timestamped: bool | None = None,
    ) -> dict[str, Path]:
        """Export a report in every supported format."""
        return self.export_many(report, self.formats(), name=name, timestamped=timestamped)

    def export_data(
        self,
        data: dict[str, Any],
        format_name: str = "json",
        name: str = "data",
        title: str = "Network Data Export",
    ) -> Path:
        """
        Export a raw mapping without building a report by hand.

        Convenience for one-off dumps: each top-level key becomes a
        section, so ``{"adapters": [...], "wifi": {...}}`` exports
        sensibly in tabular formats as well as JSON.

        Args:
            data: The data to export.
            format_name: Target format.
            name: Base filename, without extension.
            title: Report title.

        Returns:
            The path written.
        """
        from utils.helpers import hostname

        report = Report(title=title, hostname=hostname())

        for key, value in data.items():
            heading = key.replace("_", " ").title()

            if isinstance(value, list) and value and isinstance(value[0], dict):
                report.add_section(heading, rows=value)
            elif isinstance(value, dict):
                report.add_section(heading, data=value)
            else:
                report.add_section(heading, data={key: value})

        return self.export(report, format_name, name=name)

    def cleanup(self, keep: int = 20) -> int:
        """
        Delete the oldest exports, keeping the most recent ``keep``.

        Timestamped filenames accumulate indefinitely otherwise.

        Args:
            keep: How many files to retain.

        Returns:
            The number of files deleted.
        """
        if not self.directory.exists():
            return 0

        files = sorted(
            (path for path in self.directory.iterdir() if path.is_file()),
            key=lambda path: path.stat().st_mtime,
            reverse=True,
        )

        removed = 0

        for path in files[keep:]:
            try:
                path.unlink()
                removed += 1
            except OSError as exc:
                logger.debug("Could not delete %s: %s", path.name, exc)

        if removed:
            logger.info("Removed %s old export(s) from %s", removed, self.directory)

        return removed

    def exports(self) -> list[Path]:
        """Every exported file on disk, newest first."""
        if not self.directory.exists():
            return []

        return sorted(
            (path for path in self.directory.iterdir() if path.is_file()),
            key=lambda path: path.stat().st_mtime,
            reverse=True,
        )
