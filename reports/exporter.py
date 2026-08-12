"""
Export framework.

Defines the contract every exporter implements and the registry that maps
a format name to its implementation. Collecting data once into a
:class:`~models.report.Report` and rendering it many ways is what keeps
the JSON, CSV, Excel, HTML, PDF and text outputs consistent with each
other.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, ClassVar

from config import EXPORT_DIR
from core.logger import Logger
from models.report import Report
from utils.converters import filename_timestamp
from utils.exceptions import ExportError, UnsupportedFormatError

logger = Logger.get(__name__)


class BaseExporter(ABC):
    """
    Renders a :class:`~models.report.Report` to one file format.

    Subclasses declare :attr:`format_name` and :attr:`extension` and
    implement :meth:`render`. Path handling, directory creation and error
    wrapping are handled here so no exporter repeats them.
    """

    format_name: ClassVar[str] = ""
    extension: ClassVar[str] = ""
    binary: ClassVar[bool] = False
    """Whether :meth:`render` returns bytes rather than text."""

    def __init__(self, directory: Path | None = None) -> None:
        self.directory = directory or EXPORT_DIR

    @abstractmethod
    def render(self, report: Report) -> str | bytes:
        """
        Render a report to this exporter's format.

        Args:
            report: The report to render.

        Returns:
            The rendered document, as text or bytes depending on
            :attr:`binary`.
        """

    def filename(self, name: str = "", timestamped: bool = True) -> str:
        """
        Build a filename for this format.

        Args:
            name: Base name. Defaults to ``"network_report"``.
            timestamped: Append a timestamp, so successive exports do not
                overwrite each other.
        """
        base = name or "network_report"

        if timestamped:
            base = f"{base}_{filename_timestamp()}"

        return f"{base}.{self.extension}"

    def export(
        self,
        report: Report,
        name: str = "",
        timestamped: bool = True,
    ) -> Path:
        """
        Render a report and write it to disk.

        Args:
            report: The report to export.
            name: Base filename, without extension.
            timestamped: Append a timestamp to the filename.

        Returns:
            The path written.

        Raises:
            ExportError: If rendering or writing failed. The underlying
                cause is chained, so the original is never lost.
        """
        path = self.directory / self.filename(name, timestamped)

        try:
            self.directory.mkdir(parents=True, exist_ok=True)

            content = self.render(report)

            if self.binary:
                path.write_bytes(content if isinstance(content, bytes) else bytes(content))
            else:
                path.write_text(str(content), encoding="utf-8")
        except OSError as exc:
            raise ExportError(f"Could not write {path.name}: {exc}") from exc
        except Exception as exc:
            raise ExportError(f"Could not render the report as {self.format_name}: {exc}") from exc

        logger.info("Exported %s report to %s", self.format_name, path.name)

        return path

    @staticmethod
    def flatten(value: Any) -> str:
        """
        Render a value as a single-line string for tabular formats.

        CSV and Excel cells cannot hold structure, so lists are joined
        and dicts rendered as ``key=value`` pairs rather than dumped as
        Python reprs.
        """
        if value is None:
            return ""

        if isinstance(value, bool):
            return "Yes" if value else "No"

        if isinstance(value, (list, tuple, set)):
            return ", ".join(str(item) for item in value)

        if isinstance(value, dict):
            return "; ".join(f"{key}={item}" for key, item in value.items())

        return str(value)


#: Format name to exporter class. Populated by :func:`register`.
_REGISTRY: dict[str, type[BaseExporter]] = {}


def register(exporter: type[BaseExporter]) -> type[BaseExporter]:
    """
    Register an exporter so :func:`get_exporter` can find it.

    Usable as a class decorator.
    """
    if not exporter.format_name:
        raise ValueError(f"{exporter.__name__} must define format_name")

    _REGISTRY[exporter.format_name.casefold()] = exporter

    return exporter


def get_exporter(format_name: str, directory: Path | None = None) -> BaseExporter:
    """
    Build the exporter for a format name.

    Args:
        format_name: e.g. ``"json"``, ``"csv"``, ``"pdf"``.
        directory: Output directory. Defaults to ``exports/``.

    Raises:
        UnsupportedFormatError: If no exporter handles that format.
    """
    # Imported here to populate the registry without a circular import:
    # each exporter module imports BaseExporter from this one.
    import reports  # noqa: F401

    exporter = _REGISTRY.get(format_name.casefold())

    if exporter is None:
        known = ", ".join(sorted(_REGISTRY)) or "none registered"

        raise UnsupportedFormatError(f"Unknown export format {format_name!r}. Available: {known}")

    return exporter(directory)


def available_formats() -> list[str]:
    """Every registered format name, sorted."""
    import reports  # noqa: F401

    return sorted(_REGISTRY)
