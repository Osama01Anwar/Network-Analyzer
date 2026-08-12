"""Tests for report generation and export."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from models.report import Report
from reports.exporter import available_formats, get_exporter
from utils.exceptions import ExportError, UnsupportedFormatError


class TestExporterRegistry:
    """Format resolution."""

    def test_every_spec_format_is_registered(self):
        formats = available_formats()

        assert set(formats) >= {"json", "csv", "xlsx", "html", "pdf", "txt"}

    def test_unknown_format_is_rejected_with_the_alternatives(self):
        with pytest.raises(UnsupportedFormatError, match="Available"):
            get_exporter("nope")

    def test_lookup_is_case_insensitive(self, tmp_exports: Path):
        assert get_exporter("JSON", tmp_exports).format_name == "json"


class TestExporters:
    """Each exporter renders and writes."""

    @pytest.mark.parametrize("fmt", ["json", "csv", "txt", "html", "xlsx", "pdf"])
    def test_writes_a_non_empty_file(self, fmt: str, report: Report, tmp_exports: Path):
        path = get_exporter(fmt, tmp_exports).export(report, name="test")

        assert path.exists()
        assert path.stat().st_size > 0
        assert path.suffix == f".{fmt}"

    @pytest.mark.parametrize("fmt", ["json", "csv", "txt", "html"])
    def test_text_formats_contain_the_data(self, fmt: str, report: Report, tmp_exports: Path):
        path = get_exporter(fmt, tmp_exports).export(report, name="test")
        content = path.read_text(encoding="utf-8")

        assert "Test Report" in content
        assert "Wi-Fi" in content
        assert "192.168.0.1" in content

    def test_json_round_trips(self, report: Report, tmp_exports: Path):
        path = get_exporter("json", tmp_exports).export(report, name="test")

        data = json.loads(path.read_text(encoding="utf-8"))

        assert data["title"] == "Test Report"
        assert len(data["sections"]) == 2

    def test_binary_formats_have_the_right_magic(self, report: Report, tmp_exports: Path):
        pdf = get_exporter("pdf", tmp_exports).export(report, name="test")
        xlsx = get_exporter("xlsx", tmp_exports).export(report, name="test")

        assert pdf.read_bytes().startswith(b"%PDF")
        assert xlsx.read_bytes().startswith(b"PK")

    def test_html_escapes_untrusted_content(self, tmp_exports: Path):
        """
        SSIDs, hostnames and vendor strings come from the network, not
        from us, so any of them could contain markup.
        """
        report = Report(title="X", hostname="host")
        report.add_section("Networks", rows=[{"SSID": "<script>alert(1)</script>"}])

        content = get_exporter("html", tmp_exports).export(report).read_text(encoding="utf-8")

        assert "<script>alert(1)</script>" not in content
        assert "&lt;script&gt;" in content

    def test_timestamped_names_do_not_collide(self, report: Report, tmp_exports: Path):
        exporter = get_exporter("json", tmp_exports)

        first = exporter.export(report, name="same")
        second = exporter.export(report, name="same", timestamped=False)

        assert first != second
        assert second.name == "same.json"

    def test_write_failure_becomes_an_export_error(self, report: Report, tmp_path: Path):
        target = tmp_path / "file-not-a-directory"
        target.write_text("blocked")

        with pytest.raises(ExportError):
            get_exporter("json", target).export(report)

    def test_empty_report_still_exports(self, tmp_exports: Path):
        """A report of an offline machine is still worth producing."""
        report = Report(title="Empty", hostname="host")
        report.add_section("Nothing")

        path = get_exporter("txt", tmp_exports).export(report)

        assert "no data" in path.read_text(encoding="utf-8").casefold()


class TestFlatten:
    """Tabular formats cannot hold structure."""

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (None, ""),
            (True, "Yes"),
            (False, "No"),
            ([1, 2], "1, 2"),
            ({"a": 1}, "a=1"),
            (42, "42"),
        ],
    )
    def test_values_render_as_single_line_strings(self, value, expected, tmp_exports: Path):
        assert get_exporter("csv", tmp_exports).flatten(value) == expected


class TestExportManager:
    """Export orchestration."""

    @pytest.fixture
    def manager(self, tmp_exports: Path):
        from core.export_manager import ExportManager

        return ExportManager(tmp_exports)

    def test_exports_many_formats(self, manager, report: Report):
        written = manager.export_many(report, ["json", "csv", "txt"], name="multi")

        assert set(written) == {"json", "csv", "txt"}
        assert all(path.exists() for path in written.values())

    def test_one_bad_format_does_not_lose_the_others(self, manager, report: Report):
        """A locked Excel file should not cost the user their JSON."""
        written = manager.export_many(report, ["json", "nope"], name="partial")

        assert set(written) == {"json"}

    def test_all_formats_failing_raises(self, manager, report: Report):
        with pytest.raises(ExportError):
            manager.export_many(report, ["nope", "alsonope"])

    def test_export_data_builds_sections_from_a_mapping(self, manager):
        path = manager.export_data(
            {"adapters": [{"name": "Wi-Fi"}], "summary": {"count": 1}},
            format_name="json",
            name="raw",
        )

        data = json.loads(path.read_text(encoding="utf-8"))

        assert {section["title"] for section in data["sections"]} == {"Adapters", "Summary"}

    def test_cleanup_keeps_the_newest(self, manager, report: Report):
        for index in range(5):
            manager.export(report, "json", name=f"file{index}")

        removed = manager.cleanup(keep=2)

        assert removed == 3
        assert len(manager.exports()) == 2

    def test_supports(self, manager):
        assert manager.supports("json")
        assert not manager.supports("nope")


class TestReportManager:
    """Report assembly."""

    @pytest.fixture
    def manager(self, tmp_exports: Path):
        from core.export_manager import ExportManager
        from core.report_manager import ReportManager

        return ReportManager(ExportManager(tmp_exports))

    def test_a_failing_section_is_captured_not_lost(self, manager):
        """
        A report is most valuable when something is broken, so the
        reason a section failed is itself a finding.
        """
        report = Report(title="X", hostname="host")

        def explode() -> dict:
            raise RuntimeError("adapter enumeration failed")

        section = manager._collect(report, "Adapters", explode)

        assert "error" in section.data
        assert "adapter enumeration failed" in section.data["error"]
        assert report.section("Adapters") is not None

    def test_summary_flags_incomplete_sections(self, manager):
        report = Report(title="X", hostname="host")

        def explode() -> dict:
            raise RuntimeError("x")

        manager._collect(report, "Broken", explode)

        summary = manager._summarize(report)

        assert summary["Incomplete sections"] == ["Broken"]

    def test_list_results_become_rows(self, manager):
        report = Report(title="X", hostname="host")

        section = manager._collect(report, "Rows", lambda: [{"a": 1}, {"a": 2}])

        assert len(section.rows) == 2
        assert section.data == {}
