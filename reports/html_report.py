"""
HTML export.

Renders a self-contained page with jinja2. Styling is inlined rather
than linked so the file can be emailed or archived and still render
correctly with no network access and no accompanying assets.

Autoescaping is on. Report content includes SSIDs, hostnames and vendor
strings that come from the network rather than from us, so any of them
could contain markup.
"""

from __future__ import annotations

from typing import ClassVar

from jinja2 import Environment, select_autoescape

from models.report import Report
from reports.exporter import BaseExporter, register

TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ report.title }}</title>
<style>
  :root {
    --bg: #f6f7f9; --panel: #ffffff; --ink: #1b1f24; --muted: #5b6570;
    --line: #dfe3e8; --accent: #0b6bcb; --accent-soft: #eaf2fd;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #14171a; --panel: #1c2024; --ink: #e6e9ec; --muted: #9aa4ad;
      --line: #2c3238; --accent: #5aa9f8; --accent-soft: #16232f;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 2rem 1rem; background: var(--bg); color: var(--ink);
    font: 15px/1.55 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }
  .wrap { max-width: 1100px; margin: 0 auto; }
  header {
    background: var(--panel); border: 1px solid var(--line);
    border-radius: 10px; padding: 1.5rem 1.75rem; margin-bottom: 1.5rem;
  }
  h1 { margin: 0 0 .35rem; font-size: 1.55rem; letter-spacing: -.01em; }
  .meta { color: var(--muted); font-size: .875rem; }
  .meta span + span::before { content: "·"; margin: 0 .5rem; }
  section {
    background: var(--panel); border: 1px solid var(--line);
    border-radius: 10px; padding: 1.25rem 1.5rem; margin-bottom: 1.25rem;
  }
  h2 {
    margin: 0 0 .85rem; font-size: 1.05rem; text-transform: uppercase;
    letter-spacing: .06em; color: var(--accent);
  }
  .desc { color: var(--muted); margin: -.4rem 0 .9rem; font-size: .9rem; }
  dl { display: grid; grid-template-columns: minmax(9rem, auto) 1fr; gap: .3rem 1.25rem; margin: 0 0 1rem; }
  dt { color: var(--muted); }
  dd { margin: 0; word-break: break-word; }
  .scroll { overflow-x: auto; }
  table { border-collapse: collapse; width: 100%; font-size: .9rem; }
  th, td { text-align: left; padding: .5rem .7rem; border-bottom: 1px solid var(--line); }
  th { background: var(--accent-soft); font-weight: 600; white-space: nowrap; }
  tbody tr:last-child td { border-bottom: 0; }
  tbody tr:hover { background: var(--accent-soft); }
  .empty { color: var(--muted); font-style: italic; }
  footer { color: var(--muted); font-size: .8rem; text-align: center; padding: 1rem 0 0; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>{{ report.title }}</h1>
    <div class="meta">
      <span>{{ report.generated_at.strftime('%Y-%m-%d %H:%M:%S') }}</span>
      <span>{{ report.hostname }}</span>
      <span>{{ report.generator }}</span>
    </div>
  </header>

  {% if report.summary %}
  <section>
    <h2>Summary</h2>
    <dl>
      {% for key, value in report.summary.items() %}
      <dt>{{ key }}</dt><dd>{{ flatten(value) }}</dd>
      {% endfor %}
    </dl>
  </section>
  {% endif %}

  {% for section in report.sections %}
  <section>
    <h2>{{ section.title }}</h2>
    {% if section.description %}<p class="desc">{{ section.description }}</p>{% endif %}

    {% if section.data %}
    <dl>
      {% for key, value in section.data.items() %}
      <dt>{{ key }}</dt><dd>{{ flatten(value) }}</dd>
      {% endfor %}
    </dl>
    {% endif %}

    {% if section.rows %}
    <div class="scroll">
      <table>
        <thead><tr>{% for column in section.columns %}<th>{{ column }}</th>{% endfor %}</tr></thead>
        <tbody>
          {% for row in section.rows %}
          <tr>{% for column in section.columns %}<td>{{ flatten(row.get(column)) }}</td>{% endfor %}</tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
    {% endif %}

    {% if section.is_empty %}<p class="empty">No data.</p>{% endif %}
  </section>
  {% endfor %}

  <footer>{{ report.generator }}</footer>
</div>
</body>
</html>
"""


@register
class HTMLExporter(BaseExporter):
    """Renders a report as a self-contained HTML page."""

    format_name: ClassVar[str] = "html"
    extension: ClassVar[str] = "html"

    def render(self, report: Report) -> str:
        """Render the report as HTML."""
        environment = Environment(
            autoescape=select_autoescape(["html", "xml"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )

        template = environment.from_string(TEMPLATE)

        return template.render(report=report, flatten=self.flatten)
