"""Build the JSON specs consumed by static/js/charts.js (and the accessible data table beside each chart)."""

from __future__ import annotations

# Colours are CSS variables from the Snake Eyes stylesheet, so charts follow the theme.
SEVERITY_COLOURS = {"Critical": "#ff5c75", "High": "#ff8a5c", "Medium": "var(--amber)", "Low": "var(--cyan)", "Informational": "var(--faint)"}


def spec(kind: str, labels, series, *, title: str = "", unit: str = "", empty: str = "No data yet", center_label: str = "") -> dict:
    """``series`` is a list of dicts: {"name", "values", optional "color"/"colors"}."""
    return {
        "type": kind, "title": title, "unit": unit, "empty": empty, "center_label": center_label,
        "labels": [str(label) for label in labels],
        "series": [{**s, "values": [int(v) for v in s["values"]]} for s in series],
    }


def table_rows(chart: dict) -> dict:
    """Rows for the data table: header names and one row per label."""
    names = [s["name"] for s in chart["series"]]
    rows = [{"label": label, "values": [s["values"][i] for s in chart["series"]]} for i, label in enumerate(chart["labels"])]
    return {"names": names, "rows": rows}
