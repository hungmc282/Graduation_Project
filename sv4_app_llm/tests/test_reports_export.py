"""Offline tests for SV4 report exports: CSV and PDF (Executive & Technical)."""

from __future__ import annotations

import csv
import io

import pytest

from common.config import PROJECT_ROOT
from sv1_data.service import load_dataset
from sv4_app_llm.reports import export as export_module
from sv4_app_llm.reports.export import export_csv, export_markdown, export_pdf
from sv4_app_llm.services.analysis import analyze_dataset


@pytest.fixture(scope="module")
def envelope():
    dataset = load_dataset(PROJECT_ROOT / "sv3_risk/data/scenarios/chain").model_dump(mode="json")
    return analyze_dataset(dataset, ["DB01"])


def _read_csv(data: bytes) -> list[dict[str, str]]:
    assert data.startswith(b"\xef\xbb\xbf"), "CSV must include UTF-8 BOM for Excel"
    return list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))


def test_csv_technical_contains_full_provenance(envelope):
    rows = _read_csv(export_csv(envelope, report_type="technical"))
    analysis = envelope["report"]["analysis"]
    assert len(rows) == len(analysis["results"])
    first = rows[0]
    for key in (
        "analysis_id",
        "config_hash",
        "graph_model_version",
        "risk_model_version",
        "reason_codes",
        "blocked_path_ids",
        "warnings",
    ):
        assert key in first
    assert first["analysis_id"] == analysis["analysis_id"]
    by_id = {r["finding_id"]: r for r in rows}
    assert by_id["F01"]["priority_rank"] == "1"
    assert by_id["F03"]["priority_rank"] == "2"
    assert float(by_id["F01"]["remediation_impact"]) == pytest.approx(41.2825)


def test_csv_executive_is_compact(envelope):
    rows = _read_csv(export_csv(envelope, report_type="executive"))
    assert "config_hash" not in rows[0]
    assert "reason_codes" not in rows[0]
    assert {"priority_rank", "finding_id", "remediation_impact"} <= set(rows[0])


def test_csv_neutralizes_formula_injection(envelope):
    import copy

    tampered = copy.deepcopy(envelope)
    tampered["report"]["analysis"]["results"][0]["asset_id"] = '=HYPERLINK("x")'
    rows = _read_csv(export_csv(tampered))
    assert rows[0]["asset_id"].startswith("'=")


@pytest.mark.parametrize("report_type", ["executive", "technical"])
def test_pdf_generates_valid_document(envelope, report_type):
    data = export_pdf(envelope, report_type=report_type)
    assert data.startswith(b"%PDF-")
    assert data.rstrip().endswith(b"%%EOF")
    assert len(data) > 1000


def test_pdf_executive_accepts_workspace_context_and_patched_state():
    dataset = load_dataset(PROJECT_ROOT / "sv3_risk/data/scenarios/chain").model_dump(mode="json")
    workspace = {
        "dataset": dataset,
        "assets": dataset["assets"],
        "services": dataset["services"],
        "findings": dataset["findings"],
    }
    before = analyze_dataset(dataset, ["DB01"])
    after = analyze_dataset(dataset, ["DB01"], ["F01"])
    assert export_pdf(before, report_type="executive", workspace=workspace).startswith(b"%PDF-")
    assert export_pdf(after, report_type="executive", workspace=workspace).startswith(b"%PDF-")
    assert export_pdf(before, report_type="technical", workspace=workspace).startswith(b"%PDF-")


def test_pdf_without_unicode_font_falls_back_to_ascii(envelope, monkeypatch):
    monkeypatch.setattr(export_module, "_find_unicode_font", lambda: None)
    data = export_pdf(envelope, report_type="technical")
    assert data.startswith(b"%PDF-")


def test_pdf_includes_explanation_and_rejects_foreign_one(envelope):
    analysis_id = envelope["report"]["analysis"]["analysis_id"]
    good = {
        "analysis_ids": [analysis_id],
        "model_id": "test-model",
        "prompt_version": "p1",
        "question": "Vì sao F01?",
        "text": "F01 chặn đường tới DB01.",
    }
    assert export_pdf(envelope, good).startswith(b"%PDF-")
    with pytest.raises(ValueError):
        export_pdf(envelope, {"analysis_ids": ["other"]})
    with pytest.raises(ValueError):
        export_csv(envelope, {"analysis_id": "other"})


def test_invalid_report_type_rejected(envelope):
    with pytest.raises(ValueError):
        export_pdf(envelope, report_type="summary")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        export_csv(envelope, report_type="summary")  # type: ignore[arg-type]


def test_markdown_modes_differ(envelope):
    tech = export_markdown(envelope, report_type="technical").decode()
    exe = export_markdown(envelope, report_type="executive").decode()
    assert "Config hash" in tech and "Config hash" not in exe
    assert "Các đường tấn công" in tech
    assert "So sánh với các baseline" in tech
    assert "Dữ liệu dùng để tạo quyết định" in tech
    assert "CVSS + KEV" in tech
    assert "HEURISTIC_INDEX" in tech and "HEURISTIC_INDEX" in exe
