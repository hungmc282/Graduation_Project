"""Offline integration tests for FastAPI /api/v1 endpoints (ARCHITECTURE.md, mục 8)."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from common.config import PROJECT_ROOT
from common.schemas import SCHEMA_VERSION, AnalysisResult, DatasetSnapshot, ExplanationResult
from sv1_data.db import DatabaseError, apply_migrations, create_db_engine
from sv1_data.repository import DatasetRepository
from sv1_data.service import load_dataset
from sv4_app_llm.api import create_app


@pytest.fixture
def api_client(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_HISTORY_DB", str(tmp_path / "api_history.sqlite3"))
    monkeypatch.delenv("APP_DATABASE_URL", raising=False)
    return TestClient(create_app(), raise_server_exceptions=False)


def _chain_analysis_payload(
    *,
    dataset_id: str = "chain-v1",
    patched: list[str] | None = None,
    graph_version: str = "1.0.0",
    risk_version: str = "context-path-v1",
    ranking_metric: str = "remediation_impact",
) -> dict:
    return {
        "dataset_id": dataset_id,
        "patched_finding_ids": patched if patched is not None else [],
        "graph_config": {
            "model_version": graph_version,
            "entry_point_ids": ["INTERNET"],
            "target_asset_ids": ["DB01"],
            "max_depth": 6,
            "max_paths": 100,
        },
        "risk_config": {
            "model_version": risk_version,
            "ranking_metric": ranking_metric,
            "parameters": {},
        },
    }


def _assert_error_envelope(response, expected_status: int, expected_code: str) -> dict:
    assert response.status_code == expected_status
    body = response.json()
    assert "error" in body
    err = body["error"]
    assert err["code"] == expected_code
    assert isinstance(err["message"], str) and err["message"]
    assert isinstance(err["details"], list)
    assert isinstance(err["request_id"], str) and err["request_id"]
    assert response.headers.get("X-Request-ID") == err["request_id"]
    return err


def test_health_endpoint_independent_of_ollama(api_client):
    resp = api_client.get("/api/v1/health", headers={"X-Request-ID": "req-health-1"})
    assert resp.status_code == 200
    assert resp.headers["X-Request-ID"] == "req-health-1"
    data = resp.json()
    assert data["status"] == "ok"
    assert data["schema_version"] == SCHEMA_VERSION


def test_get_dataset_returns_canonical_snapshot_and_404(api_client):
    resp = api_client.get("/api/v1/datasets/chain-v1")
    assert resp.status_code == 200
    snapshot = DatasetSnapshot.model_validate_json(resp.text)
    assert snapshot.dataset_id == "chain-v1"
    assert len(snapshot.assets) == 4

    missing = api_client.get("/api/v1/datasets/no-such-dataset")
    _assert_error_envelope(missing, 404, "RESOURCE_NOT_FOUND")


def test_get_dataset_reads_from_sv1_database_when_configured(tmp_path, monkeypatch):
    db_file = tmp_path / "sv1.sqlite3"
    monkeypatch.setenv("APP_DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("APP_HISTORY_DB", str(tmp_path / "api_history.sqlite3"))

    engine = create_db_engine(f"sqlite:///{db_file}")
    try:
        apply_migrations(engine)
        sample = load_dataset(PROJECT_ROOT / "sv3_risk/data/scenarios/chain")
        custom = sample.model_copy(update={"dataset_id": "db-stored-chain-v1"})
        DatasetRepository(engine).save(custom)
    finally:
        engine.dispose()

    client = TestClient(create_app())
    resp = client.get("/api/v1/datasets/db-stored-chain-v1")
    assert resp.status_code == 200
    loaded = DatasetSnapshot.model_validate_json(resp.text)
    assert loaded.dataset_id == "db-stored-chain-v1"


def test_create_and_get_analysis_end_to_end(api_client):
    before_resp = api_client.post("/api/v1/analyses", json=_chain_analysis_payload())
    assert before_resp.status_code == 200
    before = AnalysisResult.model_validate_json(before_resp.text)
    assert before.dataset_id == "chain-v1"
    assert before.risk_before == pytest.approx(41.2825)
    assert [item.priority_rank for item in before.results] == [1, 1, 2]

    fetched_resp = api_client.get(f"/api/v1/analyses/{before.analysis_id}")
    assert fetched_resp.status_code == 200
    fetched = AnalysisResult.model_validate_json(fetched_resp.text)
    assert fetched.analysis_id == before.analysis_id
    assert fetched.risk_before == pytest.approx(41.2825)

    after_resp = api_client.post("/api/v1/analyses", json=_chain_analysis_payload(patched=["F01"]))
    assert after_resp.status_code == 200
    after = AnalysisResult.model_validate_json(after_resp.text)
    assert after.risk_before == pytest.approx(0.0)
    assert after.analysis_id != before.analysis_id

    missing = api_client.get("/api/v1/analyses/unknown-analysis-id")
    _assert_error_envelope(missing, 404, "RESOURCE_NOT_FOUND")


def test_api_error_status_mapping(api_client):
    # Extra field -> 422 VALIDATION_ERROR
    bad_payload = _chain_analysis_payload() | {"unexpected_field": 123}
    _assert_error_envelope(
        api_client.post("/api/v1/analyses", json=bad_payload),
        422,
        "VALIDATION_ERROR",
    )

    # Unknown finding ID -> 422 INVALID_REFERENCE
    _assert_error_envelope(
        api_client.post("/api/v1/analyses", json=_chain_analysis_payload(patched=["F_MISSING"])),
        422,
        "INVALID_REFERENCE",
    )

    # Unsupported graph model version -> 409 UNSUPPORTED_VERSION
    _assert_error_envelope(
        api_client.post("/api/v1/analyses", json=_chain_analysis_payload(graph_version="9.9.9")),
        409,
        "UNSUPPORTED_VERSION",
    )

    # Unsupported risk model version -> 409 UNSUPPORTED_VERSION
    _assert_error_envelope(
        api_client.post("/api/v1/analyses", json=_chain_analysis_payload(risk_version="future-v9")),
        409,
        "UNSUPPORTED_VERSION",
    )

    # Database failure -> 503 SERVICE_UNAVAILABLE
    with patch(
        "sv4_app_llm.api.load_snapshot_by_id",
        side_effect=DatabaseError("connection refused", []),
    ):
        _assert_error_envelope(
            api_client.get("/api/v1/datasets/chain-v1"),
            503,
            "SERVICE_UNAVAILABLE",
        )


def test_explanations_endpoint_ok_unavailable_and_validation(api_client):
    analysis_resp = api_client.post("/api/v1/analyses", json=_chain_analysis_payload())
    assert analysis_resp.status_code == 200
    analysis_id = analysis_resp.json()["analysis_id"]

    with patch(
        "sv4_app_llm.service.ask_ollama",
        return_value=("Nên vá F01 trước vì chặn đường tấn công tới DB01.", "qwen3:14b"),
    ):
        ok_resp = api_client.post(
            "/api/v1/explanations",
            json={"analysis_id": analysis_id, "selected_finding_ids": ["F01"]},
        )
    assert ok_resp.status_code == 200
    explanation = ExplanationResult.model_validate_json(ok_resp.text)
    assert explanation.status == "ok"
    assert explanation.analysis_id == analysis_id
    assert explanation.referenced_finding_ids == ["F01"]

    with patch("sv4_app_llm.service.ask_ollama", side_effect=ValueError("Ollama offline")):
        off_resp = api_client.post(
            "/api/v1/explanations",
            json={
                "analysis_id": analysis_id,
                "selected_finding_ids": ["F02"],
                "question": "Giải thích F02 khi Ollama tắt",
            },
        )
    assert off_resp.status_code == 200
    offline = ExplanationResult.model_validate_json(off_resp.text)
    assert offline.status == "unavailable"
    assert offline.text == ""

    _assert_error_envelope(
        api_client.post(
            "/api/v1/explanations",
            json={"analysis_id": analysis_id, "selected_finding_ids": ["F_UNKNOWN"]},
        ),
        422,
        "INVALID_REFERENCE",
    )

    _assert_error_envelope(
        api_client.post(
            "/api/v1/explanations",
            json={"analysis_id": "missing-id", "selected_finding_ids": []},
        ),
        404,
        "RESOURCE_NOT_FOUND",
    )
