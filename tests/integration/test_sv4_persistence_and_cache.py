"""Offline integration tests for SV4 SQL persistence (migration 0003) and provenance cache."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from common.schemas import AnalysisResult, ExplanationResult
from sv1_data.db import apply_migrations, create_db_engine
from sv4_app_llm.api import create_app
from sv4_app_llm.services.api_store import explanation_cache_key


def _chain_payload(*, patched: list[str] | None = None) -> dict:
    return {
        "dataset_id": "chain-v1",
        "patched_finding_ids": patched if patched is not None else [],
        "graph_config": {
            "model_version": "1.0.0",
            "entry_point_ids": ["INTERNET"],
            "target_asset_ids": ["DB01"],
            "max_depth": 6,
            "max_paths": 100,
        },
        "risk_config": {
            "model_version": "context-path-v1",
            "ranking_metric": "remediation_impact",
            "parameters": {},
        },
    }


@pytest.fixture
def sql_backed_client(tmp_path, monkeypatch):
    db_file = tmp_path / "platform.sqlite3"
    db_url = f"sqlite:///{db_file}"
    engine = create_db_engine(db_url)
    try:
        applied = apply_migrations(engine)
        assert "0001_sv1_source_data.sql" in applied
        assert "0003_sv4_analyses_and_explanations.sql" in applied
        assert apply_migrations(engine) == []
    finally:
        engine.dispose()

    monkeypatch.setenv("APP_DATABASE_URL", db_url)
    monkeypatch.setenv("APP_HISTORY_DB", str(tmp_path / "unused_local.sqlite3"))
    return TestClient(create_app(), raise_server_exceptions=False)


def test_sql_persistence_stores_and_reloads_analyses_idempotently(sql_backed_client):
    first = sql_backed_client.post("/api/v1/analyses", json=_chain_payload())
    assert first.status_code == 200
    analysis = AnalysisResult.model_validate_json(first.text)

    # Re-running the exact same analysis is idempotent (no primary key failure)
    second = sql_backed_client.post("/api/v1/analyses", json=_chain_payload())
    assert second.status_code == 200
    assert second.json()["analysis_id"] == analysis.analysis_id

    fetched = sql_backed_client.get(f"/api/v1/analyses/{analysis.analysis_id}")
    assert fetched.status_code == 200
    loaded = AnalysisResult.model_validate_json(fetched.text)
    assert loaded.analysis_id == analysis.analysis_id
    assert loaded.risk_before == pytest.approx(41.2825)


def test_explanation_cache_hit_and_provenance_invalidation(sql_backed_client):
    unpatched = sql_backed_client.post("/api/v1/analyses", json=_chain_payload()).json()
    patched = sql_backed_client.post(
        "/api/v1/analyses", json=_chain_payload(patched=["F01"])
    ).json()
    analysis_id = unpatched["analysis_id"]

    with patch(
        "sv4_app_llm.service.ask_ollama",
        return_value=("Nên ưu tiên vá F01 trước F03 để chặn đường tới DB01.", "qwen3:14b"),
    ) as mock_ollama:
        # 1st call: MISS -> calls Ollama and stores cache
        r1 = sql_backed_client.post(
            "/api/v1/explanations",
            json={
                "analysis_id": analysis_id,
                "selected_finding_ids": ["F01", "F03"],
                "question": "Vì sao F01 xếp trên F03?",
                "model": "qwen3:14b",
            },
        )
        assert r1.status_code == 200
        assert r1.headers["X-Explanation-Cache"] == "MISS"
        assert mock_ollama.call_count == 1

        # 2nd call (same provenance, even with reversed finding order): HIT -> 0 new Ollama calls
        r2 = sql_backed_client.post(
            "/api/v1/explanations",
            json={
                "analysis_id": analysis_id,
                "selected_finding_ids": ["F03", "F01"],
                "question": "Vì sao F01 xếp trên F03?",
                "model": "qwen3:14b",
            },
        )
        assert r2.status_code == 200
        assert r2.headers["X-Explanation-Cache"] == "HIT"
        assert mock_ollama.call_count == 1
        assert ExplanationResult.model_validate_json(
            r2.text
        ) == ExplanationResult.model_validate_json(r1.text)

        # Different question -> MISS
        r3 = sql_backed_client.post(
            "/api/v1/explanations",
            json={
                "analysis_id": analysis_id,
                "selected_finding_ids": ["F01", "F03"],
                "question": "Tóm tắt ngắn gọn hơn?",
                "model": "qwen3:14b",
            },
        )
        assert r3.status_code == 200
        assert r3.headers["X-Explanation-Cache"] == "MISS"
        assert mock_ollama.call_count == 2

        # Different model -> MISS
        r4 = sql_backed_client.post(
            "/api/v1/explanations",
            json={
                "analysis_id": analysis_id,
                "selected_finding_ids": ["F01", "F03"],
                "question": "Vì sao F01 xếp trên F03?",
                "model": "qwen3.5:35b",
            },
        )
        assert r4.status_code == 200
        assert r4.headers["X-Explanation-Cache"] == "MISS"
        assert mock_ollama.call_count == 3

        # Different analysis_id (after patching F01) -> MISS
        r5 = sql_backed_client.post(
            "/api/v1/explanations",
            json={
                "analysis_id": patched["analysis_id"],
                "selected_finding_ids": ["F03"],
                "question": "Vì sao F01 xếp trên F03?",
                "model": "qwen3:14b",
            },
        )
        assert r5.status_code == 200
        assert r5.headers["X-Explanation-Cache"] == "MISS"
        assert mock_ollama.call_count == 4


def test_explanation_cache_never_caches_unavailable_or_invalid_output(sql_backed_client):
    analysis_id = sql_backed_client.post("/api/v1/analyses", json=_chain_payload()).json()[
        "analysis_id"
    ]
    req_body = {
        "analysis_id": analysis_id,
        "selected_finding_ids": ["F01"],
        "question": "Giải thích F01",
        "model": "qwen3:14b",
    }

    with patch("sv4_app_llm.service.ask_ollama", side_effect=ValueError("Ollama offline")):
        off = sql_backed_client.post("/api/v1/explanations", json=req_body)
    assert off.status_code == 200
    assert off.json()["status"] == "unavailable"
    assert off.headers["X-Explanation-Cache"] == "MISS"

    with patch("sv4_app_llm.service.ask_ollama", return_value=("Vá lỗi sớm.", "qwen3:14b")):
        inv = sql_backed_client.post("/api/v1/explanations", json=req_body)
    assert inv.status_code == 200
    assert inv.json()["status"] == "invalid_output"
    assert inv.headers["X-Explanation-Cache"] == "MISS"

    with patch(
        "sv4_app_llm.service.ask_ollama",
        return_value=("F01 chặn đường tấn công tới DB01.", "qwen3:14b"),
    ) as ok_call:
        ok1 = sql_backed_client.post("/api/v1/explanations", json=req_body)
        ok2 = sql_backed_client.post("/api/v1/explanations", json=req_body)
    assert ok1.json()["status"] == "ok"
    assert ok1.headers["X-Explanation-Cache"] == "MISS"
    assert ok2.headers["X-Explanation-Cache"] == "HIT"
    assert ok_call.call_count == 1


def test_explanation_cache_key_sensitive_to_model_digest_and_prompt():
    base = explanation_cache_key(
        analysis_id="a1",
        selected_finding_ids=["F01"],
        model_id="qwen3:14b",
        model_digest="sha256:aaa",
        prompt_version="v1",
        question="Why?",
    )
    diff_digest = explanation_cache_key(
        analysis_id="a1",
        selected_finding_ids=["F01"],
        model_id="qwen3:14b",
        model_digest="sha256:bbb",
        prompt_version="v1",
        question="Why?",
    )
    diff_prompt = explanation_cache_key(
        analysis_id="a1",
        selected_finding_ids=["F01"],
        model_id="qwen3:14b",
        model_digest="sha256:aaa",
        prompt_version="v2",
        question="Why?",
    )
    assert len({base, diff_digest, diff_prompt}) == 3
