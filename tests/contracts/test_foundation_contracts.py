"""Contract tests for shared config, LLM schemas, SV3 errors, and SV4 explain_analysis facade."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from common.config import (
    DEFAULT_APP_ENV,
    DEFAULT_LLM_TIMEOUT_SECONDS,
    PROJECT_ROOT,
    clear_settings_cache,
    get_settings,
    load_settings,
)
from common.errors import ContractError, InvalidReferenceError, UnsupportedVersionError
from common.schemas import (
    SCHEMA_VERSION,
    AssetExtractionDraft,
    ExplanationRequest,
    ExplanationResult,
    GraphConfig,
    RiskConfig,
)
from sv1_data.service import load_dataset
from sv2_attack_graph.service import build_graph
from sv3_risk.errors import (
    IncompletePathSearchError,
    RiskContractError,
    UnsupportedRiskModelError,
)
from sv3_risk.service import analyze
from sv4_app_llm.service import explain_analysis

CHAIN_SCENARIO = PROJECT_ROOT / "sv3_risk" / "data" / "scenarios" / "chain"


def _sample_graph_and_analysis():
    dataset = load_dataset(CHAIN_SCENARIO)
    graph_config = GraphConfig(
        model_version="1.0.0",
        entry_point_ids=["INTERNET"],
        target_asset_ids=["DB01"],
        max_depth=6,
        max_paths=100,
    )
    risk_config = RiskConfig(
        model_version="context-path-v1",
        ranking_metric="remediation_impact",
        parameters={},
    )
    graph = build_graph(dataset, [], graph_config)
    analysis = analyze(dataset, [], graph_config, risk_config)
    return graph, analysis


def test_common_config_defaults_and_overrides():
    settings = load_settings({})
    assert settings.env == DEFAULT_APP_ENV
    assert settings.data_dir == (PROJECT_ROOT / "data" / "samples").resolve()
    assert settings.database_url is None
    assert settings.llm_timeout_seconds == DEFAULT_LLM_TIMEOUT_SECONDS
    assert settings.log_level == "INFO"

    custom = load_settings(
        {
            "APP_ENV": "staging",
            "APP_DATA_DIR": "sv3_risk/data/scenarios",
            "APP_DATABASE_URL": "sqlite:///tmp/example.db",
            "APP_OLLAMA_BASE_URL": "http://host.docker.internal:11434/",
            "APP_OLLAMA_MODEL": "qwen3:14b",
            "APP_LLM_TIMEOUT_SECONDS": "60",
            "APP_LOG_LEVEL": "debug",
            "APP_HISTORY_DB": "/tmp/custom_sv4.sqlite3",
        }
    )
    assert custom.env == "staging"
    assert custom.data_dir == (PROJECT_ROOT / "sv3_risk" / "data" / "scenarios").resolve()
    assert custom.database_url == "sqlite:///tmp/example.db"
    assert custom.ollama_base_url == "http://host.docker.internal:11434"
    assert custom.ollama_model == "qwen3:14b"
    assert custom.llm_timeout_seconds == 60.0
    assert custom.log_level == "DEBUG"
    assert custom.history_db_path == Path("/tmp/custom_sv4.sqlite3")


def test_common_config_rejects_invalid_values():
    with pytest.raises(ContractError):
        load_settings({"APP_LLM_TIMEOUT_SECONDS": "0"})
    with pytest.raises(ContractError):
        load_settings({"APP_LLM_TIMEOUT_SECONDS": "not-a-number"})
    with pytest.raises(ContractError):
        load_settings({"APP_LOG_LEVEL": "VERBOSE"})


def test_get_settings_cache_clear(monkeypatch):
    clear_settings_cache()
    monkeypatch.setenv("APP_OLLAMA_MODEL", "model-a")
    assert get_settings().ollama_model == "model-a"
    monkeypatch.setenv("APP_OLLAMA_MODEL", "model-b")
    assert get_settings().ollama_model == "model-a"
    clear_settings_cache()
    assert get_settings().ollama_model == "model-b"
    clear_settings_cache()


def test_sv3_errors_align_with_common_errors():
    err = RiskContractError("bad risk input")
    assert isinstance(err, ContractError)
    assert isinstance(err, ValueError)
    assert err.code == "CONTRACT_VIOLATION"

    unsupported = UnsupportedRiskModelError("unsupported model")
    assert isinstance(unsupported, UnsupportedVersionError)
    assert isinstance(unsupported, RiskContractError)
    assert unsupported.code == "UNSUPPORTED_VERSION"

    incomplete = IncompletePathSearchError("truncated")
    assert isinstance(incomplete, ContractError)
    assert incomplete.code == "INCOMPLETE_PATH_SEARCH"


def test_llm_schemas_strict_and_extra_forbid():
    draft = AssetExtractionDraft(
        draft_id="draft-01",
        description="Public web server handling customer orders.",
        proposed_attributes={"asset_type": "web_server", "internet_facing": True},
        field_evidence={"internet_facing": ["Public web server"]},
        missing_fields=["criticality", "sensitive_data"],
    )
    assert draft.draft_id == "draft-01"
    with pytest.raises(ValidationError):
        AssetExtractionDraft(
            draft_id="draft-01",
            description="desc",
            proposed_attributes={},
            field_evidence={},
            missing_fields=[],
            unexpected="boom",  # type: ignore[call-arg]
        )


def test_explain_analysis_facade_provenance_and_statuses():
    graph, analysis = _sample_graph_and_analysis()
    request = ExplanationRequest(
        analysis=analysis,
        graph_result=graph,
        selected_finding_ids=["F01"],
    )

    with patch(
        "sv4_app_llm.service.ask_ollama",
        return_value=("F01 chặn đường tấn công tới DB01.", "qwen3:14b"),
    ):
        ok_result = explain_analysis(request)
    assert isinstance(ok_result, ExplanationResult)
    assert ok_result.schema_version == SCHEMA_VERSION
    assert ok_result.status == "ok"
    assert ok_result.analysis_id == analysis.analysis_id
    assert ok_result.referenced_finding_ids == ["F01"]

    with patch(
        "sv4_app_llm.service.ask_ollama",
        return_value=("Cần vá lỗi sớm.", "qwen3:14b"),
    ):
        invalid_result = explain_analysis(request)
    assert invalid_result.status == "invalid_output"
    assert invalid_result.referenced_finding_ids == []

    with patch(
        "sv4_app_llm.service.ask_ollama",
        side_effect=ValueError("Ollama offline"),
    ):
        unavailable = explain_analysis(request)
    assert unavailable.status == "unavailable"
    assert unavailable.text == ""

    with pytest.raises(InvalidReferenceError):
        explain_analysis(
            ExplanationRequest(
                analysis=analysis,
                graph_result=graph,
                selected_finding_ids=["F_UNKNOWN"],
            )
        )

    mismatched_graph = graph.model_copy(update={"dataset_id": "other-dataset"})
    with pytest.raises(ContractError):
        explain_analysis(
            ExplanationRequest(
                analysis=analysis,
                graph_result=mismatched_graph,
                selected_finding_ids=[],
            )
        )
