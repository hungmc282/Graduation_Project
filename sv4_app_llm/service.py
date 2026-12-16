"""Public SV4 explanation facade and SV1 dataset inspection helpers (ARCHITECTURE.md, mục 6.7 và 7)."""

import copy
import hashlib
import json
from datetime import UTC, datetime

from common.errors import ContractError, InvalidReferenceError
from common.schemas import SCHEMA_VERSION, ExplanationRequest, ExplanationResult
from sv4_app_llm.llm.ollama import SYSTEM_PROMPT, ask_ollama
from sv4_app_llm.storage.repository import save_record

__all__ = [
    "ASSET_FIELDS",
    "EXPLANATION_FACADE_PROMPT_VERSION",
    "dataset_fingerprint",
    "explain_analysis",
    "explain_sv1_dataset",
    "inspect_sv1_dataset",
    "save_dataset_explanation",
    "validate_assets",
]

EXPLANATION_FACADE_PROMPT_VERSION = "facade-explanation-v1"

ASSET_FIELDS = {
    "asset_id",
    "name",
    "asset_type",
    "internet_facing",
    "criticality",
    "sensitive_data",
}


def validate_assets(assets):
    """SV4 draft validation only; SV1 must validate the eventual canonical dataset."""
    if not isinstance(assets, list) or not assets:
        raise ValueError("Cần ít nhất một tài sản.")
    cleaned, seen = [], set()
    for asset in assets:
        if not isinstance(asset, dict) or set(asset) != ASSET_FIELDS:
            raise ValueError("Tài sản phải có đúng các trường của mẫu nhập liệu.")
        item = dict(asset)
        for key in ("asset_id", "name"):
            if not isinstance(item[key], str) or not item[key].strip():
                raise ValueError(f"{key} không được trống.")
            item[key] = item[key].strip()
        if item["asset_id"] in seen:
            raise ValueError("ID tài sản bị trùng: " + item["asset_id"])
        seen.add(item["asset_id"])
        if item["asset_type"] is not None:
            if not isinstance(item["asset_type"], str):
                raise ValueError("Loại tài sản phải là chuỗi hoặc null.")
            item["asset_type"] = item["asset_type"].strip() or None
        for key in ("internet_facing", "sensitive_data"):
            if item[key] is not None and type(item[key]) is not bool:
                raise ValueError(f"{key} phải là boolean hoặc null.")
        value = item["criticality"]
        if value is not None and (type(value) is not int or not 1 <= value <= 5):
            raise ValueError("Mức quan trọng phải là số nguyên 1–5 hoặc null.")
        cleaned.append(item)
    return cleaned


def inspect_sv1_dataset(content=None):
    """Validate via SV1 and return input data, never a fabricated analysis report."""
    from sv4_app_llm.adapters.sv1 import load_sv1_snapshot

    dataset = load_sv1_snapshot(content)
    return {
        "dataset": dataset,
        "counts": {
            name: len(dataset[name])
            for name in ("assets", "services", "findings", "connections", "exploit_rules")
        },
        "analysis_status": "not_connected",
    }


def dataset_fingerprint(dataset):
    return hashlib.sha256(
        json.dumps(dataset, sort_keys=True, ensure_ascii=False, allow_nan=False).encode()
    ).hexdigest()


def explain_sv1_dataset(dataset, question):
    """Revalidate the input through SV1 before passing it to the model."""
    from sv4_app_llm.llm.dataset import DATASET_PROMPT_VERSION, explain_dataset_input

    if not question.strip():
        raise ValueError("Câu hỏi không được trống.")
    validated = inspect_sv1_dataset(json.dumps(dataset, allow_nan=False).encode())["dataset"]
    text, model = explain_dataset_input(validated, question)
    return {
        "text": text,
        "model_id": model,
        "prompt_version": DATASET_PROMPT_VERSION,
        "dataset_id": validated["dataset_id"],
        "dataset_hash": dataset_fingerprint(validated),
        "question": question,
        "created_at": datetime.now(UTC).isoformat(),
        "scope": "input_only",
        "validation_status": "not_verified",
    }


def save_dataset_explanation(dataset, explanation):
    if explanation["dataset_id"] != dataset["dataset_id"] or explanation[
        "dataset_hash"
    ] != dataset_fingerprint(dataset):
        raise ValueError("Giải thích không thuộc đúng phiên bản dataset.")
    return save_record(
        "dataset_explanation",
        explanation["question"],
        {"dataset": copy.deepcopy(dataset), "explanation": explanation},
    )


def explain_analysis(
    request: ExplanationRequest,
    *,
    question: str = "Giải thích thứ tự ưu tiên xử lý lỗ hổng dựa trên kết quả phân tích.",
    model: str | None = None,
) -> ExplanationResult:
    """Facade công khai SV4 (ARCHITECTURE.md, mục 6.7 và 7).

    Kiểm tra tính khớp provenance giữa `AnalysisResult`, `GraphResult` và `selected_finding_ids`.
    LLM chỉ diễn giải từ dữ liệu đã tính; lỗi kết nối Ollama trả `status="unavailable"` thay vì
    làm mất kết quả core.
    """
    if not isinstance(request, ExplanationRequest):
        raise ContractError(
            "Đầu vào phải là ExplanationRequest hợp lệ.",
            [{"field": "request", "record_id": ""}],
        )
    analysis = request.analysis
    graph = request.graph_result
    problems: list[dict[str, str]] = []
    if analysis.dataset_id != graph.dataset_id:
        problems.append(
            {
                "field": "dataset_id",
                "record_id": analysis.dataset_id,
                "reason": "analysis và graph_result khác dataset_id",
            }
        )
    if analysis.graph_model_version != graph.graph_model_version:
        problems.append(
            {
                "field": "graph_model_version",
                "record_id": analysis.graph_model_version,
                "reason": "analysis và graph_result khác graph_model_version",
            }
        )
    if set(analysis.patched_finding_ids) != set(graph.patched_finding_ids):
        problems.append(
            {
                "field": "patched_finding_ids",
                "record_id": analysis.analysis_id,
                "reason": "analysis và graph_result khác trạng thái patched",
            }
        )
    if problems:
        raise ContractError("AnalysisResult và GraphResult không khớp provenance.", problems)

    available_ids = [item.finding_id for item in analysis.results]
    available_set = set(available_ids)
    invalid_ids = [fid for fid in request.selected_finding_ids if fid not in available_set]
    if invalid_ids:
        raise InvalidReferenceError(
            "selected_finding_ids chứa finding không thuộc AnalysisResult.",
            [{"field": "selected_finding_ids", "record_id": fid} for fid in invalid_ids],
        )

    target_ids = list(dict.fromkeys(request.selected_finding_ids)) or available_ids
    selected_items = [item for item in analysis.results if item.finding_id in set(target_ids)]
    missing_info: list[str] = []
    if not graph.search_complete:
        missing_info.append("Tìm kiếm đường tấn công chưa hoàn tất (search_complete=false).")
    if analysis.risk_score_status != "complete":
        missing_info.append(f"Trạng thái điểm rủi ro: {analysis.risk_score_status}.")
    if any(item.cvss_score is None for item in selected_items):
        missing_info.append("Một số finding chưa có điểm CVSS.")

    context = {
        "question": question.strip() or "Giải thích kết quả ưu tiên xử lý lỗ hổng.",
        "analysis": analysis.model_dump(mode="json"),
        "graph_summary": {
            "dataset_id": graph.dataset_id,
            "graph_model_version": graph.graph_model_version,
            "patched_finding_ids": graph.patched_finding_ids,
            "path_count": len(graph.paths),
            "search_complete": graph.search_complete,
            "paths": [path.model_dump(mode="json") for path in graph.paths],
        },
        "selected_finding_ids": target_ids,
    }
    try:
        text, used_model = ask_ollama(SYSTEM_PROMPT, context, model=model)
    except ValueError as error:
        return ExplanationResult(
            schema_version=SCHEMA_VERSION,
            analysis_id=analysis.analysis_id,
            status="unavailable",
            text="",
            referenced_finding_ids=[],
            missing_information=missing_info,
            model_id=(model or ""),
            prompt_version=EXPLANATION_FACADE_PROMPT_VERSION,
            warnings=[*analysis.warnings, str(error)],
        )

    referenced = [fid for fid in target_ids if fid in text]
    warnings = list(analysis.warnings)
    if target_ids and not referenced:
        warnings.append("Phản hồi AI không trích dẫn ID finding nào trong phạm vi phân tích.")
        return ExplanationResult(
            schema_version=SCHEMA_VERSION,
            analysis_id=analysis.analysis_id,
            status="invalid_output",
            text=text,
            referenced_finding_ids=[],
            missing_information=missing_info,
            model_id=used_model,
            prompt_version=EXPLANATION_FACADE_PROMPT_VERSION,
            warnings=warnings,
        )

    return ExplanationResult(
        schema_version=SCHEMA_VERSION,
        analysis_id=analysis.analysis_id,
        status="ok",
        text=text,
        referenced_finding_ids=referenced,
        missing_information=missing_info,
        model_id=used_model,
        prompt_version=EXPLANATION_FACADE_PROMPT_VERSION,
        warnings=warnings,
    )
