"""Lưu trữ và tra cứu DatasetSnapshot / AnalysisResult / Explanation cache (ARCHITECTURE.md, mục 6.7, 8, 9).

Khi biến môi trường `APP_DATABASE_URL` được cấu hình, kết quả phân tích và cache giải thích
được đọc/ghi trực tiếp vào các bảng PostgreSQL (`analyses`, `explanations`) đã tạo qua
migration `migrations/0003_sv4_analyses_and_explanations.sql`. Khi chưa cấu hình
`APP_DATABASE_URL`, tự động dùng SQLite cục bộ để chạy thử nhanh mà không cần bật PostgreSQL.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from common.config import PROJECT_ROOT, load_settings
from common.errors import ContractError, ResourceNotFoundError
from common.schemas import AnalysisResult, DatasetSnapshot, ExplanationResult, GraphResult
from sv1_data.db import DatabaseError, create_db_engine
from sv1_data.repository import DatasetRepository
from sv1_data.service import DATASET_FILENAME, load_dataset, validate_dataset
from sv4_app_llm.storage.repository import get_record, list_records, save_record

API_ANALYSIS_KIND = "api_analysis"
API_EXPLANATION_CACHE_KIND = "api_explanation_cache"
INPUT_DATASET_KIND = "input_dataset"


def explanation_cache_key(
    *,
    analysis_id: str,
    selected_finding_ids: list[str],
    model_id: str,
    prompt_version: str,
    question: str,
    model_digest: str = "",
) -> str:
    """Tính khóa cache tất định theo provenance (ARCHITECTURE.md, mục 6.7).

    Thay đổi bất kỳ thành phần nào (analysis_id, tập finding chọn, model_id, model_digest,
    prompt_version hoặc câu hỏi) đều tạo ra khóa khác, tự động vô hiệu kết quả cũ.
    """
    payload = {
        "analysis_id": analysis_id.strip(),
        "selected_finding_ids": sorted(dict.fromkeys(selected_finding_ids)),
        "model_id": model_id.strip(),
        "model_digest": model_digest.strip(),
        "prompt_version": prompt_version.strip(),
        "question": question.strip(),
    }
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def _verify_analysis_provenance(
    analysis: AnalysisResult, graph_result: GraphResult, target_id: str
) -> None:
    if (
        analysis.dataset_id != graph_result.dataset_id
        or analysis.graph_model_version != graph_result.graph_model_version
        or set(analysis.patched_finding_ids) != set(graph_result.patched_finding_ids)
    ):
        raise ContractError(
            "Bản ghi phân tích đã lưu có provenance không nhất quán.",
            [{"field": "analysis_id", "record_id": target_id}],
        )


def _candidate_sample_dirs() -> list[Path]:
    settings = load_settings()
    roots = [
        settings.data_dir,
        PROJECT_ROOT / "sv3_risk" / "data" / "scenarios",
        PROJECT_ROOT / "sv2_attack_graph" / "fixtures",
    ]
    folders: list[Path] = []
    seen: set[Path] = set()
    for root in roots:
        if not root.is_dir():
            continue
        direct = root / DATASET_FILENAME
        if direct.is_file():
            resolved = root.resolve()
            if resolved not in seen:
                seen.add(resolved)
                folders.append(resolved)
        for dataset_file in sorted(root.glob(f"*/{DATASET_FILENAME}")):
            resolved = dataset_file.parent.resolve()
            if resolved not in seen:
                seen.add(resolved)
                folders.append(resolved)
    return folders


def _load_from_sv1_database(dataset_id: str) -> DatasetSnapshot | None:
    db_url = load_settings().database_url
    if not db_url:
        return None
    engine = create_db_engine(db_url)
    try:
        repo = DatasetRepository(engine)
        return repo.load(dataset_id)
    except ResourceNotFoundError:
        return None
    finally:
        engine.dispose()


def _load_from_sv4_records(dataset_id: str, db_path: Path) -> DatasetSnapshot | None:
    if not db_path.exists():
        return None
    for row in list_records(INPUT_DATASET_KIND, path=db_path):
        if row["title"] != dataset_id:
            continue
        payload = get_record(row["id"], path=db_path)["payload"]
        raw = payload.get("dataset")
        if raw is None:
            continue
        snapshot = DatasetSnapshot.model_validate_json(json.dumps(raw, allow_nan=False))
        validate_dataset(snapshot)
        return snapshot
    return None


def _load_from_sample_dirs(dataset_id: str) -> DatasetSnapshot | None:
    for folder in _candidate_sample_dirs():
        dataset_path = folder / DATASET_FILENAME
        try:
            raw: Any = json.loads(dataset_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(raw, dict) and raw.get("dataset_id") == dataset_id:
            return load_dataset(folder)
    return None


def load_snapshot_by_id(
    dataset_id: str,
    *,
    db_path: Path | None = None,
) -> DatasetSnapshot:
    """Tìm `DatasetSnapshot` hợp lệ theo `dataset_id`.

    Thứ tự ưu tiên:
    1. PostgreSQL/DB của SV1 (nếu đặt `APP_DATABASE_URL`).
    2. Kho lịch sử SV4 (`input_dataset`).
    3. Các thư mục mẫu cục bộ (`APP_DATA_DIR`, kịch bản SV3, fixture SV2).
    """
    target_id = dataset_id.strip()
    if not target_id:
        raise ResourceNotFoundError(
            "dataset_id không được trống.",
            [{"field": "dataset_id", "record_id": dataset_id}],
        )

    snapshot = _load_from_sv1_database(target_id)
    if snapshot is not None:
        return snapshot

    history_path = db_path if db_path is not None else load_settings().history_db_path
    snapshot = _load_from_sv4_records(target_id, history_path)
    if snapshot is not None:
        return snapshot

    snapshot = _load_from_sample_dirs(target_id)
    if snapshot is not None:
        return snapshot

    raise ResourceNotFoundError(
        f"Không tìm thấy dataset {target_id!r}.",
        [{"field": "dataset_id", "record_id": target_id}],
    )


def save_api_analysis(
    analysis: AnalysisResult,
    graph_result: GraphResult,
    *,
    db_path: Path | None = None,
) -> str:
    """Lưu `AnalysisResult` cùng `GraphResult` vào PostgreSQL (nếu đặt `APP_DATABASE_URL`) hoặc SQLite."""
    _verify_analysis_provenance(analysis, graph_result, analysis.analysis_id)
    db_url = load_settings().database_url
    if db_url:
        return _save_analysis_sql(db_url, analysis, graph_result)

    history_path = db_path if db_path is not None else load_settings().history_db_path
    payload = {
        "analysis_id": analysis.analysis_id,
        "analysis": analysis.model_dump(mode="json"),
        "graph_result": graph_result.model_dump(mode="json"),
    }
    return save_record(API_ANALYSIS_KIND, analysis.analysis_id, payload, path=history_path)


def _save_analysis_sql(db_url: str, analysis: AnalysisResult, graph_result: GraphResult) -> str:
    engine = create_db_engine(db_url)
    recorded_at = datetime.now(UTC).isoformat()
    analysis_json = json.dumps(
        analysis.model_dump(mode="json"), ensure_ascii=False, allow_nan=False
    )
    graph_json = json.dumps(
        graph_result.model_dump(mode="json"), ensure_ascii=False, allow_nan=False
    )
    try:
        with engine.begin() as conn:
            existing = conn.execute(
                text("SELECT analysis_id FROM analyses WHERE analysis_id = :id"),
                {"id": analysis.analysis_id},
            ).fetchone()
            if existing is not None:
                return analysis.analysis_id
            conn.execute(
                text(
                    "INSERT INTO analyses ("
                    "analysis_id, dataset_id, graph_model_version, risk_model_version, "
                    "config_hash, created_at, analysis_json, graph_result_json, recorded_at"
                    ") VALUES ("
                    ":analysis_id, :dataset_id, :graph_model_version, :risk_model_version, "
                    ":config_hash, :created_at, :analysis_json, :graph_result_json, :recorded_at"
                    ")"
                ),
                {
                    "analysis_id": analysis.analysis_id,
                    "dataset_id": analysis.dataset_id,
                    "graph_model_version": analysis.graph_model_version,
                    "risk_model_version": analysis.risk_model_version,
                    "config_hash": analysis.config_hash,
                    "created_at": analysis.created_at.astimezone(UTC).isoformat(),
                    "analysis_json": analysis_json,
                    "graph_result_json": graph_json,
                    "recorded_at": recorded_at,
                },
            )
    except SQLAlchemyError as exc:
        raise DatabaseError(f"Không thể lưu kết quả phân tích vào CSDL: {exc}", []) from exc
    finally:
        engine.dispose()
    return analysis.analysis_id


def get_api_analysis(
    analysis_id: str,
    *,
    db_path: Path | None = None,
) -> tuple[AnalysisResult, GraphResult]:
    """Lấy cặp `(AnalysisResult, GraphResult)` đã lưu và xác minh provenance."""
    target_id = analysis_id.strip()
    if not target_id:
        raise ResourceNotFoundError(
            "analysis_id không được trống.",
            [{"field": "analysis_id", "record_id": analysis_id}],
        )

    db_url = load_settings().database_url
    if db_url:
        return _get_analysis_sql(db_url, target_id)

    history_path = db_path if db_path is not None else load_settings().history_db_path
    if not history_path.exists():
        raise ResourceNotFoundError(
            f"Không tìm thấy kết quả phân tích {target_id!r}.",
            [{"field": "analysis_id", "record_id": target_id}],
        )
    for row in list_records(API_ANALYSIS_KIND, path=history_path):
        if row["title"] != target_id:
            continue
        payload = get_record(row["id"], path=history_path)["payload"]
        analysis = AnalysisResult.model_validate_json(
            json.dumps(payload["analysis"], allow_nan=False)
        )
        graph_result = GraphResult.model_validate_json(
            json.dumps(payload["graph_result"], allow_nan=False)
        )
        _verify_analysis_provenance(analysis, graph_result, target_id)
        return analysis, graph_result
    raise ResourceNotFoundError(
        f"Không tìm thấy kết quả phân tích {target_id!r}.",
        [{"field": "analysis_id", "record_id": target_id}],
    )


def _get_analysis_sql(db_url: str, target_id: str) -> tuple[AnalysisResult, GraphResult]:
    engine = create_db_engine(db_url)
    try:
        with engine.begin() as conn:
            row = conn.execute(
                text(
                    "SELECT analysis_json, graph_result_json FROM analyses WHERE analysis_id = :id"
                ),
                {"id": target_id},
            ).fetchone()
    except SQLAlchemyError as exc:
        raise DatabaseError(f"Không thể đọc kết quả phân tích từ CSDL: {exc}", []) from exc
    finally:
        engine.dispose()

    if row is None:
        raise ResourceNotFoundError(
            f"Không tìm thấy kết quả phân tích {target_id!r}.",
            [{"field": "analysis_id", "record_id": target_id}],
        )
    analysis = AnalysisResult.model_validate_json(row[0])
    graph_result = GraphResult.model_validate_json(row[1])
    _verify_analysis_provenance(analysis, graph_result, target_id)
    return analysis, graph_result


def get_cached_explanation(
    cache_key: str,
    *,
    db_path: Path | None = None,
) -> ExplanationResult | None:
    """Đọc kết quả giải thích AI hợp lệ (`status == 'ok'`) từ cache theo `cache_key`."""
    db_url = load_settings().database_url
    if db_url:
        return _get_cached_explanation_sql(db_url, cache_key)

    history_path = db_path if db_path is not None else load_settings().history_db_path
    if not history_path.exists():
        return None
    for row in list_records(API_EXPLANATION_CACHE_KIND, path=history_path):
        if row["title"] != cache_key:
            continue
        payload = get_record(row["id"], path=history_path)["payload"]
        result = ExplanationResult.model_validate_json(
            json.dumps(payload["result"], allow_nan=False)
        )
        return result if result.status == "ok" else None
    return None


def _get_cached_explanation_sql(db_url: str, cache_key: str) -> ExplanationResult | None:
    engine = create_db_engine(db_url)
    try:
        with engine.begin() as conn:
            row = conn.execute(
                text(
                    "SELECT result_json FROM explanations WHERE cache_key = :key AND status = 'ok'"
                ),
                {"key": cache_key},
            ).fetchone()
    except SQLAlchemyError as exc:
        raise DatabaseError(f"Không thể đọc cache giải thích từ CSDL: {exc}", []) from exc
    finally:
        engine.dispose()

    if row is None:
        return None
    result = ExplanationResult.model_validate_json(row[0])
    return result if result.status == "ok" else None


def save_cached_explanation(
    cache_key: str,
    explanation: ExplanationResult,
    *,
    selected_finding_ids: list[str],
    question: str,
    model_digest: str = "",
    db_path: Path | None = None,
) -> bool:
    """Lưu cache giải thích khi và chỉ khi `explanation.status == 'ok'`.

    Trả về `True` nếu đã lưu (hoặc đã tồn tại trong cache), `False` nếu bỏ qua do không phải `ok`.
    """
    if explanation.status != "ok":
        return False

    db_url = load_settings().database_url
    if db_url:
        return _save_cached_explanation_sql(
            db_url,
            cache_key,
            explanation,
            selected_finding_ids=selected_finding_ids,
            question=question,
            model_digest=model_digest,
        )

    history_path = db_path if db_path is not None else load_settings().history_db_path
    payload = {
        "cache_key": cache_key,
        "analysis_id": explanation.analysis_id,
        "selected_finding_ids": sorted(dict.fromkeys(selected_finding_ids)),
        "model_id": explanation.model_id,
        "model_digest": model_digest,
        "prompt_version": explanation.prompt_version,
        "question": question.strip(),
        "result": explanation.model_dump(mode="json"),
    }
    save_record(API_EXPLANATION_CACHE_KIND, cache_key, payload, path=history_path)
    return True


def _save_cached_explanation_sql(
    db_url: str,
    cache_key: str,
    explanation: ExplanationResult,
    *,
    selected_finding_ids: list[str],
    question: str,
    model_digest: str,
) -> bool:
    engine = create_db_engine(db_url)
    created_at = datetime.now(UTC).isoformat()
    selected_json = json.dumps(
        sorted(dict.fromkeys(selected_finding_ids)), ensure_ascii=False, allow_nan=False
    )
    result_json = json.dumps(
        explanation.model_dump(mode="json"), ensure_ascii=False, allow_nan=False
    )
    try:
        with engine.begin() as conn:
            existing = conn.execute(
                text("SELECT cache_key FROM explanations WHERE cache_key = :key"),
                {"key": cache_key},
            ).fetchone()
            if existing is not None:
                return True
            conn.execute(
                text(
                    "INSERT INTO explanations ("
                    "cache_key, analysis_id, selected_finding_ids_json, model_id, model_digest, "
                    "prompt_version, question, status, result_json, created_at"
                    ") VALUES ("
                    ":cache_key, :analysis_id, :selected_finding_ids_json, :model_id, :model_digest, "
                    ":prompt_version, :question, :status, :result_json, :created_at"
                    ")"
                ),
                {
                    "cache_key": cache_key,
                    "analysis_id": explanation.analysis_id,
                    "selected_finding_ids_json": selected_json,
                    "model_id": explanation.model_id,
                    "model_digest": model_digest,
                    "prompt_version": explanation.prompt_version,
                    "question": question.strip(),
                    "status": explanation.status,
                    "result_json": result_json,
                    "created_at": created_at,
                },
            )
    except SQLAlchemyError as exc:
        raise DatabaseError(f"Không thể lưu cache giải thích vào CSDL: {exc}", []) from exc
    finally:
        engine.dispose()
    return True


__all__ = [
    "API_ANALYSIS_KIND",
    "API_EXPLANATION_CACHE_KIND",
    "DatabaseError",
    "explanation_cache_key",
    "get_api_analysis",
    "get_cached_explanation",
    "load_snapshot_by_id",
    "save_api_analysis",
    "save_cached_explanation",
]
