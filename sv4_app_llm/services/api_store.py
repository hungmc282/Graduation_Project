"""Lưu trữ và tra cứu DatasetSnapshot / AnalysisResult cho FastAPI (ARCHITECTURE.md, mục 8)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from common.config import PROJECT_ROOT, load_settings
from common.errors import ContractError, ResourceNotFoundError
from common.schemas import AnalysisResult, DatasetSnapshot, GraphResult
from sv1_data.db import DatabaseError, create_db_engine
from sv1_data.repository import DatasetRepository
from sv1_data.service import DATASET_FILENAME, load_dataset, validate_dataset
from sv4_app_llm.storage.repository import get_record, list_records, save_record

API_ANALYSIS_KIND = "api_analysis"
INPUT_DATASET_KIND = "input_dataset"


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

    Raises:
        ResourceNotFoundError: không tìm thấy dataset.
        DatabaseError: lỗi kết nối/truy vấn CSDL khi `APP_DATABASE_URL` được cấu hình.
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
    """Lưu `AnalysisResult` cùng `GraphResult` khớp provenance để tra cứu & giải thích sau."""
    history_path = db_path if db_path is not None else load_settings().history_db_path
    payload = {
        "analysis_id": analysis.analysis_id,
        "analysis": analysis.model_dump(mode="json"),
        "graph_result": graph_result.model_dump(mode="json"),
    }
    return save_record(API_ANALYSIS_KIND, analysis.analysis_id, payload, path=history_path)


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
        if (
            analysis.dataset_id != graph_result.dataset_id
            or analysis.graph_model_version != graph_result.graph_model_version
            or set(analysis.patched_finding_ids) != set(graph_result.patched_finding_ids)
        ):
            raise ContractError(
                "Bản ghi phân tích đã lưu có provenance không nhất quán.",
                [{"field": "analysis_id", "record_id": target_id}],
            )
        return analysis, graph_result
    raise ResourceNotFoundError(
        f"Không tìm thấy kết quả phân tích {target_id!r}.",
        [{"field": "analysis_id", "record_id": target_id}],
    )


__all__ = [
    "API_ANALYSIS_KIND",
    "DatabaseError",
    "get_api_analysis",
    "load_snapshot_by_id",
    "save_api_analysis",
]
