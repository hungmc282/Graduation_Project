"""FastAPI HTTP layer for Context-Aware Attack-Path Risk Prioritization (ARCHITECTURE.md, mục 8).

Lớp bọc mỏng gọi đúng facade của SV1, SV2, SV3 và SV4; không chứa công thức tính điểm hay
duyệt đồ thị riêng. Chạy local bằng:

    .venv/bin/uvicorn sv4_app_llm.api:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import logging
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from common.config import load_settings
from common.errors import (
    ContractError,
    ResourceNotFoundError,
    UnsupportedVersionError,
)
from common.schemas import (
    SCHEMA_VERSION,
    AnalysisResult,
    DatasetSnapshot,
    ExplanationRequest,
    ExplanationResult,
    GraphConfig,
    RiskConfig,
)
from sv1_data.db import DatabaseError
from sv2_attack_graph.service import build_graph
from sv3_risk.service import analyze
from sv4_app_llm.service import EXPLANATION_FACADE_PROMPT_VERSION, explain_analysis
from sv4_app_llm.services.api_store import (
    explanation_cache_key,
    get_api_analysis,
    get_cached_explanation,
    load_snapshot_by_id,
    save_api_analysis,
    save_cached_explanation,
)

logger = logging.getLogger(__name__)


class CreateAnalysisRequest(BaseModel):
    """Đầu vào chuẩn cho `POST /api/v1/analyses`."""

    model_config = ConfigDict(extra="forbid", strict=True)

    dataset_id: str = Field(min_length=1)
    patched_finding_ids: list[str] = Field(default_factory=list)
    graph_config: GraphConfig
    risk_config: RiskConfig


class CreateExplanationRequest(BaseModel):
    """Đầu vào chuẩn cho `POST /api/v1/explanations`."""

    model_config = ConfigDict(extra="forbid", strict=True)

    analysis_id: str = Field(min_length=1)
    selected_finding_ids: list[str] = Field(default_factory=list)
    question: str = "Giải thích thứ tự ưu tiên xử lý lỗ hổng dựa trên kết quả phân tích."
    model: str | None = None


def _request_id(request: Request) -> str:
    rid = getattr(request.state, "request_id", None)
    if isinstance(rid, str) and rid:
        return rid
    return f"req-{uuid4().hex[:12]}"


JSON_UTF8 = "application/json; charset=utf-8"


def _json_utf8(
    content: Any, *, status_code: int = 200, headers: dict[str, str] | None = None
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=content,
        headers=headers,
        media_type=JSON_UTF8,
    )


def _error_response(
    status_code: int,
    *,
    code: str,
    message: str,
    details: list[dict[str, Any]],
    request_id: str,
) -> JSONResponse:
    return _json_utf8(
        {
            "error": {
                "code": code,
                "message": message,
                "details": details,
                "request_id": request_id,
            }
        },
        status_code=status_code,
        headers={"X-Request-ID": request_id},
    )


def _validation_details(exc: RequestValidationError) -> list[dict[str, Any]]:
    details: list[dict[str, Any]] = []
    for err in exc.errors():
        loc = [str(part) for part in err.get("loc", ()) if part != "body"]
        details.append(
            {
                "field": ".".join(loc) or "<body_or_query>",
                "record_id": "",
                "reason": str(err.get("msg", "Dữ liệu không hợp lệ.")),
            }
        )
    return details


def create_app() -> FastAPI:
    """Khởi tạo ứng dụng FastAPI với đủ 5 endpoint `/api/v1` và error envelope thống nhất."""
    application = FastAPI(
        title="Attack-Path Risk Prioritization API",
        version=SCHEMA_VERSION,
        description=(
            "API cho hệ thống ưu tiên xử lý lỗ hổng dựa trên ngữ cảnh tài sản, "
            "đường tấn công và lan truyền rủi ro."
        ),
    )

    @application.middleware("http")
    async def attach_request_id(request: Request, call_next):
        incoming = request.headers.get("X-Request-ID", "").strip()
        rid = incoming or f"req-{uuid4().hex[:12]}"
        request.state.request_id = rid
        response = await call_next(request)
        response.headers["X-Request-ID"] = rid
        return response

    @application.exception_handler(UnsupportedVersionError)
    async def handle_unsupported_version(request: Request, exc: UnsupportedVersionError):
        return _error_response(
            409,
            code=exc.code,
            message=exc.message,
            details=exc.details,
            request_id=_request_id(request),
        )

    @application.exception_handler(ResourceNotFoundError)
    async def handle_not_found(request: Request, exc: ResourceNotFoundError):
        return _error_response(
            404,
            code=exc.code,
            message=exc.message,
            details=exc.details,
            request_id=_request_id(request),
        )

    @application.exception_handler(ContractError)
    async def handle_contract_error(request: Request, exc: ContractError):
        return _error_response(
            422,
            code=exc.code,
            message=exc.message,
            details=exc.details,
            request_id=_request_id(request),
        )

    @application.exception_handler(DatabaseError)
    async def handle_database_error(request: Request, exc: DatabaseError):
        logger.warning("Database unavailable [request_id=%s]: %s", _request_id(request), exc.code)
        return _error_response(
            503,
            code="SERVICE_UNAVAILABLE",
            message="Dịch vụ cơ sở dữ liệu hiện không sẵn sàng.",
            details=exc.details,
            request_id=_request_id(request),
        )

    @application.exception_handler(RequestValidationError)
    async def handle_request_validation(request: Request, exc: RequestValidationError):
        return _error_response(
            422,
            code="VALIDATION_ERROR",
            message="Dữ liệu yêu cầu không đúng định dạng hợp đồng.",
            details=_validation_details(exc),
            request_id=_request_id(request),
        )

    @application.exception_handler(StarletteHTTPException)
    async def handle_http_exception(request: Request, exc: StarletteHTTPException):
        code_map = {
            404: "RESOURCE_NOT_FOUND",
            405: "METHOD_NOT_ALLOWED",
            409: "CONFLICT",
            422: "VALIDATION_ERROR",
            503: "SERVICE_UNAVAILABLE",
        }
        return _error_response(
            exc.status_code,
            code=code_map.get(exc.status_code, "HTTP_ERROR"),
            message=str(exc.detail),
            details=[],
            request_id=_request_id(request),
        )

    @application.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception):
        rid = _request_id(request)
        logger.exception("Unhandled API error [request_id=%s]", rid, exc_info=exc)
        return _error_response(
            500,
            code="INTERNAL_ERROR",
            message="Đã xảy ra lỗi hệ thống không mong đợi.",
            details=[],
            request_id=rid,
        )

    router = APIRouter(prefix="/api/v1")

    @router.get("/health")
    def health() -> dict[str, str]:
        """Kiểm tra backend hoạt động độc lập, không phụ thuộc Ollama."""
        settings = load_settings()
        return {
            "status": "ok",
            "schema_version": SCHEMA_VERSION,
            "env": settings.env,
        }

    @router.get("/datasets/{dataset_id}", response_model=DatasetSnapshot)
    def get_dataset(dataset_id: str) -> JSONResponse:
        """Trả trực tiếp `DatasetSnapshot` hợp lệ đã lưu theo `dataset_id`."""
        snapshot = load_snapshot_by_id(dataset_id)
        return _json_utf8(snapshot.model_dump(mode="json"))

    @router.post("/analyses", response_model=AnalysisResult)
    def create_analysis(body: CreateAnalysisRequest) -> JSONResponse:
        """Chạy SV2 `build_graph` + SV3 `analyze`, lưu kết quả và trả `AnalysisResult`."""
        snapshot = load_snapshot_by_id(body.dataset_id)
        graph_result = build_graph(snapshot, body.patched_finding_ids, body.graph_config)
        analysis = analyze(
            snapshot,
            body.patched_finding_ids,
            body.graph_config,
            body.risk_config,
        )
        save_api_analysis(analysis, graph_result)
        return _json_utf8(analysis.model_dump(mode="json"))

    @router.get("/analyses/{analysis_id}", response_model=AnalysisResult)
    def get_analysis(analysis_id: str) -> JSONResponse:
        """Lấy lại `AnalysisResult` đã lưu theo `analysis_id`."""
        analysis, _ = get_api_analysis(analysis_id)
        return _json_utf8(analysis.model_dump(mode="json"))

    @router.post("/explanations", response_model=ExplanationResult)
    def create_explanation(body: CreateExplanationRequest) -> JSONResponse:
        """Nạp kết quả + graph đúng provenance, kiểm tra cache rồi gọi facade `explain_analysis`."""
        analysis, graph_result = get_api_analysis(body.analysis_id)
        effective_model = (body.model or load_settings().ollama_model).strip()
        cache_key = explanation_cache_key(
            analysis_id=analysis.analysis_id,
            selected_finding_ids=body.selected_finding_ids,
            model_id=effective_model,
            prompt_version=EXPLANATION_FACADE_PROMPT_VERSION,
            question=body.question,
        )
        cached = get_cached_explanation(cache_key)
        if cached is not None:
            return _json_utf8(
                cached.model_dump(mode="json"),
                headers={"X-Explanation-Cache": "HIT"},
            )
        explanation = explain_analysis(
            ExplanationRequest(
                analysis=analysis,
                graph_result=graph_result,
                selected_finding_ids=body.selected_finding_ids,
            ),
            question=body.question,
            model=body.model,
        )
        if explanation.status == "ok":
            save_cached_explanation(
                cache_key,
                explanation,
                selected_finding_ids=body.selected_finding_ids,
                question=body.question,
            )
        return _json_utf8(
            explanation.model_dump(mode="json"),
            headers={"X-Explanation-Cache": "MISS"},
        )

    application.include_router(router)
    return application


app = create_app()

__all__ = ["CreateAnalysisRequest", "CreateExplanationRequest", "app", "create_app"]
