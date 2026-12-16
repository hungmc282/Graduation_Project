"""Hợp đồng dữ liệu chung, Pydantic v2 (ARCHITECTURE.md, mục 6).

Nguồn kiểu thực thi duy nhất của dự án. Phần của SV1: Asset, Service, Finding.
Connection và ExploitRule thuộc SV2 (mục 6.3); được khai báo ở đây chỉ để
DatasetSnapshot (mục 6.4) đầy đủ, SV2 là người duyệt và có thể sửa.

Quy ước: trường nullable vẫn BẮT BUỘC có mặt (không đặt default), null nghĩa là chưa biết.
"""

from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

SCHEMA_VERSION = "1.0.0"
INTERNET_ID = "INTERNET"  # điểm vào đặc biệt, không phải asset

FindingSource = Literal["synthetic", "scanner", "manual"]
DatasetSource = Literal["synthetic", "scanner", "manual", "mixed"]


class _CanonicalModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Asset(_CanonicalModel):
    asset_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    asset_type: str | None
    internet_facing: bool | None
    criticality: int | None = Field(ge=1, le=5)
    sensitive_data: bool | None


class Service(_CanonicalModel):
    service_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    protocol: Literal["tcp", "udp"]
    port: int = Field(ge=1, le=65535)
    product: str | None
    product_version: str | None


class Finding(_CanonicalModel):
    finding_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    service_id: str | None
    vulnerability_id: str = Field(min_length=1)
    cvss_score: float | None = Field(ge=0, le=10)
    epss_probability: float | None = Field(ge=0, le=1)
    is_kev: bool | None
    source: FindingSource
    evidence: list[str]
    observed_at: AwareDatetime | None
    enriched_at: AwareDatetime | None


class Connection(_CanonicalModel):
    """SV2 sở hữu (mục 6.3). Có hướng; source có thể là INTERNET_ID."""

    connection_id: str = Field(min_length=1)
    source_asset_id: str = Field(min_length=1)
    target_asset_id: str = Field(min_length=1)
    target_service_id: str | None
    allowed: bool
    evidence: list[str]


class ExploitRule(_CanonicalModel):
    """SV2 sở hữu (mục 6.3)."""

    rule_id: str = Field(min_length=1)
    source_asset_id: str = Field(min_length=1)
    target_asset_id: str = Field(min_length=1)
    required_finding_id: str | None
    required_state: str = Field(min_length=1)
    resulting_state: str = Field(min_length=1)
    rule_type: Literal["exploit", "trust"]
    evidence: list[str]


class DatasetSnapshot(_CanonicalModel):
    schema_version: str
    dataset_id: str = Field(min_length=1)
    created_at: AwareDatetime
    source: DatasetSource
    assets: list[Asset]
    services: list[Service]
    findings: list[Finding]
    connections: list[Connection]
    exploit_rules: list[ExploitRule]


class GraphConfig(_CanonicalModel):
    model_version: str = Field(min_length=1)
    entry_point_ids: list[str]
    target_asset_ids: list[str]
    max_depth: int = Field(gt=0)
    max_paths: int = Field(gt=0)


class AttackPath(_CanonicalModel):
    path_id: str = Field(min_length=1)
    target_asset_id: str = Field(min_length=1)
    asset_ids: list[str]
    rule_ids: list[str]
    finding_ids: list[str]


class GraphResult(_CanonicalModel):
    schema_version: str
    dataset_id: str
    graph_model_version: str
    patched_finding_ids: list[str]
    entry_point_ids: list[str]
    target_asset_ids: list[str]
    paths: list[AttackPath]
    search_complete: bool
    warnings: list[str]


class RiskConfig(_CanonicalModel):
    model_version: str = Field(min_length=1)
    ranking_metric: Literal["critical_paths_blocked", "remediation_impact"]
    parameters: dict[str, float]


class PriorityItem(_CanonicalModel):
    finding_id: str
    asset_id: str
    cvss_score: float | None = Field(ge=0, le=10)
    paths_before: int = Field(ge=0)
    paths_after: int = Field(ge=0)
    paths_blocked: int = Field(ge=0)
    blocked_path_ids: list[str]
    risk_after: float | None = Field(ge=0)
    remediation_impact: float | None
    priority_rank: int | None = Field(ge=1)
    reason_codes: list[str]


class AnalysisResult(_CanonicalModel):
    schema_version: str
    dataset_id: str
    analysis_id: str
    created_at: AwareDatetime
    graph_model_version: str
    risk_model_version: str
    config_hash: str
    patched_finding_ids: list[str]
    target_asset_ids: list[str]
    ranking_metric: Literal["critical_paths_blocked", "remediation_impact"]
    risk_score_status: Literal["not_implemented", "complete", "incomplete"]
    risk_before: float | None = Field(ge=0)
    baseline_cvss_order: list[str]
    results: list[PriorityItem]
    warnings: list[str]


ExplanationStatus = Literal["ok", "unavailable", "invalid_output"]


class ExplanationRequest(_CanonicalModel):
    """Đầu vào cho facade `explain_analysis` của SV4 (ARCHITECTURE.md, mục 6.7)."""

    analysis: AnalysisResult
    graph_result: GraphResult
    selected_finding_ids: list[str]


class ExplanationResult(_CanonicalModel):
    """Đầu ra có kiểm tra provenance cho giải thích LLM (ARCHITECTURE.md, mục 6.7)."""

    schema_version: str
    analysis_id: str = Field(min_length=1)
    status: ExplanationStatus
    text: str
    referenced_finding_ids: list[str]
    missing_information: list[str]
    model_id: str
    prompt_version: str = Field(min_length=1)
    warnings: list[str]


class AssetExtractionDraft(_CanonicalModel):
    """Bản nháp thuộc tính tài sản do LLM đề xuất, chờ xác nhận và SV1 validate."""

    draft_id: str = Field(min_length=1)
    description: str = Field(min_length=1)
    proposed_attributes: dict[str, str | bool | int | None]
    field_evidence: dict[str, list[str]]
    missing_fields: list[str]
