"""Export saved evidence to JSON, Markdown, CSV and PDF; never recalculate engine scores.

Hỗ trợ hai chế độ báo cáo theo đề cương MoTaDoAnSU27 (Mục 5, Module 12) và ARCHITECTURE.md (§6.7):
- `executive`: Báo cáo quản trị (tóm tắt rủi ro, bảng ưu tiên gọn, khuyến nghị và cảnh báo).
- `technical`: Báo cáo kỹ thuật (đầy đủ provenance, đường tấn công, lý do xếp hạng, baseline và giả định).
"""

from __future__ import annotations

import csv
import io
import json
import unicodedata
from pathlib import Path
from typing import Any, Literal

from fpdf import FPDF

ReportType = Literal["executive", "technical"]
VALID_REPORT_TYPES: tuple[ReportType, ...] = ("executive", "technical")

_FONT_CANDIDATES: tuple[tuple[Path, Path], ...] = (
    # macOS — ưu tiên Tahoma vì dấu tiếng Việt (hỏi/ngã/sắc) rõ nét nhất ở cỡ 8–10pt
    (
        Path("/System/Library/Fonts/Supplemental/Tahoma.ttf"),
        Path("/System/Library/Fonts/Supplemental/Tahoma Bold.ttf"),
    ),
    (
        Path("/System/Library/Fonts/Supplemental/Arial.ttf"),
        Path("/System/Library/Fonts/Supplemental/Arial Bold.ttf"),
    ),
    # Ubuntu / Debian / Docker / GitHub Actions CI
    (
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ),
    (
        Path("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"),
        Path("/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"),
    ),
    # Windows
    (
        Path("C:/Windows/Fonts/tahoma.ttf"),
        Path("C:/Windows/Fonts/tahomabd.ttf"),
    ),
    (
        Path("C:/Windows/Fonts/arial.ttf"),
        Path("C:/Windows/Fonts/arialbd.ttf"),
    ),
)


def _validate_report_type(report_type: str) -> ReportType:
    if report_type not in VALID_REPORT_TYPES:
        raise ValueError("Loại báo cáo phải là 'executive' hoặc 'technical'.")
    return report_type  # type: ignore[return-value]


def _validate_explanation_provenance(
    analysis: dict[str, Any], explanation: dict[str, Any] | None
) -> None:
    if explanation is None:
        return
    analysis_id = analysis["analysis_id"]
    if "analysis_ids" in explanation:
        if analysis_id not in explanation["analysis_ids"]:
            raise ValueError("Giải thích không thuộc báo cáo.")
        return
    if explanation.get("analysis_id") != analysis_id:
        raise ValueError("Giải thích không thuộc báo cáo.")


def _fmt_number(value: float | int | None, *, digits: int = 2) -> str:
    if value is None:
        return "N/A"
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return str(value)
    return f"{value:.{digits}f}"


def _safe_csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if text and text[0] in ("=", "+", "@"):
        return "'" + text
    if text.startswith("-") and not _looks_numeric(text):
        return "'" + text
    return text


def _looks_numeric(text: str) -> bool:
    try:
        float(text)
    except ValueError:
        return False
    return True


BASELINE_LABELS: dict[str, str] = {
    "cvss_only": "CVSS-only",
    "epss_only": "EPSS-only",
    "cvss_kev": "CVSS + KEV",
    "weighted_no_graph": "Weighted (không xét Attack Graph)",
}


def _baseline_rows(analysis: dict[str, Any], details: dict[str, Any]) -> list[tuple[str, str]]:
    """Thứ tự xếp hạng của 4 baseline do SV3 tính và phương pháp đề xuất (không tính lại)."""
    baselines = details.get("baselines") or {}
    rows: list[tuple[str, str]] = []
    for key, label in BASELINE_LABELS.items():
        items = baselines.get(key)
        if not items:
            continue
        ordered = sorted(items, key=lambda item: (item["rank"], item["finding_id"]))
        rows.append((label, _format_ranked(ordered, "rank")))
    if analysis["results"]:
        rows.append(
            (
                "Đề xuất: Context + Attack Path + Risk Propagation",
                _format_ranked(analysis["results"], "priority_rank"),
            )
        )
    return rows


def _format_ranked(items: list[dict[str, Any]], rank_key: str) -> str:
    """Hiển thị thứ tự, giữ đồng hạng bằng dấu `=` (ví dụ: F01 = F02 > F03)."""
    groups: dict[int, list[str]] = {}
    for item in items:
        groups.setdefault(item[rank_key], []).append(item["finding_id"])
    return " > ".join(" = ".join(sorted(ids)) for _, ids in sorted(groups.items()))


def _decision_data_lines(details: dict[str, Any]) -> list[str]:
    """Dữ liệu đầu vào và tham số đã dùng để tạo quyết định (đề cương mục 5, module 12)."""
    lines: list[str] = []
    if details.get("dataset_hash"):
        lines.append(f"Dataset hash (SHA-256): {details['dataset_hash']}")
    if details.get("graph_result_hash"):
        lines.append(f"Graph result hash (SHA-256): {details['graph_result_hash']}")
    params = details.get("parameters") or {}
    if params:
        joined = ", ".join(f"{key}={value}" for key, value in params.items())
        lines.append(f"Tham số mô hình rủi ro: {joined}")
    for key, label in (
        ("score_meaning", "Ý nghĩa điểm"),
        ("action_unit", "Đơn vị hành động"),
        ("tie_policy", "Chính sách đồng hạng"),
    ):
        if details.get(key):
            lines.append(f"{label}: {details[key]}")
    return lines or ["Không có chi tiết tham số trong báo cáo này."]


def _extract_sections(
    envelope: dict[str, Any], explanation: dict[str, Any] | None
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    report = envelope["report"]
    analysis = report["analysis"]
    _validate_explanation_provenance(analysis, explanation)
    details = report.get("details") or {}
    graph = report.get("graph") or {}
    paths = list(graph.get("paths") or [])
    return analysis, details, graph, paths


def export_json(envelope: dict[str, Any], explanation: dict[str, Any] | None = None) -> bytes:
    """Xuất toàn bộ bằng chứng phân tích và giải thích (nếu có) dạng JSON UTF-8."""
    _validate_explanation_provenance(envelope["report"]["analysis"], explanation)
    return json.dumps(
        {"envelope": envelope, "explanation": explanation},
        ensure_ascii=False,
        indent=2,
        allow_nan=False,
    ).encode("utf-8")


def export_markdown(
    envelope: dict[str, Any],
    explanation: dict[str, Any] | None = None,
    *,
    report_type: ReportType = "technical",
) -> bytes:
    """Xuất báo cáo Quản trị (`executive`) hoặc Kỹ thuật (`technical`) dạng Markdown UTF-8."""
    mode = _validate_report_type(report_type)
    analysis, details, graph, paths = _extract_sections(envelope, explanation)
    title = (
        "# Báo cáo quản trị — Ưu tiên xử lý lỗ hổng"
        if mode == "executive"
        else "# Báo cáo ưu tiên xử lý lỗ hổng"
    )
    lines = [
        title,
        "",
        f"- Loại báo cáo: {'Quản trị (Executive)' if mode == 'executive' else 'Kỹ thuật (Technical)'}",
        f"- Nguồn: {envelope['source']}",
        f"- Analysis ID: {analysis['analysis_id']}",
        f"- Dataset: {analysis['dataset_id']}",
        f"- Thời điểm phân tích: {analysis['created_at']}",
        f"- Graph model: {analysis['graph_model_version']}",
        f"- Risk model: {analysis['risk_model_version']}",
        f"- Tài sản đích: {', '.join(analysis['target_asset_ids'])}",
        f"- Đã vá: {', '.join(analysis['patched_finding_ids']) or 'Không'}",
        f"- Điểm rủi ro: {analysis['risk_before']}",
        f"- Số đường tấn công tới đích: {len(paths)}",
    ]
    if mode == "technical":
        lines.append(f"- Config hash: {analysis['config_hash']}")
        lines.append(f"- Thước đo xếp hạng: {analysis['ranking_metric']}")
        lines.append(f"- Trạng thái điểm rủi ro: {analysis['risk_score_status']}")
        if graph:
            lines.append(f"- Tìm kiếm đầy đủ (search_complete): {graph.get('search_complete')}")

    lines += [
        "",
        "## Bảng xếp hạng ưu tiên khắc phục",
        "",
    ]
    if mode == "executive":
        lines += [
            "| Hạng | Finding | Tài sản | CVSS | Đường chặn được | Mức giảm rủi ro |",
            "|---:|---|---|---:|---:|---:|",
        ]
        for row in analysis["results"]:
            lines.append(
                f"| {row['priority_rank']} | {row['finding_id']} | {row['asset_id']} | "
                f"{row['cvss_score']} | {row['paths_blocked']} | {row['remediation_impact']} |"
            )
    else:
        lines += [
            "| Finding | Tài sản | CVSS | Đường chặn | Mức giảm rủi ro | Hạng | Lý do |",
            "|---|---|---:|---:|---:|---:|---|",
        ]
        for row in analysis["results"]:
            reasons = ", ".join(row.get("reason_codes") or [])
            lines.append(
                f"| {row['finding_id']} | {row['asset_id']} | {row['cvss_score']} | "
                f"{row['paths_blocked']} | {row['remediation_impact']} | {row['priority_rank']} | {reasons} |"
            )

    baseline_cvss = analysis.get("baseline_cvss_order") or []
    if baseline_cvss:
        lines += [
            "",
            "## Đối chiếu thứ tự CVSS truyền thống",
            "",
            f"- Thứ tự CVSS-only: {' → '.join(baseline_cvss)}",
        ]

    if mode == "technical":
        lines += ["", "## Các đường tấn công tới tài sản đích", ""]
        if paths:
            for path in paths:
                chain = " → ".join(path["asset_ids"])
                findings = ", ".join(path.get("finding_ids") or []) or "Không yêu cầu finding"
                lines.append(f"- `{path['path_id']}`: {chain} (findings: {findings})")
        else:
            lines.append(
                "- Không còn đường tấn công khả thi tới tài sản đích trong phạm vi mô hình."
            )
        comparison = _baseline_rows(analysis, details)
        if comparison:
            lines += [
                "",
                "## So sánh với các baseline (phương pháp chuẩn)",
                "",
                "| Phương pháp | Thứ tự xếp hạng |",
                "|---|---|",
            ] + [f"| {label} | {order} |" for label, order in comparison]
        lines += ["", "## Dữ liệu dùng để tạo quyết định", ""]
        lines += [f"- {line}" for line in _decision_data_lines(details)]

    lines += ["", "## Cảnh báo", ""] + [f"- {w}" for w in analysis["warnings"]]
    assumptions = details.get("assumptions") or []
    if assumptions:
        lines += ["", "## Giả định", ""] + [f"- {s}" for s in assumptions]

    if explanation:
        lines += [
            "",
            "## AI giải thích — chưa kiểm chứng nội dung",
            "",
            f"Model: {explanation.get('model_id', '')}; prompt: {explanation.get('prompt_version', '')}",
        ]
        if explanation.get("created_at"):
            lines.append(f"Thời điểm: {explanation['created_at']}")
        if explanation.get("question"):
            lines.append("Câu hỏi: " + explanation["question"])
        lines += ["", explanation.get("text", "")]
    return "\n".join(lines).encode("utf-8")


def export_csv(
    envelope: dict[str, Any],
    explanation: dict[str, Any] | None = None,
    *,
    report_type: ReportType = "technical",
) -> bytes:
    """Xuất bảng ưu tiên kèm provenance dạng CSV (UTF-8 BOM để mở trực tiếp bằng Excel)."""
    mode = _validate_report_type(report_type)
    analysis, _details, _graph, _paths = _extract_sections(envelope, explanation)
    buffer = io.StringIO()
    if mode == "executive":
        fieldnames = [
            "priority_rank",
            "finding_id",
            "asset_id",
            "cvss_score",
            "paths_blocked",
            "risk_before",
            "risk_after",
            "remediation_impact",
            "dataset_id",
            "analysis_id",
            "source",
            "created_at",
        ]
    else:
        fieldnames = [
            "priority_rank",
            "finding_id",
            "asset_id",
            "cvss_score",
            "paths_before",
            "paths_after",
            "paths_blocked",
            "blocked_path_ids",
            "risk_before",
            "risk_after",
            "remediation_impact",
            "reason_codes",
            "dataset_id",
            "analysis_id",
            "source",
            "created_at",
            "graph_model_version",
            "risk_model_version",
            "config_hash",
            "ranking_metric",
            "risk_score_status",
            "target_asset_ids",
            "patched_finding_ids",
            "warnings",
        ]

    writer = csv.DictWriter(buffer, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    common_meta = {
        "dataset_id": analysis["dataset_id"],
        "analysis_id": analysis["analysis_id"],
        "source": envelope["source"],
        "created_at": analysis["created_at"],
        "risk_before": analysis["risk_before"],
        "graph_model_version": analysis["graph_model_version"],
        "risk_model_version": analysis["risk_model_version"],
        "config_hash": analysis["config_hash"],
        "ranking_metric": analysis["ranking_metric"],
        "risk_score_status": analysis["risk_score_status"],
        "target_asset_ids": ";".join(analysis["target_asset_ids"]),
        "patched_finding_ids": ";".join(analysis["patched_finding_ids"]),
        "warnings": " | ".join(analysis["warnings"]),
    }
    for row in analysis["results"]:
        full_row = {
            **common_meta,
            "priority_rank": row["priority_rank"],
            "finding_id": row["finding_id"],
            "asset_id": row["asset_id"],
            "cvss_score": row["cvss_score"],
            "paths_before": row["paths_before"],
            "paths_after": row["paths_after"],
            "paths_blocked": row["paths_blocked"],
            "blocked_path_ids": ";".join(row.get("blocked_path_ids") or []),
            "risk_after": row["risk_after"],
            "remediation_impact": row["remediation_impact"],
            "reason_codes": ";".join(row.get("reason_codes") or []),
        }
        writer.writerow({key: _safe_csv_cell(full_row[key]) for key in fieldnames})
    return buffer.getvalue().encode("utf-8-sig")


def _find_unicode_font() -> tuple[Path, Path] | None:
    for regular, bold in _FONT_CANDIDATES:
        if regular.is_file():
            return regular, bold if bold.is_file() else regular
    return None


def _ascii_fallback(text: str) -> str:
    replaced = (
        text.replace("đ", "d")
        .replace("Đ", "D")
        .replace("→", "->")
        .replace("—", "-")
        .replace("–", "-")
        .replace("·", "|")
    )
    normalized = unicodedata.normalize("NFKD", replaced)
    return "".join(ch for ch in normalized if ord(ch) < 128)


SOURCE_LABELS_VI: dict[str, str] = {
    "synthetic": "Dữ liệu mô phỏng",
    "scanner": "Kết quả quét thực tế",
    "manual": "Nhập thủ công",
    "mixed": "Kết hợp nhiều nguồn",
}

METRIC_LABELS_VI: dict[str, str] = {
    "remediation_impact": "Mức giảm rủi ro",
    "critical_paths_blocked": "Số đường tấn công bị chặn",
}

SCORE_STATUS_LABELS_VI: dict[str, str] = {
    "complete": "Hoàn chỉnh",
    "incomplete": "Chưa đầy đủ",
    "not_implemented": "Chưa áp dụng",
}

PARAM_LABELS_VI: dict[str, str] = {
    "severity_weight": "Trọng số CVSS",
    "epss_weight": "Trọng số EPSS",
    "kev_weight": "Trọng số KEV",
    "exposure_weight": "Trọng số phơi nhiễm",
    "criticality_weight": "Trọng số quan trọng tài sản",
    "sensitive_weight": "Trọng số dữ liệu nhạy cảm",
}

BASELINE_LABELS_VI: dict[str, str] = {
    "cvss_only": "Chỉ theo CVSS",
    "epss_only": "Chỉ theo EPSS",
    "cvss_kev": "Kết hợp CVSS + KEV",
    "weighted_no_graph": "Trọng số đơn lẻ (không xét đường tấn công)",
}

ASSUMPTION_LABELS_VI: tuple[tuple[str, str], ...] = (
    (
        "SV2 supplies a complete feasible path set",
        "Bộ dựng đồ thị đã tìm đầy đủ các đường tấn công khả thi trong giới hạn cấu hình.",
    ),
    (
        "Patching removes transitions",
        "Việc vá lỗ hổng chỉ loại bỏ bước khai thác tương ứng, không phát sinh đường tấn công mới hay lỗi cấu hình phụ.",
    ),
    (
        "Trust steps retain multiplier 1",
        "Các bước kết nối tin cậy sẵn giữ hệ số truyền bằng 1 (giả định môi trường thử nghiệm).",
    ),
    (
        "Max over alternative paths",
        "Khi có nhiều đường song song tới cùng tài sản đích, mô hình lấy đường nguy hiểm nhất làm đại diện xếp hạng (không giả định các đường độc lập xác suất).",
    ),
    (
        "Only target-reaching path prefixes",
        "Chỉ các tài sản nằm trên đường dẫn tới tài sản đích mới được tính vào độ mạnh lan truyền rủi ro.",
    ),
)

DETAIL_TEXT_VI: tuple[tuple[str, str], ...] = (
    (
        "Relative heuristic index",
        "Chỉ số ưu tiên tương đối trên thang 0–100, không phải xác suất bị tấn công thực tế.",
    ),
    (
        "finding_id occurrence",
        "Thực hiện theo từng mã lỗ hổng trên từng tài sản; mô phỏng vá nhóm được tính lại đồ thị từ đầu (không cộng dồn đơn lẻ).",
    ),
    (
        "Dense ranks",
        "Xếp hạng liên tiếp (1, 1, 2) sau khi làm tròn mức giảm rủi ro đến 9 chữ số thập phân; mã lỗ hổng chỉ để ổn định thứ tự hiển thị.",
    ),
)

REASON_LABELS: dict[str, str] = {
    "REDUCES_SYSTEM_RISK": "Giảm rủi ro toàn hệ thống",
    "BLOCKS_TARGET_PATH": "Chặn đường tấn công tới tài sản đích",
    "ON_CRITICAL_TARGET_PATH": "Nằm trên đường tới tài sản trọng yếu",
    "NO_ADDITIONAL_RISK_REDUCTION": "Không giảm thêm rủi ro tới tài sản đích",
    "NO_ADDITIONAL_PATH_BLOCKED": "Không chặn thêm đường tấn công nào",
    "MISSING_CVSS": "Thiếu điểm CVSS",
}

WARNING_VI_LABELS: tuple[tuple[str, str], ...] = (
    (
        "HEURISTIC_INDEX",
        "Điểm rủi ro là chỉ số so sánh tương đối để xếp thứ tự ưu tiên, không phải xác suất bị tấn công thực tế.",
    ),
    (
        "SYNTHETIC_DATA",
        "Báo cáo đang chạy trên bộ dữ liệu mô phỏng, không phải kết quả quét hạ tầng thực tế.",
    ),
)


def _translate_prefix(text: str, mapping: tuple[tuple[str, str], ...]) -> str:
    for prefix, vi in mapping:
        if text.startswith(prefix):
            return vi
    return text


def _baseline_rows_vi(analysis: dict[str, Any], details: dict[str, Any]) -> list[tuple[str, str]]:
    baselines = details.get("baselines") or {}
    rows: list[tuple[str, str]] = []
    for key, label in BASELINE_LABELS_VI.items():
        items = baselines.get(key)
        if not items:
            continue
        ordered = sorted(items, key=lambda item: (item["rank"], item["finding_id"]))
        rows.append((label, _format_ranked(ordered, "rank")))
    if analysis["results"]:
        rows.append(
            (
                "Đề xuất (Ngữ cảnh + Đường tấn công + Lan truyền)",
                _format_ranked(analysis["results"], "priority_rank"),
            )
        )
    return rows


def _decision_data_lines_vi(details: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    if details.get("dataset_hash"):
        lines.append(f"Mã băm bộ dữ liệu (SHA-256): {details['dataset_hash']}")
    if details.get("graph_result_hash"):
        lines.append(f"Mã băm kết quả đồ thị (SHA-256): {details['graph_result_hash']}")
    params = details.get("parameters") or {}
    if params:
        joined = ", ".join(
            f"{PARAM_LABELS_VI.get(key, key)} = {value}" for key, value in params.items()
        )
        lines.append(f"Tham số mô hình rủi ro: {joined}")
    for key, label in (
        ("score_meaning", "Ý nghĩa điểm"),
        ("action_unit", "Đơn vị hành động"),
        ("tie_policy", "Chính sách đồng hạng"),
    ):
        if details.get(key):
            translated = _translate_prefix(str(details[key]), DETAIL_TEXT_VI)
            lines.append(f"{label}: {translated}")
    return lines or ["Không có chi tiết tham số trong báo cáo này."]


def _format_timestamp(iso_str: str) -> str:
    text = str(iso_str)
    if "T" in text:
        date_part, time_part = text.split("T", 1)
        parts = date_part.split("-")
        if len(parts) == 3:
            hhmm = time_part[:5]
            return f"{parts[2]}/{parts[1]}/{parts[0]} {hhmm} UTC"
    return text


def _reduction_percent(impact: float | None, risk_before: float | None) -> str:
    if impact is None or risk_before is None or risk_before <= 0:
        return "0%" if impact == 0 else "N/A"
    pct = max(0.0, min(100.0, (impact / risk_before) * 100.0))
    return f"{pct:.0f}%"


def _human_reason(code: str) -> str:
    return REASON_LABELS.get(code, code)


def _human_warning_vi(warning: str) -> str:
    return _translate_prefix(warning, WARNING_VI_LABELS)


def _human_assumption_vi(assumption: str) -> str:
    return _translate_prefix(assumption, ASSUMPTION_LABELS_VI)


def _candidate_epss_kev(details: dict[str, Any], finding_id: str) -> tuple[str, str]:
    cand = (details.get("candidate_details") or {}).get(finding_id) or {}
    comp = cand.get("local_components") or {}
    epss = comp.get("epss")
    kev = comp.get("kev")
    epss_str = f"{epss * 100:.0f}%" if isinstance(epss, (int, float)) else "N/A"
    if isinstance(kev, (int, float)):
        kev_str = "Có" if kev >= 0.5 else "Không"
    else:
        kev_str = "N/A"
    return epss_str, kev_str


ASSET_TYPE_LABELS_VI: dict[str, str] = {
    "web": "Máy chủ Web",
    "web_server": "Máy chủ Web",
    "application": "Máy chủ Ứng dụng",
    "app": "Máy chủ Ứng dụng",
    "database": "Cơ sở dữ liệu",
    "db": "Cơ sở dữ liệu",
    "test": "Máy chủ Thử nghiệm",
    "server": "Máy chủ",
    "workstation": "Máy trạm",
    "network": "Thiết bị mạng",
    "storage": "Hệ thống lưu trữ",
}


def _build_context_maps(
    workspace: dict[str, Any] | None,
) -> tuple[
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
]:
    if not workspace:
        return {}, {}, {}
    dataset = workspace.get("dataset") or {}
    assets = workspace.get("assets") or dataset.get("assets") or []
    findings = workspace.get("findings") or dataset.get("findings") or []
    services = workspace.get("services") or dataset.get("services") or []
    return (
        {a["asset_id"]: a for a in assets if isinstance(a, dict) and "asset_id" in a},
        {f["finding_id"]: f for f in findings if isinstance(f, dict) and "finding_id" in f},
        {s["service_id"]: s for s in services if isinstance(s, dict) and "service_id" in s},
    )


def _service_label(service_id: str | None, service_map: dict[str, dict[str, Any]]) -> str:
    if not service_id:
        return "Không gắn dịch vụ cụ thể"
    info = service_map.get(service_id)
    if not info:
        return service_id
    proto = str(info.get("protocol") or "").lower()
    port = info.get("port")
    endpoint = f"{proto}/{port}" if proto and port is not None else service_id
    product = (info.get("product") or "").strip()
    version = (info.get("product_version") or "").strip()
    if product and version:
        return f"{endpoint} — {product} {version} ({service_id})"
    if product:
        return f"{endpoint} — {product} ({service_id})"
    return f"{endpoint} — chưa ghi nhận tên sản phẩm/phiên bản ({service_id})"


def _asset_label(
    asset_id: str, asset_map: dict[str, dict[str, Any]], *, plain: bool = False
) -> str:
    if asset_id == "INTERNET":
        return "Internet"
    info = asset_map.get(asset_id)
    if not info:
        return asset_id
    name = (info.get("name") or "").strip()
    atype = (info.get("asset_type") or "").strip().lower()
    type_vi = ASSET_TYPE_LABELS_VI.get(atype, info.get("asset_type") or "")
    if name and name != asset_id:
        return f"{name} - {asset_id}" if plain else f"{name} ({asset_id})"
    if type_vi:
        return f"{asset_id} - {type_vi}" if plain else f"{asset_id} ({type_vi})"
    return asset_id


def _finding_label(
    finding_id: str, finding_map: dict[str, dict[str, Any]], *, bracket: bool = False
) -> str:
    info = finding_map.get(finding_id)
    if not info:
        return finding_id
    vuln_id = (info.get("vulnerability_id") or "").strip()
    if vuln_id and vuln_id != finding_id:
        return f"{finding_id} [{vuln_id}]" if bracket else f"{finding_id} ({vuln_id})"
    return finding_id


def _human_evidence_vi(text: str) -> str:
    if text.startswith("SYNTHETIC:"):
        return (
            "Dữ liệu mô phỏng: điểm mức độ nghiêm trọng, EPSS, KEV và giả định khai thác "
            "là đầu vào thử nghiệm tạo tay, không phải dữ liệu tình báo thực tế."
        )
    return text


def _executive_summary(
    analysis: dict[str, Any],
    paths: list[dict[str, Any]],
    source: str,
    asset_map: dict[str, dict[str, Any]],
    finding_map: dict[str, dict[str, Any]],
) -> list[str]:
    """Tóm tắt điều hành bằng tiếng Việt phổ thông cho lãnh đạo / báo cáo viên không chuyên IT."""
    targets = (
        ", ".join(_asset_label(t, asset_map, plain=True) for t in analysis["target_asset_ids"])
        or "tài sản trọng yếu"
    )
    risk_before = analysis["risk_before"]
    lines: list[str] = []
    if paths:
        sample_chain = " -> ".join(_asset_label(a, asset_map) for a in paths[0]["asset_ids"])
        lines.append(
            f"Hệ thống hiện ghi nhận {len(paths)} đường tấn công khả thi dẫn tới tài sản trọng yếu "
            f"{targets}, ví dụ: {sample_chain}. Chỉ số rủi ro trên đường tấn công hiện là "
            f"{_fmt_number(risk_before)}/100."
        )
    else:
        lines.append(
            f"Hiện không còn đường tấn công khả thi nào tới tài sản trọng yếu {targets} trong phạm vi "
            f"mô hình đang xét (chỉ số rủi ro tới đích: {_fmt_number(risk_before)}/100)."
        )
    results = analysis["results"]
    top = [r for r in results if r["priority_rank"] == 1]
    if top and (top[0]["remediation_impact"] or 0) > 0:
        names = " hoặc ".join(
            f"{_finding_label(r['finding_id'], finding_map, bracket=True)} trên {_asset_label(r['asset_id'], asset_map, plain=True)}"
            for r in top
        )
        pct = _reduction_percent(top[0]["remediation_impact"], risk_before)
        lines.append(
            f"Khuyến nghị ưu tiên số 1: xử lý ngay {names}. Khắc phục một trong các lỗ hổng này giúp "
            f"giảm {_fmt_number(top[0]['remediation_impact'])} điểm ({pct} rủi ro trên đường tấn công tới "
            f"{targets} trong phạm vi mô hình đang xét) và chặn {top[0]['paths_blocked']} đường tấn công."
        )
    by_cvss = analysis.get("baseline_cvss_order") or []
    if by_cvss:
        top_cvss = by_cvss[0]
        row = next((r for r in results if r["finding_id"] == top_cvss), None)
        if row and row["priority_rank"] != 1:
            lines.append(
                f"Lưu ý quan trọng: lỗ hổng {_finding_label(top_cvss, finding_map, bracket=True)} trên "
                f"{_asset_label(row['asset_id'], asset_map, plain=True)} có điểm nghiêm trọng kỹ thuật CVSS cao nhất "
                f"({_fmt_number(row['cvss_score'], digits=1)}) nhưng được xếp hạng {row['priority_rank']} "
                f"vì không nằm trên đường tấn công tới {targets} (giảm 0% rủi ro tới đích)."
            )
    if source == "synthetic":
        lines.append(
            "Ghi chú: Báo cáo này sử dụng bộ dữ liệu mô phỏng phục vụ trình diễn và đánh giá hệ thống."
        )
    return lines


def _recommendations(
    analysis: dict[str, Any],
    asset_map: dict[str, dict[str, Any]],
    finding_map: dict[str, dict[str, Any]],
) -> list[str]:
    """Câu khuyến nghị tất định bằng ngôn ngữ dễ hiểu, chỉ diễn đạt lại số liệu engine."""
    results = analysis["results"]
    risk_before = analysis["risk_before"]
    targets = (
        ", ".join(_asset_label(t, asset_map, plain=True) for t in analysis["target_asset_ids"])
        or "tài sản trọng yếu"
    )
    if not results:
        return ["Không còn lỗ hổng chưa khắc phục trong phạm vi phân tích hiện tại."]
    top = [r for r in results if r["priority_rank"] == 1]
    lines: list[str] = []
    if top and (top[0]["remediation_impact"] or 0) > 0:
        names = "; ".join(
            f"{_finding_label(r['finding_id'], finding_map, bracket=True)} trên {_asset_label(r['asset_id'], asset_map, plain=True)}"
            for r in top
        )
        pct = _reduction_percent(top[0]["remediation_impact"], risk_before)
        lines.append(
            f"Tập trung khắc phục trước: {names}. Mỗi phương án nếu xử lý riêng sẽ giảm "
            f"{_fmt_number(top[0]['remediation_impact'])} điểm ({pct} rủi ro trên đường tấn công tới "
            f"{targets}; tính riêng từng phương án, không cộng dồn)."
        )
        if len(top) > 1:
            lines.append(
                "Các lỗ hổng trên có mức độ ưu tiên ngang nhau (đồng hạng 1); đội kỹ thuật có thể chọn "
                "lỗ hổng dễ triển khai vá hơn trước hoặc mô phỏng vá nhóm trên bảng điều khiển."
            )
    else:
        lines.append(
            "Không có lỗ hổng nào làm giảm thêm rủi ro tới tài sản trọng yếu ở trạng thái hiện tại."
        )
    by_cvss = analysis.get("baseline_cvss_order") or []
    if by_cvss:
        top_cvss = by_cvss[0]
        row = next((r for r in results if r["finding_id"] == top_cvss), None)
        if row and row["priority_rank"] != 1:
            lines.append(
                f"Không nên chỉ dựa vào điểm CVSS: {_finding_label(top_cvss, finding_map, bracket=True)} có CVSS cao nhất "
                f"({_fmt_number(row['cvss_score'], digits=1)}) nhưng xử lý trước không giúp bảo vệ {targets} "
                f"({_fmt_number(row['remediation_impact'])} điểm giảm)."
            )
    lines.append(
        f"Lưu ý: Cắt được đường tấn công hiện tại tới {targets} không có nghĩa toàn hệ thống đã an toàn "
        "tuyệt đối; các lỗ hổng còn lại vẫn cần được lên kế hoạch xử lý theo lộ trình bảo trì."
    )
    return lines


class _ReportPDF(FPDF):
    """PDF layout helper with automatic Unicode Vietnamese font support."""

    def __init__(self, *, analysis_id: str, report_label: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.analysis_id = analysis_id
        self.report_label = report_label
        self.set_auto_page_break(auto=True, margin=16)
        self.set_margins(14, 14, 14)
        self.alias_nb_pages()
        font_pair = _find_unicode_font()
        if font_pair is not None:
            regular, bold = font_pair
            self.add_font("ReportSans", "", str(regular))
            self.add_font("ReportSans", "B", str(bold))
            self.font_family_name = "ReportSans"
            self.unicode_ready = True
        else:
            self.font_family_name = "Helvetica"
            self.unicode_ready = False

    def safe(self, text: Any) -> str:
        raw = str(text)
        return raw if self.unicode_ready else _ascii_fallback(raw)

    def ensure_space(self, needed_mm: float) -> None:
        if self.get_y() + needed_mm > self.h - self.b_margin:
            self.add_page()

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font(self.font_family_name, "", 8)
        self.set_text_color(100, 116, 139)
        short_id = self.analysis_id[:16]
        self.cell(
            0,
            6,
            self.safe(
                f"{self.report_label} | Mã tra cứu: {short_id}... | Trang {self.page_no()}/{{nb}}"
            ),
            align="C",
        )

    def section_heading(self, title: str, *, min_space_mm: float = 28) -> None:
        self.ensure_space(min_space_mm)
        self.ln(3)
        self.set_font(self.font_family_name, "B", 11)
        self.set_text_color(15, 42, 74)
        self.cell(0, 7, self.safe(title), new_x="LMARGIN", new_y="NEXT", align="L")
        y = self.get_y()
        self.set_draw_color(203, 213, 225)
        self.line(self.l_margin, y, self.w - self.r_margin, y)
        self.ln(2)
        self.set_text_color(30, 41, 59)

    def bullet(self, text: str) -> None:
        self.set_font(self.font_family_name, "", 9.1)
        self.set_x(self.l_margin)
        self.multi_cell(self.epw, 5.1, self.safe(f"-  {text}"), align="L")

    def paragraph(self, text: str) -> None:
        self.set_font(self.font_family_name, "", 9.5)
        self.set_x(self.l_margin)
        self.multi_cell(self.epw, 5.3, self.safe(text), align="L")
        self.ln(1)

    def status_banner(self, text: str, *, urgent: bool) -> None:
        if urgent:
            self.set_fill_color(254, 242, 242)
            self.set_draw_color(220, 38, 38)
            self.set_text_color(153, 27, 27)
        else:
            self.set_fill_color(239, 246, 255)
            self.set_draw_color(37, 99, 235)
            self.set_text_color(30, 64, 175)
        self.set_font(self.font_family_name, "B", 9.5)
        self.set_x(self.l_margin)
        self.multi_cell(self.epw, 6.5, self.safe(text), border=1, fill=True, align="L")
        self.set_text_color(30, 41, 59)
        self.ln(2.5)


def export_pdf(
    envelope: dict[str, Any],
    explanation: dict[str, Any] | None = None,
    *,
    report_type: ReportType = "technical",
    workspace: dict[str, Any] | None = None,
) -> bytes:
    """Xuất báo cáo Quản trị (`executive`) hoặc Kỹ thuật (`technical`) dạng PDF chuẩn A4."""
    mode = _validate_report_type(report_type)
    analysis, details, graph, paths = _extract_sections(envelope, explanation)
    asset_map, finding_map, service_map = _build_context_maps(workspace)
    label = "Báo cáo Quản trị" if mode == "executive" else "Báo cáo Kỹ thuật"
    source_vi = SOURCE_LABELS_VI.get(envelope["source"], envelope["source"])
    metric_vi = METRIC_LABELS_VI.get(analysis["ranking_metric"], analysis["ranking_metric"])
    status_vi = SCORE_STATUS_LABELS_VI.get(
        analysis["risk_score_status"], analysis["risk_score_status"]
    )

    pdf = _ReportPDF(analysis_id=analysis["analysis_id"], report_label=label)
    pdf.add_page()

    # Header banner
    pdf.set_fill_color(15, 42, 74)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font(pdf.font_family_name, "B", 13.5)
    pdf.cell(
        0,
        10,
        pdf.safe("HỆ THỐNG ƯU TIÊN XỬ LÝ LỖ HỔNG THEO ĐƯỜNG TẤN CÔNG"),
        fill=True,
        new_x="LMARGIN",
        new_y="NEXT",
        align="C",
    )
    pdf.set_font(pdf.font_family_name, "", 9.5)
    subtitle = (
        f"{label} · Tài sản trọng yếu: {', '.join(analysis['target_asset_ids'])} · "
        f"Ngày lập: {_format_timestamp(analysis['created_at'])}"
        if mode == "executive"
        else f"{label} · Bộ dữ liệu: {analysis['dataset_id']} · Nguồn: {source_vi}"
    )
    pdf.cell(
        0,
        7,
        pdf.safe(subtitle),
        fill=True,
        new_x="LMARGIN",
        new_y="NEXT",
        align="C",
    )
    pdf.set_text_color(30, 41, 59)
    pdf.ln(4)

    # KPI summary strip
    top_findings = [r["finding_id"] for r in analysis["results"] if r["priority_rank"] == 1]
    risk_kpi = (
        f"{_fmt_number(analysis['risk_before'])} / 100"
        if analysis["risk_before"] is not None
        else "N/A"
    )
    kpis = [
        ("Điểm rủi ro (thang 100)", risk_kpi),
        ("Đường tấn công tới đích", str(len(paths))),
        ("Ưu tiên xử lý #1", ", ".join(top_findings) or "Không có"),
        ("Trạng thái mô phỏng vá", ", ".join(analysis["patched_finding_ids"]) or "Chưa vá"),
    ]
    box_w = pdf.epw / len(kpis)
    y_top = pdf.get_y()
    for idx, (k_label, k_value) in enumerate(kpis):
        x = pdf.l_margin + idx * box_w
        pdf.set_xy(x, y_top)
        pdf.set_fill_color(241, 245, 249)
        pdf.set_draw_color(203, 213, 225)
        pdf.rect(x, y_top, box_w - 2, 16, style="DF")
        pdf.set_xy(x + 2, y_top + 2)
        pdf.set_font(pdf.font_family_name, "", 7.8)
        pdf.set_text_color(71, 85, 105)
        pdf.cell(box_w - 6, 4, pdf.safe(k_label))
        pdf.set_xy(x + 2, y_top + 7)
        pdf.set_font(pdf.font_family_name, "B", 10)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(box_w - 6, 6, pdf.safe(k_value))
    pdf.set_y(y_top + 19)
    pdf.set_text_color(30, 41, 59)

    if mode == "executive":
        targets_display = (
            ", ".join(_asset_label(t, asset_map) for t in analysis["target_asset_ids"])
            or "tài sản trọng yếu"
        )
        if paths:
            pdf.status_banner(
                f"TÌNH TRẠNG: CẦN XỬ LÝ KHẨN — Đang có {len(paths)} đường tấn công khả thi tới {targets_display}.",
                urgent=True,
            )
        else:
            pdf.status_banner(
                f"TÌNH TRẠNG: ĐÃ CHẶN ĐƯỜNG TỚI ĐÍCH — Không còn đường tấn công tới {targets_display} (trong phạm vi mô hình).",
                urgent=False,
            )
        pdf.section_heading("1. Tóm tắt điều hành")
        for paragraph in _executive_summary(
            analysis, paths, envelope["source"], asset_map, finding_map
        ):
            pdf.paragraph(paragraph)
    else:
        pdf.section_heading("1. Thông tin phạm vi & truy vết quyết định")
        meta_rows = [
            f"Mã bộ dữ liệu: {analysis['dataset_id']} (Nguồn: {source_vi})",
            f"Mã phân tích: {analysis['analysis_id']}",
            f"Thời điểm phân tích: {_format_timestamp(analysis['created_at'])}",
            f"Tài sản đích: {', '.join(analysis['target_asset_ids'])}",
            f"Phiên bản mô hình: Đồ thị {analysis['graph_model_version']} | Rủi ro {analysis['risk_model_version']} (Thước đo: {metric_vi})",
            f"Mã băm cấu hình: {analysis['config_hash']} | Trạng thái tính điểm: {status_vi}",
        ]
        if graph:
            search_vi = (
                "Đầy đủ" if graph.get("search_complete") else "Chưa đầy đủ (bị giới hạn tìm kiếm)"
            )
            meta_rows.append(f"Trạng thái tìm đường: {search_vi}")
        for line in meta_rows:
            pdf.bullet(line)

    # Priority ranking table
    pdf.section_heading("2. Bảng xếp hạng ưu tiên khắc phục lỗ hổng")
    if mode == "executive":
        headers = [
            "Hạng",
            "Lỗ hổng",
            "Tài sản ảnh hưởng",
            "CVSS",
            "Chặn",
            "Giảm rủi ro",
            "Giảm rủi ro đích (%)",
        ]
        widths = [12, 31, 54, 14, 14, 23, 34]
    else:
        headers = [
            "Hạng",
            "Mã lỗ hổng",
            "Tài sản",
            "CVSS",
            "EPSS",
            "KEV",
            "Chặn",
            "Sau vá",
            "Giảm rủi ro",
        ]
        widths = [13, 21, 27, 15, 17, 16, 19, 26, 28]

    pdf.set_fill_color(226, 232, 240)
    pdf.set_font(pdf.font_family_name, "B", 8.5)
    for width, header in zip(widths, headers, strict=True):
        pdf.cell(width, 7, pdf.safe(header), border=1, fill=True, align="C")
    pdf.ln()

    pdf.set_font(pdf.font_family_name, "", 8.5)
    for row in analysis["results"]:
        if mode == "executive":
            finding_text = _finding_label(row["finding_id"], finding_map)
            asset_text = _asset_label(row["asset_id"], asset_map)
            if len(finding_text) > 19:
                finding_text = finding_text[:16] + "..."
            if len(asset_text) > 34:
                asset_text = asset_text[:31] + "..."
            cells = [
                str(row["priority_rank"]),
                finding_text,
                asset_text,
                _fmt_number(row["cvss_score"], digits=1),
                str(row["paths_blocked"]),
                _fmt_number(row["remediation_impact"]),
                _reduction_percent(row["remediation_impact"], analysis["risk_before"]),
            ]
            center_cols = {0, 3, 4, 6}
            right_cols = {5}
        else:
            epss_str, kev_str = _candidate_epss_kev(details, row["finding_id"])
            cells = [
                str(row["priority_rank"]),
                str(row["finding_id"]),
                str(row["asset_id"]),
                _fmt_number(row["cvss_score"], digits=1),
                epss_str,
                kev_str,
                f"{row['paths_blocked']}/{row['paths_before']}",
                _fmt_number(row["risk_after"]),
                _fmt_number(row["remediation_impact"]),
            ]
            center_cols = {0, 3, 4, 5, 6}
            right_cols = {7, 8}
        for idx, (width, cell) in enumerate(zip(widths, cells, strict=True)):
            align = "C" if idx in center_cols else "R" if idx in right_cols else "L"
            pdf.cell(width, 6.5, pdf.safe(cell), border=1, align=align)
        pdf.ln()

    baseline_cvss = analysis.get("baseline_cvss_order") or []
    if baseline_cvss:
        pdf.ln(2)
        pdf.set_font(pdf.font_family_name, "", 8.5)
        pdf.multi_cell(
            pdf.epw,
            5,
            pdf.safe(
                f"Đối chiếu xếp hạng CVSS truyền thống (không xét đường tấn công): {' -> '.join(baseline_cvss)}"
            ),
            align="L",
        )

    section_no = 3
    if mode == "executive":
        pdf.section_heading(f"{section_no}. Khuyến nghị hành động")
        section_no += 1
        for line in _recommendations(analysis, asset_map, finding_map):
            pdf.bullet(line)

        pdf.section_heading(f"{section_no}. Lưu ý phạm vi & thông tin tra cứu")
        section_no += 1
        for warning in analysis["warnings"]:
            pdf.bullet(_human_warning_vi(warning))
        pdf.bullet(
            f"Thông tin đối chiếu kỹ thuật: Bộ dữ liệu {analysis['dataset_id']} | "
            f"Mã phân tích: {analysis['analysis_id'][:16]}... | "
            f"Mô hình: Đồ thị {analysis['graph_model_version']} / Rủi ro {analysis['risk_model_version']}."
        )
        if not pdf.unicode_ready:
            pdf.bullet(
                "Môi trường xuất PDF không có phông chữ Unicode; văn bản tiếng Việt đã được chuyển sang không dấu."
            )
    else:
        pdf.section_heading(f"{section_no}. Lý do xếp hạng chi tiết")
        section_no += 1
        for row in analysis["results"]:
            reasons = "; ".join(_human_reason(code) for code in (row.get("reason_codes") or []))
            pdf.bullet(
                f"{row['finding_id']} (hạng {row['priority_rank']}): {reasons or 'Không có'}"
            )

        if finding_map:
            pdf.section_heading(
                f"{section_no}. Chi tiết kỹ thuật từng lỗ hổng (Tài sản - Dịch vụ - CVE - Bằng chứng)",
                min_space_mm=45,
            )
            section_no += 1
            for row in analysis["results"]:
                fid = row["finding_id"]
                finfo = finding_map.get(fid)
                if not finfo:
                    continue
                pdf.ensure_space(24)
                vuln_id = finfo.get("vulnerability_id") or "Chưa có mã CVE"
                asset_text = _asset_label(row["asset_id"], asset_map)
                service_text = _service_label(finfo.get("service_id"), service_map)
                observed = (
                    _format_timestamp(finfo["observed_at"])
                    if finfo.get("observed_at")
                    else "Chưa ghi nhận"
                )
                enriched = (
                    _format_timestamp(finfo["enriched_at"])
                    if finfo.get("enriched_at")
                    else "Chưa làm giàu"
                )
                evidence_list = finfo.get("evidence") or []
                evidence_text = (
                    " | ".join(_human_evidence_vi(str(item)) for item in evidence_list)
                    if evidence_list
                    else "Chưa có bằng chứng quét đi kèm"
                )
                pdf.set_font(pdf.font_family_name, "B", 9.1)
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(
                    pdf.epw,
                    5.2,
                    pdf.safe(
                        f"[Hạng {row['priority_rank']}] {fid} - Mã CVE/Lỗ hổng: {vuln_id} | Tài sản: {asset_text}"
                    ),
                    align="L",
                )
                pdf.bullet(f"Dịch vụ / Cổng: {service_text}")
                pdf.bullet(f"Thời điểm: Phát hiện {observed} | Làm giàu {enriched}")
                pdf.bullet(f"Bằng chứng: {evidence_text}")
                pdf.ln(1)

        pdf.section_heading(f"{section_no}. Chi tiết đường tấn công khả thi tới tài sản đích")
        section_no += 1
        if paths:
            for path in paths:
                chain = " -> ".join(path["asset_ids"])
                fids = ", ".join(path.get("finding_ids") or []) or "Không yêu cầu lỗ hổng"
                rids = ", ".join(path.get("rule_ids") or [])
                pdf.bullet(f"{path['path_id']}: {chain} | Lỗ hổng: {fids} | Luật khai thác: {rids}")
        else:
            pdf.bullet("Không còn đường tấn công khả thi tới tài sản đích trong phạm vi mô hình.")

        pdf.section_heading(
            f"{section_no}. So sánh với các phương pháp xếp hạng tham chiếu",
            min_space_mm=50,
        )
        section_no += 1
        comparison = _baseline_rows_vi(analysis, details)
        pdf.set_fill_color(226, 232, 240)
        pdf.set_font(pdf.font_family_name, "B", 8.5)
        label_w, order_w = 88, pdf.epw - 88
        pdf.cell(label_w, 7, pdf.safe("Phương pháp"), border=1, fill=True, align="C")
        pdf.cell(order_w, 7, pdf.safe("Thứ tự xếp hạng (= là đồng hạng)"), border=1, fill=True)
        pdf.ln()
        for label_text, order in comparison:
            proposed = label_text.startswith("Đề xuất")
            pdf.set_font(pdf.font_family_name, "B" if proposed else "", 8.5)
            pdf.cell(label_w, 6.5, pdf.safe(label_text), border=1)
            pdf.cell(order_w, 6.5, pdf.safe(order.replace("→", "->")), border=1)
            pdf.ln()

        pdf.section_heading(f"{section_no}. Dữ liệu dùng để tạo quyết định", min_space_mm=45)
        section_no += 1
        for line in _decision_data_lines_vi(details):
            pdf.bullet(line)

        pdf.section_heading(f"{section_no}. Cảnh báo & giả định của mô hình", min_space_mm=45)
        section_no += 1
        for warning in analysis["warnings"]:
            pdf.bullet(f"[Cảnh báo] {_human_warning_vi(warning)}")
        for assumption in details.get("assumptions") or []:
            pdf.bullet(f"[Giả định] {_human_assumption_vi(assumption)}")
        if not pdf.unicode_ready:
            pdf.bullet(
                "[Phông chữ] Môi trường không có phông chữ Unicode; văn bản tiếng Việt đã được chuyển sang không dấu."
            )

    if explanation:
        pdf.section_heading(
            f"{section_no}. Giải thích hỗ trợ từ AI (không quyết định điểm rủi ro)",
            min_space_mm=35,
        )
        pdf.bullet(
            f"Mô hình AI: {explanation.get('model_id', '')} | Phiên bản câu lệnh: {explanation.get('prompt_version', '')}"
        )
        if explanation.get("question"):
            pdf.bullet(f"Câu hỏi: {explanation['question']}")
        pdf.ln(1)
        pdf.set_font(pdf.font_family_name, "", 9)
        pdf.multi_cell(pdf.epw, 5, pdf.safe(explanation.get("text", "")), align="L")

    return bytes(pdf.output())


__all__ = [
    "VALID_REPORT_TYPES",
    "ReportType",
    "export_csv",
    "export_json",
    "export_markdown",
    "export_pdf",
]
