"""Pure SV4 presentation helpers for High-Risk Assets and Risk Trend panels.

All risk values, node strengths, and path counts come strictly from SV2/SV3 outputs
and locally persisted analysis snapshots; this module never invents or alters scores.
"""

from __future__ import annotations

import re
from typing import Any

from sv4_app_llm.storage.repository import get_record, list_records

_CONTENT_SUFFIX_RE = re.compile(r"-[0-9a-f]{12}$")

_ASSET_TYPE_VI = {
    "web": "Máy chủ web",
    "web_server": "Máy chủ web",
    "application": "Máy chủ ứng dụng",
    "application_server": "Máy chủ ứng dụng",
    "database": "Cơ sở dữ liệu",
    "database_server": "Cơ sở dữ liệu",
    "server": "Máy chủ",
    "workstation": "Máy trạm",
    "network_device": "Thiết bị mạng",
    "cloud_resource": "Tài nguyên đám mây",
    "storage": "Hệ thống lưu trữ",
    "test": "Máy chủ thử nghiệm",
}


def base_dataset_family(dataset_id: str) -> str:
    """Strip SV1 content-hash suffix (`-<12-hex>`) so v1/v2 snapshots share one trend line."""
    return _CONTENT_SUFFIX_RE.sub("", dataset_id.strip())


def _asset_label(asset: dict[str, Any]) -> str:
    asset_id = asset["asset_id"]
    name = (asset.get("name") or "").strip()
    if name and name != asset_id:
        return f"{asset_id} — {name}"
    type_vi = _ASSET_TYPE_VI.get(asset.get("asset_type") or "")
    return f"{asset_id} ({type_vi})" if type_vi else asset_id


def build_high_risk_assets(
    workspace: dict[str, Any], envelope: dict[str, Any]
) -> list[dict[str, Any]]:
    """Build deterministic High-Risk Assets rows directly from SV3 `node_strengths` & `target_details`."""
    report = envelope["report"]
    analysis = report["analysis"]
    details_before = report["details"].get("before", {})
    graph = report["graph"]

    node_strengths: dict[str, float] = details_before.get("node_strengths") or {}
    target_by_id = {
        item["target_asset_id"]: item for item in details_before.get("target_details", [])
    }
    target_ids = set(analysis.get("target_asset_ids") or [])
    paths = graph.get("paths") or []

    findings_by_asset: dict[str, list[dict[str, Any]]] = {}
    for row in analysis.get("results") or []:
        findings_by_asset.setdefault(row["asset_id"], []).append(row)

    rows: list[dict[str, Any]] = []
    for asset in workspace.get("assets") or []:
        aid = asset["asset_id"]
        strength = float(node_strengths.get(aid, 0.0))
        target_info = target_by_id.get(aid)
        target_risk = (
            round(float(target_info["weighted_risk"]), 2) if target_info is not None else None
        )
        paths_through = sum(1 for path in paths if aid in path.get("asset_ids", []))
        asset_findings = findings_by_asset.get(aid, [])
        max_ri = max(
            (float(item["remediation_impact"]) for item in asset_findings),
            default=0.0,
        )
        if aid in target_ids:
            role = "Tài sản đích"
        elif paths_through > 0:
            role = "Trên đường tấn công"
        else:
            role = "Ngoài đường tới đích"

        rows.append(
            {
                "asset_id": aid,
                "display_name": _asset_label(asset),
                "role": role,
                "is_target": aid in target_ids,
                "criticality": asset.get("criticality"),
                "internet_facing": asset.get("internet_facing"),
                "sensitive_data": asset.get("sensitive_data"),
                "node_strength_index": round(strength * 100.0, 2),
                "target_weighted_risk": target_risk,
                "paths_through": paths_through,
                "finding_count": len(asset_findings),
                "max_remediation_impact": round(max_ri, 2),
            }
        )

    rows.sort(
        key=lambda item: (
            -(item["target_weighted_risk"] if item["target_weighted_risk"] is not None else -1.0),
            -item["node_strength_index"],
            -item["max_remediation_impact"],
            -item["paths_through"],
            -(item["criticality"] or 0),
            item["asset_id"],
        )
    )
    return rows


def _point_from_envelope(
    envelope: dict[str, Any],
    *,
    label: str,
    created_at: str,
    source: str,
) -> dict[str, Any]:
    analysis = envelope["report"]["analysis"]
    graph = envelope["report"]["graph"]
    patched = list(analysis.get("patched_finding_ids") or [])
    return {
        "label": label,
        "dataset_id": analysis["dataset_id"],
        "analysis_id": analysis["analysis_id"],
        "created_at": created_at,
        "risk_score": round(float(analysis["risk_before"]), 2),
        "path_count": len(graph.get("paths") or []),
        "patched_findings": ", ".join(patched) if patched else "Chưa vá",
        "patched_count": len(patched),
        "source": source,
    }


def load_saved_analysis_records() -> list[dict[str, Any]]:
    """Load locally persisted analysis records in chronological order."""
    summaries = list_records("analysis")
    records = [get_record(item["id"]) for item in reversed(summaries)]
    return records


def build_risk_trend(
    dataset_id: str,
    current_envelope: dict[str, Any] | None = None,
    *,
    baseline_envelope: dict[str, Any] | None = None,
    saved_records: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Build chronological Risk Trend series from saved analyses + active What-if simulation."""
    family = base_dataset_family(dataset_id)
    records = saved_records if saved_records is not None else load_saved_analysis_records()

    points: list[dict[str, Any]] = []
    for idx, record in enumerate(records, start=1):
        payload = record.get("payload") or {}
        report = payload.get("report")
        if not isinstance(report, dict) or "analysis" not in report or "graph" not in report:
            continue
        rec_ds = report["analysis"].get("dataset_id", "")
        if base_dataset_family(rec_ds) != family:
            continue
        created_at = str(record.get("created_at") or report["analysis"].get("created_at", ""))
        patched = report["analysis"].get("patched_finding_ids") or []
        suffix = f" (vá {', '.join(patched)})" if patched else ""
        short_time = created_at[11:16] if len(created_at) >= 16 else f"#{idx}"
        points.append(
            _point_from_envelope(
                payload,
                label=f"Mốc {len(points) + 1} · {short_time}{suffix}",
                created_at=created_at,
                source="Lịch sử đã lưu",
            )
        )

    if current_envelope is not None:
        cur_analysis = current_envelope["report"]["analysis"]
        cur_patched = list(cur_analysis.get("patched_finding_ids") or [])
        last_analysis_id = points[-1]["analysis_id"] if points else None

        if baseline_envelope is not None and cur_patched:
            base_analysis = baseline_envelope["report"]["analysis"]
            if last_analysis_id != base_analysis["analysis_id"]:
                points.append(
                    _point_from_envelope(
                        baseline_envelope,
                        label="Hiện tại (chưa vá)",
                        created_at=str(base_analysis.get("created_at", "")),
                        source="Trạng thái gốc",
                    )
                )
            points.append(
                _point_from_envelope(
                    current_envelope,
                    label=f"Mô phỏng vá {', '.join(cur_patched)}",
                    created_at=str(cur_analysis.get("created_at", "")),
                    source="Mô phỏng What-if",
                )
            )
        elif last_analysis_id != cur_analysis["analysis_id"]:
            points.append(
                _point_from_envelope(
                    current_envelope,
                    label="Hiện tại",
                    created_at=str(cur_analysis.get("created_at", "")),
                    source="Đang xem",
                )
            )

    for step, point in enumerate(points, start=1):
        point["step"] = step
    return points
