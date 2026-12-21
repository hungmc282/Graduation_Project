"""Offline tests for Mục 6: attack-path edge CVE labels, 20-node SVG layout, High-Risk Assets, and Risk Trend."""

from __future__ import annotations

import re

from streamlit.testing.v1 import AppTest

from common.config import PROJECT_ROOT
from sv1_data.service import load_dataset
from sv4_app_llm.services.analysis import analyze_dataset
from sv4_app_llm.services.dashboard_metrics import (
    base_dataset_family,
    build_high_risk_assets,
    build_risk_trend,
)
from sv4_app_llm.storage import repository
from sv4_app_llm.ui.glass_graph import glass_svg
from sv4_app_llm.ui.graph_view import (
    attack_dot,
    format_edge_tooltip,
    format_edge_vulnerability_label,
)


def test_edge_vulnerability_label_and_tooltip_show_cve_cvss_and_port():
    dataset = load_dataset(PROJECT_ROOT / "sv3_risk/data/scenarios/chain").model_dump(mode="json")
    findings = {f["finding_id"]: f for f in dataset["findings"]}
    services = {s["service_id"]: s for s in dataset["services"]}

    assert format_edge_vulnerability_label("F01", findings) == "F01 · DEMO-A"
    assert format_edge_vulnerability_label(None, findings) == "Quyền truy cập"

    tip = format_edge_tooltip(dataset["exploit_rules"][0], findings, services)
    assert "R01" in tip
    assert "F01" in tip
    assert "DEMO-A" in tip
    assert "CVSS 7.5" in tip
    assert "tcp/443" in tip

    env = analyze_dataset(dataset, ["DB01"])
    dot = attack_dot(dataset, env["report"]["graph"])
    assert ">F01</FONT>" in dot
    assert ">DEMO-A</FONT>" in dot
    assert ">F02</FONT>" in dot
    assert ">DEMO-B</FONT>" in dot


def test_glass_svg_scales_to_20_nodes_and_avoids_badge_overlap():
    assets = [
        {
            "asset_id": f"HOST-{i:02d}",
            "name": f"Máy chủ {i:02d}",
            "asset_type": "database_server"
            if i >= 18
            else "application_server"
            if i >= 10
            else "web_server",
        }
        for i in range(1, 21)
    ]
    edges = []
    # Tier 1: INTERNET -> HOST-01..04
    for i in range(1, 5):
        edges.append(
            {
                "id": f"R-IN-{i}",
                "source": "INTERNET",
                "target": f"HOST-{i:02d}",
                "label": f"F0{i} · CVE-2025-100{i}",
                "finding": True,
                "attack": True,
                "critical": i == 1,
            }
        )
    # Tier 2..4 fanout + multi-hop skip edges across 20 nodes
    for i in range(1, 17):
        edges.append(
            {
                "id": f"R-HOP-{i}",
                "source": f"HOST-{i:02d}",
                "target": f"HOST-{i + 4:02d}",
                "label": f"F{i + 10} · CVE-2025-20{i:02d}",
                "finding": True,
                "critical": i in (1, 5, 9, 13),
            }
        )
    # Multi-hop skip edges
    edges.append(
        {
            "id": "R-SKIP-1",
            "source": "HOST-01",
            "target": "HOST-18",
            "label": "F99 · CVE-2025-9999",
            "finding": True,
            "critical": True,
        }
    )

    markup = glass_svg(
        assets,
        edges,
        entries=["INTERNET"],
        targets=["HOST-18", "HOST-19", "HOST-20"],
    )
    assert markup.startswith('<div class="rd-glass-graph"><svg')
    assert markup.endswith("</svg></div>")
    assert 'data-critical="true"' in markup
    assert "#c93855" in markup
    assert "#d97706" in markup
    assert "F01 · CVE-2025-1001" in markup
    assert "F99 · CVE-2025-9999" in markup
    for asset in assets:
        assert f'data-asset="{asset["asset_id"]}"' in markup
    for edge in edges:
        assert f'data-edge="{edge["id"]}"' in markup

    # Verify all badge rects stay within valid positive SVG bounds
    rects = re.findall(r'<rect x="([^"]+)" y="([^"]+)" width="([^"]+)" height="25"', markup)
    assert len(rects) == len(edges)
    for x, y, w in rects:
        assert float(x) >= 0 and float(y) >= 0 and float(w) >= 48


def test_build_high_risk_assets_reflects_sv3_outputs_deterministically():
    dataset = load_dataset(PROJECT_ROOT / "sv3_risk/data/scenarios/chain").model_dump(mode="json")
    env = analyze_dataset(dataset, ["DB01"])
    rows = build_high_risk_assets({"assets": dataset["assets"]}, env)

    assert [r["asset_id"] for r in rows] == ["DB01", "WEB01", "APP01", "TEST01"]
    assert rows[0]["role"] == "Tài sản đích"
    assert rows[0]["target_weighted_risk"] == 41.28
    assert rows[1]["node_strength_index"] == 84.25
    assert rows[1]["max_remediation_impact"] == 41.28
    assert rows[3]["role"] == "Ngoài đường tới đích"
    assert rows[3]["node_strength_index"] == 0.0
    assert rows[3]["paths_through"] == 0


def test_build_risk_trend_tracks_saved_snapshots_and_what_if_patch():
    assert base_dataset_family("chain-v1-b03e7c517a5e") == "chain-v1"
    assert base_dataset_family("chain-v1") == "chain-v1"

    dataset = load_dataset(PROJECT_ROOT / "sv3_risk/data/scenarios/chain").model_dump(mode="json")
    before = analyze_dataset(dataset, ["DB01"], [])
    patched = analyze_dataset(dataset, ["DB01"], ["F01"])

    saved_records = [
        {
            "created_at": "2026-12-21T08:00:00+00:00",
            "payload": before,
        }
    ]
    trend = build_risk_trend(
        "chain-v1-a1b2c3d4e5f6",
        patched,
        baseline_envelope=before,
        saved_records=saved_records,
    )
    assert len(trend) == 2
    assert trend[0]["risk_score"] == 41.28
    assert trend[0]["path_count"] == 1
    assert trend[1]["risk_score"] == 0.0
    assert trend[1]["path_count"] == 0
    assert "F01" in trend[1]["patched_findings"]


def test_dashboard_renders_high_risk_assets_and_saves_risk_trend(tmp_path, monkeypatch):
    original_conn = repository.connection
    db_path = tmp_path / "metrics_ui.sqlite3"
    monkeypatch.setattr(repository, "connection", lambda path=None: original_conn(db_path))

    app = AppTest.from_file(str(PROJECT_ROOT / "sv4_app_llm/app.py"), default_timeout=20).run()
    assert not app.exception, app.exception
    assert not app.error, [e.value for e in app.error]

    app.radio(key="rd_page").set_value("Phân tích").run()
    assert not app.exception, app.exception
    assert not app.error, [e.value for e in app.error]
    subheaders = [s.value for s in app.subheader]
    assert any("Tài sản rủi ro cao" in title for title in subheaders)
    assert any("Xu hướng rủi ro" in title for title in subheaders)

    app.button(key="rd_save_trend_analysis").click().run()
    assert not app.exception, app.exception
    assert not app.error, [e.value for e in app.error]
    assert len(repository.list_records("analysis", path=db_path)) == 1
