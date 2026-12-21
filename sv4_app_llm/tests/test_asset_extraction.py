"""Offline tests for LLM asset attribute extraction and SV1 confirmation workflow."""

from __future__ import annotations

import copy
import json
from unittest.mock import patch

import pytest
from streamlit.testing.v1 import AppTest

from common.config import PROJECT_ROOT
from common.errors import ContractError, InvalidReferenceError
from common.schemas import AssetExtractionDraft, DatasetSnapshot
from sv1_data.service import load_dataset
from sv4_app_llm.llm.extraction import confirm_and_apply_draft, extract_asset_draft
from sv4_app_llm.storage import repository


def test_extract_asset_draft_returns_canonical_model_and_missing_fields():
    llm_payload = {
        "proposed_attributes": {
            "asset_type": "web_server",
            "internet_facing": True,
            "criticality": None,
            "sensitive_data": False,
        },
        "field_evidence": {
            "asset_type": ["máy chủ web bán hàng"],
            "internet_facing": ["mở công khai trên Internet"],
            "sensitive_data": ["không lưu thẻ tín dụng"],
            "criticality": ["should be ignored because value is null"],
        },
        "missing_fields": ["criticality"],
    }
    with patch(
        "sv4_app_llm.llm.extraction.ask_ollama",
        return_value=(json.dumps(llm_payload, ensure_ascii=False), "qwen3:14b"),
    ) as call:
        draft, used_model = extract_asset_draft(
            "WEB01 là máy chủ web bán hàng mở công khai trên Internet, không lưu thẻ tín dụng."
        )

    assert call.call_count == 1
    assert used_model == "qwen3:14b"
    assert isinstance(draft, AssetExtractionDraft)
    assert draft.draft_id.startswith("draft-")
    assert draft.proposed_attributes == {
        "asset_type": "web_server",
        "internet_facing": True,
        "criticality": None,
        "sensitive_data": False,
    }
    assert "criticality" not in draft.field_evidence
    assert draft.field_evidence["internet_facing"] == ["mở công khai trên Internet"]
    assert draft.missing_fields == ["criticality"]


def test_extract_asset_draft_rejects_empty_description_without_calling_ollama():
    with patch("sv4_app_llm.llm.extraction.ask_ollama") as call:
        with pytest.raises(ValueError, match="mô tả tài sản"):
            extract_asset_draft("   ")
        call.assert_not_called()


@pytest.mark.parametrize(
    "raw_response",
    [
        "not json at all",
        json.dumps(
            {
                "proposed_attributes": {
                    "asset_type": "web_server",
                    "internet_facing": "unknown",
                    "criticality": None,
                    "sensitive_data": None,
                },
                "field_evidence": {},
                "missing_fields": [],
            }
        ),
        json.dumps(
            {
                "proposed_attributes": {
                    "asset_type": "web_server",
                    "internet_facing": True,
                    "criticality": 9,
                    "sensitive_data": False,
                },
                "field_evidence": {},
                "missing_fields": [],
            }
        ),
        json.dumps(
            {
                "proposed_attributes": {
                    "asset_id": "WEB99",
                    "asset_type": "web_server",
                    "internet_facing": True,
                    "criticality": None,
                    "sensitive_data": None,
                },
                "field_evidence": {},
                "missing_fields": [],
            }
        ),
    ],
)
def test_extract_asset_draft_rejects_invalid_llm_output_via_sv1(raw_response):
    with (
        patch("sv4_app_llm.llm.extraction.ask_ollama", return_value=(raw_response, "qwen3:14b")),
        pytest.raises(ContractError),
    ):
        extract_asset_draft("WEB01 là máy chủ web.")


def test_confirm_and_apply_draft_creates_immutable_new_snapshot():
    original = load_dataset(PROJECT_ROOT / "sv3_risk/data/scenarios/chain")
    original_dict = original.model_dump(mode="json")
    before_copy = copy.deepcopy(original_dict)

    updated = confirm_and_apply_draft(
        original_dict,
        "WEB01",
        {
            "asset_type": "web_server",
            "internet_facing": True,
            "criticality": 4,
            "sensitive_data": True,
        },
    )
    assert isinstance(updated, DatasetSnapshot)
    assert original_dict == before_copy
    assert updated.dataset_id != original.dataset_id
    web = next(a for a in updated.assets if a.asset_id == "WEB01")
    assert web.asset_type == "web_server"
    assert web.criticality == 4
    assert web.sensitive_data is True

    with pytest.raises(InvalidReferenceError):
        confirm_and_apply_draft(original_dict, "NO_SUCH_ASSET", {"criticality": 3})


def test_dashboard_inventory_extraction_ui_human_in_the_loop(tmp_path, monkeypatch):
    original_conn = repository.connection
    db_path = tmp_path / "extract_ui.sqlite3"
    monkeypatch.setattr(repository, "connection", lambda path=None: original_conn(db_path))

    llm_payload = {
        "proposed_attributes": {
            "asset_type": "web_server",
            "internet_facing": True,
            "criticality": 4,
            "sensitive_data": False,
        },
        "field_evidence": {"asset_type": ["máy chủ web"], "internet_facing": ["Internet"]},
        "missing_fields": [],
    }
    with patch(
        "sv4_app_llm.llm.extraction.ask_ollama",
        return_value=(json.dumps(llm_payload, ensure_ascii=False), "mock-model"),
    ) as call:
        app = AppTest.from_file(str(PROJECT_ROOT / "sv4_app_llm/app.py"), default_timeout=20).run()
        app.radio(key="rd_page").set_value("Tài sản").run()
        assert not app.exception and not app.error
        call.assert_not_called()

        app.text_area(key="rd_extract_description").set_value(
            "WEB01 là máy chủ web mở Internet, mức quan trọng 4."
        ).run()
        app.button(key="rd_extract_run").click().run()
        assert not app.exception and not app.error
        assert call.call_count == 1
        assert repository.list_records("input_dataset", path=db_path) == []

        confirm_btn = next(b for b in app.button if "Xác nhận & tạo snapshot mới" in b.label)
        confirm_btn.click().run()
        assert not app.exception and not app.error
        saved = repository.list_records("input_dataset", path=db_path)
        assert len(saved) == 1
        assert saved[0]["title"].startswith("chain-v1-")


def test_format_asset_option_avoids_duplicate_id_and_name():
    from sv4_app_llm.ui.asset_form import _format_asset_option

    assert _format_asset_option({"asset_id": "WEB01", "name": "WEB01"}) == "WEB01"
    assert _format_asset_option({"asset_id": "WEB01", "name": ""}) == "WEB01"
    assert (
        _format_asset_option({"asset_id": "SRV-01", "name": "Cổng thanh toán"})
        == "SRV-01 — Cổng thanh toán"
    )


def test_manual_new_asset_form_ai_prefill_requires_user_submit(tmp_path, monkeypatch):
    original_conn = repository.connection
    db_path = tmp_path / "manual_extract_ui.sqlite3"
    monkeypatch.setattr(repository, "connection", lambda path=None: original_conn(db_path))

    llm_payload = {
        "proposed_attributes": {
            "asset_type": "database_server",
            "internet_facing": False,
            "criticality": None,
            "sensitive_data": True,
        },
        "field_evidence": {
            "asset_type": ["máy chủ cơ sở dữ liệu"],
            "internet_facing": ["chỉ mở trong mạng nội bộ"],
            "sensitive_data": ["lưu hồ sơ khách hàng"],
        },
        "missing_fields": ["criticality"],
    }
    with patch(
        "sv4_app_llm.llm.extraction.ask_ollama",
        return_value=(json.dumps(llm_payload, ensure_ascii=False), "mock-model"),
    ) as call:
        app = AppTest.from_file(str(PROJECT_ROOT / "sv4_app_llm/app.py"), default_timeout=20).run()
        app.selectbox(key="rd_scope").set_value("manual").run()
        app.radio(key="rd_page").set_value("Tài sản").run()
        assert not app.exception and not app.error

        app.text_area(key="rd_new_asset_ai_desc").set_value(
            "Máy chủ cơ sở dữ liệu chỉ mở trong mạng nội bộ, lưu hồ sơ khách hàng."
        ).run()
        app.button(key="rd_new_asset_ai_run").click().run()
        assert not app.exception and not app.error
        assert call.call_count == 1
        assert repository.list_records("enterprise_asset", path=db_path) == []

        name_input = next(t for t in app.text_input if t.label == "Tên tài sản")
        name_input.set_value("DB Khách Hàng Mới")
        submit_btn = next(b for b in app.button if b.label == "Thêm tài sản")
        submit_btn.click().run()
        assert not app.exception, app.exception
        assert not app.error, [e.value for e in app.error]

        saved = repository.list_records("enterprise_asset", path=db_path)
        assert len(saved) == 1
        record = repository.get_record(saved[0]["id"], path=db_path)
        asset = record["payload"]["asset"]
        assert asset["name"] == "DB Khách Hàng Mới"
        assert asset["asset_type"] == "database_server"
        assert asset["internet_facing"] is False
        assert asset["sensitive_data"] is True
        assert asset["criticality"] is None

        app.button(key="rd_delete_asset").click().run()
        assert not app.exception, app.exception
        assert not app.error, [e.value for e in app.error]
        assert repository.list_records("enterprise_asset", path=db_path) == []


def test_delete_saved_snapshot_and_reject_immutable_report_delete(tmp_path, monkeypatch):
    from sv4_app_llm.services.enterprise import (
        delete_enterprise_asset,
        save_declared_connection,
        save_enterprise_asset,
        store_input_dataset,
    )

    original_conn = repository.connection
    db_path = tmp_path / "delete_ui.sqlite3"
    monkeypatch.setattr(repository, "connection", lambda path=None: original_conn(db_path))

    # Immutable report snapshots cannot be deleted via delete_record.
    report_id = repository.save_record("report_snapshot", "immutable", {"ok": True}, path=db_path)
    with pytest.raises(ValueError):
        repository.delete_record(report_id, "report_snapshot", path=db_path)

    # Deleting an enterprise asset also cleans up its declared connections.
    a1 = save_enterprise_asset("Web Test", "web_server")
    a1_asset_id = repository.get_record(a1, path=db_path)["payload"]["asset"]["asset_id"]
    save_declared_connection("INTERNET", a1_asset_id, True, "Firewall rule")
    assert len(repository.list_records("enterprise_connection", path=db_path)) == 1
    delete_enterprise_asset(a1)
    assert repository.list_records("enterprise_asset", path=db_path) == []
    assert repository.list_records("enterprise_connection", path=db_path) == []

    # Deleting a saved snapshot from UI returns cleanly to sample-chain.
    snap_id = store_input_dataset()
    assert len(repository.list_records("input_dataset", path=db_path)) == 1

    app = AppTest.from_file(str(PROJECT_ROOT / "sv4_app_llm/app.py"), default_timeout=20).run()
    app.selectbox(key="rd_scope").set_value(snap_id).run()
    app.radio(key="rd_page").set_value("Tài sản").run()
    assert not app.exception, app.exception
    assert not app.error, [e.value for e in app.error]

    app.button(key="rd_delete_snapshot_inv").click().run()
    assert not app.exception, app.exception
    assert not app.error, [e.value for e in app.error]
    assert repository.list_records("input_dataset", path=db_path) == []
    assert app.selectbox(key="rd_scope").value == "sample-chain"
