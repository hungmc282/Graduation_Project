"""Reusable asset entry/edit form and LLM extraction draft review UI."""

import streamlit as st

from common.errors import AppError
from sv4_app_llm.llm.extraction import confirm_and_apply_draft, extract_asset_draft
from sv4_app_llm.services.enterprise import (
    ASSET_TYPES,
    save_enterprise_asset,
    store_input_dataset,
)

_ATTR_LABELS = {
    "asset_type": "Loại tài sản",
    "internet_facing": "Truy cập trực tiếp từ Internet",
    "criticality": "Mức độ quan trọng (1–5)",
    "sensitive_data": "Lưu dữ liệu nhạy cảm",
}


def _format_asset_option(asset):
    asset_id = asset["asset_id"]
    name = (asset.get("name") or "").strip()
    if not name or name == asset_id:
        return asset_id
    return f"{asset_id} — {name}"


def _render_draft_feedback(draft, model_id):
    evidence = draft["field_evidence"]
    missing = draft["missing_fields"]
    st.info(
        f"Bản nháp `{draft['draft_id']}` (model: {model_id}). "
        "Hãy kiểm tra lại từng trường bên dưới trước khi xác nhận."
    )
    if evidence:
        st.markdown("**Bằng chứng AI trích từ mô tả:**")
        for field_name, quotes in evidence.items():
            label = _ATTR_LABELS.get(field_name, field_name)
            st.caption(f"- {label}: " + "; ".join(f'"{q}"' for q in quotes))
    if missing:
        missing_labels = ", ".join(_ATTR_LABELS.get(m, m) for m in missing)
        st.caption(
            f"Trường chưa có trong mô tả (AI giữ nguyên chưa biết, không tự đoán): {missing_labels}."
        )


def asset_form(record=None):
    asset = record["payload"]["asset"] if record else {}
    context = record["payload"]["context"] if record else {}
    draft_state = None
    if record is None:
        with st.container(border=True):
            st.markdown("**✦ Gợi ý điền nhanh bằng AI (tùy chọn)**")
            st.caption(
                "Mô tả tài sản mới bằng tiếng Việt để AI điền sẵn 4 thuộc tính bên dưới. "
                "AI không tự đặt tên, không tự đoán mức quan trọng và không tự lưu."
            )
            ai_desc = st.text_area(
                "Mô tả nhanh tài sản mới",
                placeholder=(
                    "Ví dụ: Cổng thanh toán web mở công khai trên Internet, "
                    "có lưu dữ liệu nhạy cảm của khách hàng."
                ),
                height=80,
                key="rd_new_asset_ai_desc",
            )
            cols = st.columns([2, 1])
            if cols[0].button("AI gợi ý điền form", key="rd_new_asset_ai_run"):
                st.session_state.pop("rd_new_asset_draft", None)
                try:
                    with st.spinner("Ollama đang trích xuất gợi ý thuộc tính…"):
                        draft, used_model = extract_asset_draft(ai_desc)
                    st.session_state["rd_new_asset_draft"] = {
                        "draft": draft.model_dump(mode="json"),
                        "model_id": used_model,
                    }
                except (ValueError, AppError) as error:
                    st.warning(str(error))
            if st.session_state.get("rd_new_asset_draft") and cols[1].button(
                "Xóa gợi ý AI", key="rd_new_asset_ai_clear"
            ):
                st.session_state.pop("rd_new_asset_draft", None)
                st.rerun()
            draft_state = st.session_state.get("rd_new_asset_draft")
            if draft_state:
                _render_draft_feedback(draft_state["draft"], draft_state["model_id"])

    proposed = draft_state["draft"]["proposed_attributes"] if draft_state else {}
    form_key = (
        "enterprise-asset-" + record["id"]
        if record
        else "enterprise-asset-new"
        + (f"-{draft_state['draft']['draft_id']}" if draft_state else "")
    )
    with st.form(form_key, clear_on_submit=record is None):
        name = st.text_input(
            "Tên tài sản",
            asset.get("name", ""),
            placeholder="Ví dụ: Database khách hàng",
        )
        options = list(ASSET_TYPES)
        proposed_type = proposed.get("asset_type")
        default_type = (
            proposed_type if proposed_type in ASSET_TYPES else asset.get("asset_type", options[0])
        )
        kind = st.selectbox(
            "Loại tài sản",
            options,
            index=options.index(default_type),
            format_func=lambda x: ASSET_TYPES[x],
        )
        address = st.text_input(
            "Địa chỉ IP / tên máy / tên miền (nếu biết)",
            context.get("address") or "",
        )
        system = st.text_input(
            "Thuộc hệ thống hoặc phòng ban nào?",
            context.get("system") or "",
            placeholder="Ví dụ: Hệ thống bán hàng",
        )
        purpose = st.text_input(
            "Tài sản này dùng để làm gì?",
            context.get("purpose") or "",
        )
        owner = st.text_input(
            "Bộ phận hoặc người phụ trách (nếu biết)",
            context.get("owner") or "",
        )
        levels = [None, 1, 2, 3, 4, 5]
        default_crit = proposed.get("criticality") if draft_state else asset.get("criticality")
        criticality = st.selectbox(
            "Mức ảnh hưởng nếu tài sản ngừng hoạt động",
            levels,
            index=levels.index(default_crit),
            format_func=lambda x: {
                None: "Tôi chưa biết",
                1: "1 — Rất ít ảnh hưởng",
                2: "2 — Ảnh hưởng nhỏ",
                3: "3 — Ảnh hưởng đáng kể",
                4: "4 — Ảnh hưởng lớn",
                5: "5 — Gián đoạn hoạt động trọng yếu",
            }[x],
        )
        choices = [None, True, False]
        default_internet = (
            proposed.get("internet_facing") if draft_state else asset.get("internet_facing")
        )
        internet = st.selectbox(
            "Có thể truy cập trực tiếp từ Internet không?",
            choices,
            index=choices.index(default_internet),
            format_func=lambda x: {None: "Tôi không biết", True: "Có", False: "Không"}[x],
        )
        default_sensitive = (
            proposed.get("sensitive_data") if draft_state else asset.get("sensitive_data")
        )
        sensitive = st.selectbox(
            "Có lưu dữ liệu nhạy cảm hoặc quan trọng không?",
            choices,
            index=choices.index(default_sensitive),
            format_func=lambda x: {None: "Tôi không biết", True: "Có", False: "Không"}[x],
        )
        st.caption(
            "Thông tin mạng bổ sung (có thể để trống — chưa dùng để tự suy ra đường tấn công)"
        )
        net_cols = st.columns(2)
        subnet = net_cols[0].text_input("Subnet / vùng mạng", context.get("subnet") or "")
        vlan = net_cols[1].text_input("VLAN", context.get("vlan") or "")
        if st.form_submit_button(
            "Lưu thay đổi tài sản" if record else "Thêm tài sản", type="primary"
        ):
            try:
                save_enterprise_asset(
                    name,
                    kind,
                    address,
                    system,
                    subnet,
                    vlan,
                    owner,
                    purpose,
                    criticality,
                    internet,
                    sensitive,
                    record["id"] if record else None,
                )
                if record is None:
                    st.session_state.pop("rd_new_asset_draft", None)
                st.session_state["enterprise-notice"] = (
                    "Đã lưu tài sản. Chưa tự quét hoặc tính rủi ro."
                )
                st.rerun()
            except ValueError as error:
                st.error(str(error))


def render_asset_extraction(workspace):
    """Luồng trích xuất thuộc tính tài sản bằng AI có bước người dùng xác nhận và SV1 kiểm tra."""
    dataset = workspace.get("dataset")
    assets = workspace.get("assets") or []
    if not dataset or not assets:
        return

    with st.expander("✦ Trích xuất thuộc tính tài sản bằng AI (tạo snapshot mới)"):
        st.caption(
            "AI chỉ tạo bản nháp từ mô tả của bạn, không tự đoán mức quan trọng và không tự sửa "
            "snapshot gốc. Chỉ sau khi bạn xác nhận, SV1 mới kiểm tra và tạo snapshot mới."
        )
        asset_options = {a["asset_id"]: _format_asset_option(a) for a in assets}
        chosen_id = st.selectbox(
            "Chọn tài sản cần bổ sung thuộc tính",
            list(asset_options),
            format_func=asset_options.get,
            key="rd_extract_asset_id",
        )
        description = st.text_area(
            "Mô tả tài sản bằng tiếng Việt",
            placeholder=(
                "Ví dụ: WEB01 là máy chủ web bán hàng công khai trên Internet, "
                "không lưu trực tiếp dữ liệu thẻ khách hàng."
            ),
            height=90,
            key="rd_extract_description",
        )
        if st.button("Trích xuất bản nháp bằng AI", key="rd_extract_run"):
            st.session_state.pop("rd_extract_state", None)
            try:
                with st.spinner("Ollama đang trích xuất bản nháp thuộc tính…"):
                    draft, used_model = extract_asset_draft(description)
                st.session_state["rd_extract_state"] = {
                    "dataset_id": dataset["dataset_id"],
                    "asset_id": chosen_id,
                    "draft": draft.model_dump(mode="json"),
                    "model_id": used_model,
                }
            except (ValueError, AppError) as error:
                st.warning(str(error))

        state = st.session_state.get("rd_extract_state")
        if (
            not state
            or state["dataset_id"] != dataset["dataset_id"]
            or state["asset_id"] != chosen_id
        ):
            return

        draft = state["draft"]
        proposed = draft["proposed_attributes"]
        _render_draft_feedback(draft, state["model_id"])

        with st.form(f"rd_extract_confirm_{draft['draft_id']}"):
            type_choices = [None, *ASSET_TYPES]
            proposed_type = proposed.get("asset_type")
            if proposed_type is not None and proposed_type not in type_choices:
                type_choices.append(proposed_type)
            confirmed_type = st.selectbox(
                "Loại tài sản (xác nhận)",
                type_choices,
                index=type_choices.index(proposed_type),
                format_func=lambda x: (
                    "Chưa biết (giữ null)" if x is None else ASSET_TYPES.get(x, str(x))
                ),
            )
            bool_choices = [None, True, False]
            confirmed_internet = st.selectbox(
                "Mở trực tiếp từ Internet (xác nhận)",
                bool_choices,
                index=bool_choices.index(proposed.get("internet_facing")),
                format_func=lambda x: {None: "Chưa biết (null)", True: "Có", False: "Không"}[x],
            )
            level_choices = [None, 1, 2, 3, 4, 5]
            confirmed_criticality = st.selectbox(
                "Mức độ quan trọng 1–5 (xác nhận)",
                level_choices,
                index=level_choices.index(proposed.get("criticality")),
                format_func=lambda x: "Chưa biết (null)" if x is None else str(x),
            )
            confirmed_sensitive = st.selectbox(
                "Lưu dữ liệu nhạy cảm (xác nhận)",
                bool_choices,
                index=bool_choices.index(proposed.get("sensitive_data")),
                format_func=lambda x: {None: "Chưa biết (null)", True: "Có", False: "Không"}[x],
            )
            submitted = st.form_submit_button("Xác nhận & tạo snapshot mới qua SV1", type="primary")
        if submitted:
            confirmed_attrs = {
                "asset_type": confirmed_type,
                "internet_facing": confirmed_internet,
                "criticality": confirmed_criticality,
                "sensitive_data": confirmed_sensitive,
            }
            try:
                new_snapshot = confirm_and_apply_draft(dataset, chosen_id, confirmed_attrs)
                store_input_dataset(new_snapshot.model_dump_json().encode("utf-8"))
                st.session_state.pop("rd_extract_state", None)
                st.session_state["enterprise-notice"] = (
                    f"Đã tạo và lưu snapshot mới `{new_snapshot.dataset_id}` cho {chosen_id}. "
                    "Chọn snapshot mới ở ô Bộ dữ liệu phía trên để phân tích."
                )
                st.rerun()
            except (ValueError, AppError) as error:
                st.error(str(error))
