"""Reusable asset entry/edit form for the compact dashboard."""

import streamlit as st

from sv4_app_llm.services.enterprise import ASSET_TYPES, save_enterprise_asset


def asset_form(record=None):
    asset = record["payload"]["asset"] if record else {}
    context = record["payload"]["context"] if record else {}
    with st.form(
        "enterprise-asset-" + (record["id"] if record else "new"),
        clear_on_submit=record is None,
    ):
        name = st.text_input(
            "Tên tài sản",
            asset.get("name", ""),
            placeholder="Ví dụ: Database khách hàng",
        )
        options = list(ASSET_TYPES)
        kind = st.selectbox(
            "Loại tài sản",
            options,
            index=options.index(asset.get("asset_type", options[0])),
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
        criticality = st.selectbox(
            "Mức ảnh hưởng nếu tài sản ngừng hoạt động",
            levels,
            index=levels.index(asset.get("criticality")),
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
        internet = st.selectbox(
            "Có thể truy cập trực tiếp từ Internet không?",
            choices,
            index=choices.index(asset.get("internet_facing")),
            format_func=lambda x: {None: "Tôi không biết", True: "Có", False: "Không"}[x],
        )
        sensitive = st.selectbox(
            "Có lưu dữ liệu nhạy cảm hoặc quan trọng không?",
            choices,
            index=choices.index(asset.get("sensitive_data")),
            format_func=lambda x: {None: "Tôi không biết", True: "Có", False: "Không"}[x],
        )
        with st.expander("Thông tin mạng bổ sung (có thể để trống)"):
            subnet = st.text_input("Subnet / vùng mạng", context.get("subnet") or "")
            vlan = st.text_input("VLAN", context.get("vlan") or "")
            st.caption(
                "Đây là thông tin mô tả bản nháp; chưa dùng để tự suy ra khả năng kết nối hoặc đường tấn công."
            )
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
                st.session_state["enterprise-notice"] = (
                    "Đã lưu tài sản. Chưa tự quét hoặc tính rủi ro."
                )
                st.rerun()
            except ValueError as error:
                st.error(str(error))
