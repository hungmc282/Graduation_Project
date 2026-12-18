-- 0003: lưu trữ kết quả phân tích và bộ nhớ đệm giải thích AI của SV4 (ARCHITECTURE.md, mục 2, 6.7 và 9).
-- Dùng số 0003 để không trùng với migration 0002 dự kiến của SV1.
-- Mọi thời điểm lưu dạng UTC. Bảng chỉ được tạo qua `python -m sv1_data.db migrate`,
-- không bao giờ tự tạo ngầm khi ứng dụng hoặc API khởi chạy.

CREATE TABLE analyses (
    analysis_id         TEXT PRIMARY KEY,
    dataset_id          TEXT NOT NULL,
    graph_model_version TEXT NOT NULL,
    risk_model_version  TEXT NOT NULL,
    config_hash         TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL,
    analysis_json       TEXT NOT NULL,
    graph_result_json   TEXT NOT NULL,
    recorded_at         TIMESTAMPTZ NOT NULL
);

CREATE INDEX analyses_by_dataset ON analyses (dataset_id, created_at);

CREATE TABLE explanations (
    cache_key                 TEXT PRIMARY KEY,
    analysis_id               TEXT NOT NULL REFERENCES analyses (analysis_id),
    selected_finding_ids_json TEXT NOT NULL,
    model_id                  TEXT NOT NULL,
    model_digest              TEXT NOT NULL,
    prompt_version            TEXT NOT NULL,
    question                  TEXT NOT NULL,
    status                    TEXT NOT NULL CHECK (status IN ('ok', 'unavailable', 'invalid_output')),
    result_json               TEXT NOT NULL,
    created_at                TIMESTAMPTZ NOT NULL
);

CREATE INDEX explanations_by_analysis ON explanations (analysis_id, created_at);
