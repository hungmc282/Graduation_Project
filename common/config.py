"""Đọc cấu hình tập trung từ biến môi trường (ARCHITECTURE.md, mục 9).

Không chứa mật khẩu mặc định và không tự đọc `.env`. Các module dùng `load_settings()`
(khi cần đọc cấu hình động theo môi trường hiện tại) hoặc `get_settings()` (cache một lần).
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from common.errors import ContractError

PROJECT_ROOT = Path(__file__).resolve().parents[1]

DEFAULT_APP_ENV = "local"
DEFAULT_DATA_DIR = "data/samples"
DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "qwen4:35b-a3b"
DEFAULT_LLM_TIMEOUT_SECONDS = 120.0
DEFAULT_LOG_LEVEL = "INFO"
DEFAULT_HISTORY_DB = PROJECT_ROOT / "data" / "local" / "sv4.sqlite3"

_VALID_LOG_LEVELS = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}


@dataclass(frozen=True)
class AppSettings:
    """Cấu hình ứng dụng chuẩn hóa theo ARCHITECTURE.md mục 9."""

    env: str
    data_dir: Path
    database_url: str | None
    ollama_base_url: str
    ollama_model: str
    llm_timeout_seconds: float
    log_level: str
    history_db_path: Path


def _resolve_path(raw: str, *, base: Path = PROJECT_ROOT) -> Path:
    path = Path(raw).expanduser()
    return path if path.is_absolute() else (base / path).resolve()


def _parse_timeout(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise ContractError(
            "APP_LLM_TIMEOUT_SECONDS phải là số dương.",
            [{"field": "APP_LLM_TIMEOUT_SECONDS", "record_id": raw}],
        ) from exc
    if value <= 0 or value != value or value == float("inf"):
        raise ContractError(
            "APP_LLM_TIMEOUT_SECONDS phải lớn hơn 0.",
            [{"field": "APP_LLM_TIMEOUT_SECONDS", "record_id": raw}],
        )
    return value


def load_settings(environ: Mapping[str, str] | None = None) -> AppSettings:
    """Đọc và kiểm tra cấu hình từ `environ` (mặc định `os.environ`)."""
    source = environ if environ is not None else os.environ

    env = source.get("APP_ENV", DEFAULT_APP_ENV).strip() or DEFAULT_APP_ENV
    data_dir_raw = source.get("APP_DATA_DIR", DEFAULT_DATA_DIR).strip() or DEFAULT_DATA_DIR
    database_url = source.get("APP_DATABASE_URL", "").strip() or None
    ollama_base_url = (
        source.get("APP_OLLAMA_BASE_URL", DEFAULT_OLLAMA_BASE_URL).strip()
        or DEFAULT_OLLAMA_BASE_URL
    ).rstrip("/")
    ollama_model = (
        source.get("APP_OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL).strip() or DEFAULT_OLLAMA_MODEL
    )
    timeout_raw = source.get("APP_LLM_TIMEOUT_SECONDS", str(DEFAULT_LLM_TIMEOUT_SECONDS)).strip()
    llm_timeout_seconds = _parse_timeout(timeout_raw)

    log_level = (
        source.get("APP_LOG_LEVEL", DEFAULT_LOG_LEVEL).strip() or DEFAULT_LOG_LEVEL
    ).upper()
    if log_level not in _VALID_LOG_LEVELS:
        raise ContractError(
            f"APP_LOG_LEVEL không hợp lệ: {log_level!r}.",
            [{"field": "APP_LOG_LEVEL", "record_id": log_level}],
        )

    history_raw = source.get("APP_HISTORY_DB", "").strip()
    history_db_path = _resolve_path(history_raw) if history_raw else DEFAULT_HISTORY_DB

    return AppSettings(
        env=env,
        data_dir=_resolve_path(data_dir_raw),
        database_url=database_url,
        ollama_base_url=ollama_base_url,
        ollama_model=ollama_model,
        llm_timeout_seconds=llm_timeout_seconds,
        log_level=log_level,
        history_db_path=history_db_path,
    )


@lru_cache(maxsize=1)
def get_settings() -> AppSettings:
    """Đọc và cache cấu hình một lần cho tiến trình hiện tại."""
    return load_settings()


def clear_settings_cache() -> None:
    """Xóa cache cấu hình (dùng trong kiểm thử)."""
    get_settings.cache_clear()
