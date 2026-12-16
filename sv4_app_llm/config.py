"""Local settings backed by `common.config` (ARCHITECTURE.md, mục 9)."""

from common.config import PROJECT_ROOT, load_settings

DATABASE_PATH = load_settings().history_db_path

__all__ = ["DATABASE_PATH", "PROJECT_ROOT"]
