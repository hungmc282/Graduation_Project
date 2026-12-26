"""Offline contract tests for Docker deployment artifacts and PostgreSQL driver."""

from __future__ import annotations

import importlib

from common.config import PROJECT_ROOT


def test_psycopg2_driver_is_importable():
    module = importlib.import_module("psycopg2")
    assert hasattr(module, "connect")


def test_dockerignore_excludes_secrets_venvs_and_local_data():
    dockerignore = (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8")
    for pattern in (".git", ".venv", ".env", "data/local", "*.gguf"):
        assert pattern in dockerignore


def test_dockerfile_uses_locked_python311_dejavu_and_non_root_user():
    dockerfile = (PROJECT_ROOT / "deployment" / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.11-slim" in dockerfile
    assert "fonts-dejavu-core" in dockerfile
    assert "uv sync --locked" in dockerfile
    assert "USER appuser" in dockerfile
    for folder in (
        "common",
        "sv1_data",
        "sv2_attack_graph",
        "sv3_risk",
        "sv4_app_llm",
        "migrations",
        ".streamlit",
    ):
        assert f"COPY {folder} ./{folder}" in dockerfile


def test_docker_compose_defines_all_services_without_hardcoded_secrets():
    compose = (PROJECT_ROOT / "deployment" / "docker-compose.yml").read_text(encoding="utf-8")
    for service in ("postgres:", "migrate:", "api:", "dashboard:"):
        assert service in compose
    assert 'python", "-m", "sv1_data.db", "migrate"' in compose
    assert "${POSTGRES_PASSWORD:?" in compose
    assert "${DOCKER_OLLAMA_BASE_URL:-http://host.docker.internal:11434}" in compose
    assert "127.0.0.1:${API_PORT:-8000}:8000" in compose
    assert "127.0.0.1:${DASHBOARD_PORT:-8501}:8501" in compose
    assert "qwen4:35b-a3b" in compose
    assert "change_me" not in compose
