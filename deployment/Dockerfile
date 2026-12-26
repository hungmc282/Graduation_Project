# Runtime image dung chung cho migration, FastAPI API va Streamlit Dashboard.
# Luu y: Ollama chay native tren may host (VD: macOS M1 Max / MLX) de tan dung GPU,
# container ket noi ra ngoai qua APP_OLLAMA_BASE_URL=http://host.docker.internal:11434.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH"

# Cai font DejaVu cho bao cao PDF tieng Viet tren Linux.
RUN apt-get update \
    && apt-get install -y --no-install-recommends fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.6 /uv /usr/local/bin/uv

WORKDIR /app

# Tang 1 (duoc cache): cai dat thu vien khoa cung theo pyproject.toml + uv.lock.
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

# Tang 2 (build lai nhanh 3-5 giay khi SV1/SV2/SV3/SV4 cap nhat code):
COPY common ./common
COPY sv1_data ./sv1_data
COPY sv2_attack_graph ./sv2_attack_graph
COPY sv3_risk ./sv3_risk
COPY sv4_app_llm ./sv4_app_llm
COPY migrations ./migrations
COPY data/samples ./data/samples
COPY .streamlit ./.streamlit

RUN uv sync --locked --no-dev \
    && useradd --create-home --shell /bin/bash appuser \
    && mkdir -p /app/data/local \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000 8501

CMD ["uvicorn", "sv4_app_llm.api:app", "--host", "0.0.0.0", "--port", "8000"]
