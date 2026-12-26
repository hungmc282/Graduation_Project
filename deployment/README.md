# Triển khai bằng Docker Compose (`deployment/`)

Bộ cấu hình này khởi chạy trọn gói **PostgreSQL 16 + tự chạy SQL migration (`migrations/NNNN_*.sql`) + FastAPI (`/api/v1`) + Dashboard Streamlit** trên môi trường đồng nhất Python 3.11.

> **Lưu ý kiến trúc trên macOS (Apple Silicon):**
> **Ollama chạy trực tiếp (native) trên máy host** để giữ nguyên tốc độ GPU / MLX cho `qwen4:35b-a3b`. Container `api` và `dashboard` kết nối ra Ollama qua `http://host.docker.internal:11434`. Nếu Ollama chưa bật, toàn bộ hệ thống lõi (đồ thị, tính rủi ro, xếp hạng, xuất PDF/CSV) vẫn chạy bình thường.

---

## 1. Chuẩn bị file `.env` (chỉ làm 1 lần, không commit `.env`)

Tại thư mục gốc của dự án:

```bash
cp .env.example .env
```

Mở `.env` và đặt mật khẩu PostgreSQL cục bộ cho `POSTGRES_PASSWORD` (không để trống; thay giá trị mẫu `change_me`).

## 2. Đảm bảo Ollama trên máy host sẵn sàng (tùy chọn cho tính năng AI)

```bash
# Nếu muốn container Docker gọi được Ollama trên macOS/Linux:
OLLAMA_HOST=0.0.0.0:11434 ollama serve
```

*(Nếu dùng ứng dụng Ollama Desktop trên macOS và container không gọi được `host.docker.internal:11434`, bật tùy chọn "Expose Ollama to the network" trong Settings hoặc chạy `launchctl setenv OLLAMA_HOST "0.0.0.0"` rồi khởi động lại Ollama.)*

## 3. Khởi chạy toàn bộ hệ thống bằng 1 lệnh

```bash
docker compose --env-file .env -f deployment/docker-compose.yml up --build
```

Thứ tự khởi động tự động:
1. **`postgres`** bật PostgreSQL 16 và kiểm tra `pg_isready`.
2. **`migrate`** chạy `python -m sv1_data.db migrate` áp toàn bộ file SQL chưa chạy (`0001_sv1_source_data.sql`, `0003_sv4_analyses_and_explanations.sql`, và tự động áp mọi file mới như `0002_*.sql`).
3. **`api`** mở FastAPI tại `http://127.0.0.1:8000/docs` (kiểm tra `/api/v1/health`).
4. **`dashboard`** mở giao diện RiskDesk tại `http://127.0.0.1:8501`.

## 4. Kiểm tra PostgreSQL thật & trạng thái migration

```bash
# Xem các migration đã áp trong PostgreSQL:
docker compose --env-file .env -f deployment/docker-compose.yml run --rm migrate python -m sv1_data.db status

# Kiểm tra các bảng trong PostgreSQL:
docker compose --env-file .env -f deployment/docker-compose.yml exec postgres psql -U vulnintel -d vulnintel -c "\dt"
```

## 5. Cập nhật code mới từ SV1 / SV2 / SV3 / SV4 & tắt hệ thống

```bash
# Sau khi git pull code mới (chỉ mất vài giây nhờ layer cache, không mất dữ liệu DB):
docker compose --env-file .env -f deployment/docker-compose.yml up --build -d

# Tắt các container (giữ nguyên dữ liệu PostgreSQL và lịch sử):
docker compose --env-file .env -f deployment/docker-compose.yml down

# Tắt và XÓA SẠCH dữ liệu volume cục bộ để dựng lại từ đầu:
docker compose --env-file .env -f deployment/docker-compose.yml down -v
```
