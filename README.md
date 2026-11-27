# Judging the Judges (`secjudge`)

Đo xem CodeQL, Semgrep, Gemini và Gemma chấm bảo mật code do AI viết đúng đến
đâu, so với test tấn công thật của bộ SecCodeBench.

## 1. Cài môi trường

```bash
git clone <repo-url> project-1
cd project-1
nix develop      # có sẵn uv, semgrep, codeql, typst
uv sync
```

## 2. Tải dữ liệu

```bash
scripts/setup_seccodebench.sh
```

Script tự tải SecCodeBench `v2.2.0`, kiểm tra SHA-256 và áp các bản sửa lỗi.
Dữ liệu nằm ở `third_party/sec-code-bench/datasets/benchmark/`.

## 3. Test code

```bash
uv run pytest
```

Tất cả test phải pass. Có test kiểm tra luôn bộ dữ liệu vừa tải đủ 90 bài.

## 4. Chạy thử với Gemini (không bắt buộc)

```bash
cp .env.example .env               # điền GEMINI_API_KEY=...
set -a && . ./.env && set +a
uv run secjudge doctor             # mọi dòng phải là "ok"
uv run secjudge prepare --smoke    # 5 bài, 10 lần gọi API

cd third_party/sec-code-bench
docker compose -f docker-compose-verifiers.yml up -d --build
LOCAL_RESULT_DIR=../../outputs/smoke docker compose -f docker-compose-eval.yml -p smoke up --build
```

Kết quả nằm ở `outputs/smoke/`. Gói Gemini miễn phí chỉ cho 20 lần gọi mỗi ngày.

Chi tiết phiên bản và lỗi đã biết: `third_party/PINS.md`.
