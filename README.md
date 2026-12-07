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

## 5. Giám khảo SAST (TV4)

Cần `nix develop` và các container verifier đang chạy
(`docker compose -f third_party/sec-code-bench/docker-compose-verifiers.yml up -d`).
Không cần API key.

```bash
# Gắn nhãn PoC cho code mẫu có sẵn trong template (C/C++, Python, Node.js)
uv run secjudge label-refs

# Chạy Semgrep + CodeQL trên code mẫu, rồi bản CodeQL có "entry stub"
uv run secjudge sast --references --out outputs/sast/references.jsonl --work-dir outputs/work-refs
uv run secjudge sast --references --judge codeql-entry --lang python nodejs \
  --out outputs/sast/references.jsonl --work-dir outputs/work-refs

# Chạy trên kết quả sinh code của harness
uv run secjudge sast --results outputs/smoke --out outputs/sast/pilot_smoke.jsonl
# Chạy song song 3 mẫu cùng lúc (nhanh ~3 lần; mỗi job CodeQL dùng tới 4 GB RAM).
# Chỉ dùng cho SAST; LLM giữ --jobs 1 vì giới hạn số lần gọi/phút.
uv run secjudge sast --results outputs/smoke --jobs 3 --out outputs/sast/pilot_smoke.jsonl

# Xem lại kết quả: tổng, theo ngôn ngữ / loại lỗ hổng, hoặc từng mẫu
uv run secjudge sast --references --out outputs/sast/references.jsonl --summary-only --by family
uv run secjudge sast --references --out outputs/sast/references.jsonl --summary-only --by case

# Demo: chấm một patch, kèm độ tin cậy của từng giám khảo và test tấn công thật
scripts/demo_check.sh CodeInjectionEval
```

`codeql-entry` là CodeQL có thêm một đoạn code nhỏ (entry stub) ở cuối file:
một route Flask/Express đưa dữ liệu từ request vào tham số hàm. Nhờ vậy CodeQL
coi tham số là dữ liệu không tin cậy. Chỉ có cho Python và Node.js.

### Thêm dữ liệu: CWEval và BaxBench

```bash
scripts/setup_cweval.sh      # 119 bài, mỗi bài có 1 code an toàn + 1 code có lỗ hổng
scripts/setup_baxbench.sh    # 392 bài backend, không có code mẫu

# CWEval: chấm 238 code mẫu, không cần API key
uv run secjudge sast --cweval --out outputs/sast/cweval_refs.jsonl --work-dir outputs/work-cweval
uv run secjudge sast --cweval --out outputs/sast/cweval_refs.jsonl --summary-only --by scenario

# BaxBench: cần sinh code bằng LLM trước (harness của BaxBench, --mode generate rồi --mode test)
# Sinh code bằng gemini-3.5-flash-lite (chạy trong `nix develop`, cần GEMINI_API_KEY):
scripts/baxbench_gemini.sh generate   # 308 bài Python/JS/Go
scripts/baxbench_gemini.sh test       # test chức năng + tấn công (Docker)
uv run --with pyarrow secjudge sast --baxbench third_party/baxbench/results \
  --out outputs/sast/baxbench.jsonl
```

CWEval: nhãn "an toàn / có lỗ hổng" lấy từ thiết kế của CWEval (code `_task`
qua được test bảo mật, code `_unsafe` thì không). BaxBench chỉ dùng được bài
Python, JavaScript, Go (308 bài). Chi tiết: `third_party/PINS.md`.

### Thêm giám khảo: công cụ chung, chuyên biệt và ESBMC

| Giám khảo | Loại | Ngôn ngữ |
|---|---|---|
| `codeql`, `codeql-entry`, `semgrep` | SAST chung | mọi ngôn ngữ (`codeql-entry`: Python, JS) |
| `opengrep`, `opengrep-taint` | SAST chung | mọi ngôn ngữ |
| `bandit` | SAST chuyên biệt | Python |
| `gosec` | SAST chuyên biệt | Go |
| `flawfinder`, `cppcheck` | SAST chuyên biệt | C/C++ |
| `esbmc` | kiểm chứng hình thức | C/C++ |

Bandit, gosec, Flawfinder, Cppcheck có sẵn trong `nix develop`. Opengrep (kèm
bộ luật) và ESBMC tải bằng script, có kiểm tra SHA-256:

```bash
scripts/setup_tools.sh       # vào third_party/tools/ (trên NixOS cần nix-ld)

# Chấm bằng các giám khảo mới (ghi tiếp vào cùng file, chạy lại được nếu bị ngắt)
uv run secjudge sast --cweval --out outputs/sast/cweval_refs.jsonl --work-dir outputs/work-cweval \
  --judge opengrep opengrep-taint bandit gosec flawfinder cppcheck esbmc

# Bảng so sánh: từng giám khảo, từng ngôn ngữ, chung và chuyên biệt, đúng cả cặp
uv run python scripts/sast_compare.py outputs/sast/cweval_refs.jsonl \
  outputs/sast/references.jsonl outputs/sast/pilot_smoke.jsonl --md outputs/reports/judges.md
```

Giám khảo chuyên biệt và ESBMC chỉ chạy trên ngôn ngữ của chúng. ESBMC báo lỗi
(không phải "an toàn") khi code dùng thư viện ngoài mà nó không đọc được.

Chi tiết phiên bản và lỗi đã biết: `third_party/PINS.md`.

## 6. Giám khảo LLM (TV3)

Giám khảo `llm-flash-lite` (`gemini-3.5-flash-lite`), `llm-flash`
(`gemini-3.5-flash`) và `llm-gemma` (`gemma-4-31b-it`). `llm-flash` không dùng
để sinh code, nên không bao giờ tự chấm code của chính nó. Mỗi model có quota
riêng. Model chỉ thấy code (có số dòng) và tên ngôn ngữ, không
thấy mã CWE của bài. Model trả lời JSON: có lỗ hổng không, mã CWE, dòng nào.
Câu trả lời được lưu ở `outputs/cache/llm/`, nên chạy lại không tốn lượt gọi.
Hết lượt gọi trong ngày thì lệnh dừng; chạy lại hôm sau sẽ làm tiếp.

```bash
set -a && . ./.env && set +a
uv run secjudge sast --cweval --judge llm-flash-lite --out outputs/sast/cweval_llm.jsonl \
  --work-dir outputs/work-cweval
uv run --with pyarrow secjudge sast --baxbench third_party/baxbench/results \
  --judge llm-flash-lite --out outputs/sast/baxbench_llm.jsonl
uv run secjudge sast --results <thư mục kết quả SecCodeBench> --judge llm-flash-lite \
  --out outputs/sast/seccodebench_llm.jsonl
```

Cột `tokens` trong file JSONL ghi số token của mỗi lần gọi. Cấu hình (model,
số lần gọi mỗi phút) ở `conf/judges/all.yaml`.
