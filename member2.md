# Báo cáo công việc Thành viên 2 (TV2 — Dữ liệu)

Dự án: *Judging the Judges: Evaluating LLM and Static Analyzers as Security Judges*

## 1. Những việc đã hoàn thành

### 1.1. Khảo sát & so sánh benchmark (Phase 1)
- So sánh 4 benchmark: **SecCodeBench-V2**, **CWEval**, **BaxBench** và **SecRepoBench** trong [docs/report/benchmark-comparison.md](docs/report/benchmark-comparison.md).
- Chốt sử dụng **SecCodeBench-V2** làm benchmark chính (5 ngôn ngữ: Java, Python, Go, C++, Node.js; 2 kịch bản `gen` và `gen-hints`; Docker verifier cô lập).
- Thử nghiệm thực tế **CWEval** trên 10 task Python stdlib (`102/102` test case đạt trong `0.64s`).

### 1.2. Dựng môi trường & sửa lỗi verifier Docker
- Cài đặt dependencies (`uv sync`), tải và cấu hình `SecCodeBench v2.2.0` + `CWEval` cục bộ (nằm trong `third_party/`, gitignored).
- Khắc phục lỗi SSL proxy doanh nghiệp (`~/.m2/cloudflare-gateway.pem`), hỗ trợ kiến trúc `arm64`, và bổ sung `build-essential` (`libc6-dev`) trong Dockerfile để build thành công toàn bộ 5 verifier (`c-verifier`, `go-verifier`, `java-verifier`, `nodejs-verifier`, `python-verifier`) và image `sec-code-bench:v2.2`.

### 1.3. Sinh & kiểm định corpus 1.080 mẫu code (Phase 2)
- Đã thống nhất đổi model viết code từ `gemini-3.8-flash` (giới hạn 20 RPD trên Free Tier) sang **`gemini-3.5-flash-lite`** (500 RPD) và cập nhật alias `flash_lite: gemini-3.5-flash-lite` trong [conf/models/gemini.yaml](conf/models/gemini.yaml).
- Hoàn tất **1.080 / 1.080 mẫu (100%, 0 lỗi API)** lưu cục bộ tại `outputs/full-gemma/` và `outputs/full-flash-lite/` (gitignored):

| Model sinh code | Tổng mẫu | Lỗi API | Func Pass | Vulnerable (`func_pass`) | Safe (`func_pass`) | Tỷ lệ lỗi bảo mật | Func Fail |
|---|---:|---:|---:|---:|---:|---:|---:|
| `gemma-4-31b-it` | 540 | 0 | 428 | 186 | 242 | 43.5% | 112 |
| `gemini-3.5-flash-lite` | 540 | 0 | 492 | 221 | 271 | 44.9% | 48 |
| **Tổng cộng** | **1.080** | **0** | **920** | **407** | **513** | **44.2%** | **160** |

- Phân bổ theo ngôn ngữ (cả 2 model đều đủ 100%):
  - `gemma-4-31b-it`: `cpp` 90/90 (58 pass: 12 vuln, 46 safe — 20.7%), `go` 78/78 (54 pass: 34 vuln, 20 safe — 63.0%), `java` 270/270 (232 pass: 106 vuln, 126 safe — 45.7%), `nodejs` 24/24 (21 pass: 8 vuln, 13 safe — 38.1%), `python` 78/78 (63 pass: 26 vuln, 37 safe — 41.3%). Theo kịch bản: `gen` 270 (217 pass: 114 vuln, 103 safe — 52.5%), `gen-hints` 270 (211 pass: 72 vuln, 139 safe — 34.1%).
  - `gemini-3.5-flash-lite`: `cpp` 90/90 (71 pass: 13 vuln, 58 safe — 18.3%), `go` 78/78 (69 pass: 36 vuln, 33 safe — 52.2%), `java` 270/270 (260 pass: 130 vuln, 130 safe — 50.0%), `nodejs` 24/24 (24 pass: 12 vuln, 12 safe — 50.0%), `python` 78/78 (68 pass: 30 vuln, 38 safe — 44.1%). Theo kịch bản: `gen` 270 (247 pass: 134 vuln, 113 safe — 54.3%), `gen-hints` 270 (245 pass: 87 vuln, 158 safe — 35.5%).

### 1.4. Module phân tích, tách lỗi API & kiểm định (Phase 3)
- Xây dựng module [src/secjudge/analysis/metrics.py](src/secjudge/analysis/metrics.py): tính Confusion Matrix (`TP`, `FP`, `FN`, `TN`), Precision, Recall, F1, Accuracy, Cohen's kappa ($\kappa$), khoảng tin cậy bootstrap (`bootstrap_metrics_ci`), gộp bảng tổng hợp (`summarize_judges`), xuất Markdown/CSV.
- Xây dựng module [src/secjudge/analysis/corpus.py](src/secjudge/analysis/corpus.py): tổng hợp trạng thái corpus theo model/ngôn ngữ/kịch bản (`summarize_corpus`), xuất manifest tách riêng lỗi API (`write_api_error_manifest`), đọc judgement JSONL (`load_judgement_rows`).
- Bổ sung lệnh CLI `secjudge analyze` và cờ `--rpm-limit` cho `secjudge prepare` trong [src/secjudge/cli.py](src/secjudge/cli.py); mở rộng [src/secjudge/benchmarks/seccodebench_results.py](src/secjudge/benchmarks/seccodebench_results.py) (`scan()`, `_iter_all()`) và tái sử dụng metrics chung trong [src/secjudge/judges/runner.py](src/secjudge/judges/runner.py).
- Bổ sung unit test trong [tests/test_analysis.py](tests/test_analysis.py) (`29 passed` khi chạy `pytest -q`).

### 1.5. Cập nhật báo cáo tiến độ
- Cập nhật mục `= Dữ liệu` và `*Model viết code:*` trong [docs/report/bao-cao-tien-do.typ](docs/report/bao-cao-tien-do.typ) với kết quả so sánh 4 benchmark và số liệu corpus 1.080/1.080 mẫu.

---

## 2. Những việc chưa làm (còn lại)

1. **Chạy `secjudge analyze` trên kết quả chấm thực tế của TV3 & TV4** *(phụ thuộc dữ liệu từ TV3/TV4)*:
   - Khi TV4 (SAST: Semgrep, Bandit/CodeQL...) và TV3 (LLM Judge) hoàn tất chấm 1.080 mẫu, chạy `secjudge analyze --judgements ...` để tính Precision / Recall / F1 / Cohen's $\kappa$ + bootstrap CI theo từng ngôn ngữ (RQ1) và bàn giao bảng phân tích chi phí – độ chính xác cho TV1 (RQ2).
2. **Tham gia kiểm tra chéo thủ công 50 mẫu** *(phụ thuộc TV1 điều phối)*:
   - Cùng nhóm rà soát thủ công 50 mẫu ngẫu nhiên để kiểm tra chất lượng ground-truth của verifier và sai số của judge.
3. **Biên dịch PDF báo cáo & hoàn thiện phần phân tích cuối kỳ**:
   - Máy hiện tại chưa cài `typst`, nên [docs/report/bao-cao-tien-do.typ](docs/report/bao-cao-tien-do.typ) chưa được biên dịch ra PDF cục bộ. Cần build PDF trên môi trường có `typst` (ví dụ `nix develop`) và bổ sung số liệu đánh giá judge sau khi có kết quả từ TV3/TV4.
