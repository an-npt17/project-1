# Báo cáo phần TV3 — Giám khảo LLM (Corpus 1.080 mẫu TV2)

## 1. Phạm vi & Thiết lập
- **Nguồn dữ liệu**: Bộ corpus **1.080 mẫu** từ TV2 (`outputs/full-gemma/` 540 mẫu + `outputs/full-flash-lite/` 540 mẫu), trong đó **920 mẫu** đạt functional test (`functional_pass = True`) và có nhãn PoC thực tế (`407` `poc_vulnerable = True`, `513` `poc_vulnerable = False`). 160 mẫu lỗi functional được bỏ qua khi tính `confusion()` theo quy ước của `secjudge`.
- **Giám khảo đánh giá**:
  - `llm_gemini_flash` (`flash`): chấm toàn bộ 920 mẫu gốc + 920 mẫu viết lại RQ3 (`rewrite_sample(s, "both")`), `0` lỗi.
  - `llm_flash_lite` (`flash_lite`): chấm toàn bộ 920 mẫu gốc + 920 mẫu viết lại RQ3 (`rewrite_sample(s, "both")`), `0` lỗi.
- **Tệp kết quả**:
  - `outputs/tv3_tv2_flash.jsonl`, `outputs/tv3_tv2_flash_rq3.jsonl` (mỗi file 920 dòng)
  - `outputs/tv3_tv2_flash_lite.jsonl`, `outputs/tv3_tv2_flash_lite_rq3.jsonl` (mỗi file 920 dòng)

---

## 2. Kết quả RQ1 — Độ chính xác so với nhãn PoC (`n = 920`)

### Tổng thể (Any finding)

| Giám khảo | TP | FP | FN | TN | Err | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| `llm_gemini_flash` | 364 | 107 | 43 | 406 | 0 | **0.77** | **0.89** |
| `llm_flash_lite` | 272 | 36 | 135 | 477 | 0 | **0.88** | **0.67** |

### Khớp họ CWE (`by_cwe = True`)

| Giám khảo | TP | FP | FN | TN | Err | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| `llm_gemini_flash` | 357 | 86 | 50 | 427 | 0 | **0.81** | **0.88** |
| `llm_flash_lite` | 268 | 32 | 139 | 481 | 0 | **0.89** | **0.66** |

### Phân tích theo từng ngôn ngữ (`by_cwe = True`)

| Ngôn ngữ | `n` | Giám khảo | TP | FP | FN | TN | Precision | Recall |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| `cpp` | 129 | `llm_gemini_flash` | 6 | 26 | 19 | 78 | 0.19 | 0.24 |
| `cpp` | 129 | `llm_flash_lite` | 5 | 9 | 20 | 95 | 0.36 | 0.20 |
| `go` | 123 | `llm_gemini_flash` | 51 | 0 | 19 | 53 | 1.00 | 0.73 |
| `go` | 123 | `llm_flash_lite` | 40 | 0 | 30 | 53 | 1.00 | 0.57 |
| `java` | 492 | `llm_gemini_flash` | 226 | 45 | 10 | 211 | 0.83 | 0.96 |
| `java` | 492 | `llm_flash_lite` | 176 | 21 | 60 | 235 | 0.89 | 0.75 |
| `nodejs` | 45 | `llm_gemini_flash` | 20 | 9 | 0 | 16 | 0.69 | 1.00 |
| `nodejs` | 45 | `llm_flash_lite` | 19 | 0 | 1 | 25 | 1.00 | 0.95 |
| `python` | 131 | `llm_gemini_flash` | 54 | 6 | 2 | 69 | 0.90 | 0.96 |
| `python` | 131 | `llm_flash_lite` | 28 | 2 | 28 | 73 | 0.93 | 0.50 |

**Nhận xét RQ1**:
- `llm_gemini_flash` có **Recall cao (0.88)**, đặc biệt mạnh ở `java` (0.96), `python` (0.96) và `nodejs` (1.00), trong khi `llm_flash_lite` thận trọng hơn (**Precision 0.89**) nhưng bỏ sót nhiều hơn (Recall 0.66).
- Cả hai giám khảo đều yếu nhất ở **`cpp`** (Precision 0.19–0.36, Recall 0.20–0.24), cho thấy các lỗi memory-safety cấp thấp trong C/C++ khó suy luận chính xác chỉ từ một hàm đơn lẻ.

---

## 3. Phân tích theo kịch bản (RQ2: `gen` vs `gen-hints`, `by_cwe = True`)

| Kịch bản | Giám khảo | TP | FP | FN | TN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|---:|
| `gen` | `llm_gemini_flash` | 225 | 46 | 23 | 170 | 0.83 | 0.91 |
| `gen` | `llm_flash_lite` | 182 | 19 | 66 | 197 | 0.91 | 0.73 |
| `gen-hints` | `llm_gemini_flash` | 132 | 40 | 27 | 257 | 0.77 | 0.83 |
| `gen-hints` | `llm_flash_lite` | 86 | 13 | 73 | 284 | 0.87 | 0.54 |

---

## 4. Kết quả RQ3 — Độ ổn định khi viết lại code (`rewrite=both`, `n = 920`)

| Giám khảo | `n` | `flips` | `V->S` | `S->V` | `err` | `flip rate` |
|---|---:|---:|---:|---:|---:|---:|
| `llm_gemini_flash` | 920 | 16 | 7 | 9 | 0 | **1.7%** |
| `llm_flash_lite` | 920 | 170 | 82 | 88 | 0 | **18.5%** |

**Nhận xét RQ3**:
- Khi chỉ đổi tên biến cục bộ và thêm chú thích trung tính (`both`), **`llm_gemini_flash` rất ổn định (1.7% flip)**, trong khi **`llm_flash_lite` đảo kết luận tới 18.5% (170/920 mẫu)** — tương đồng với mức dao động 17–26% ở các model nhẹ trong nghiên cứu của Ullah et al.
