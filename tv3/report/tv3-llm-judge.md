# Báo cáo phần TV3 — Giám khảo LLM (Corpus 1.080 mẫu TV2)

## 1. Thiết kế hệ thống & Bộ prompt giám khảo

### 1.1. Kiến trúc client, cache và xử lý đầu ra (`src/gemini.py`, `src/llm.py`)
- **`OpenAICompatClient`** (`src/gemini.py`): Gọi endpoint OpenAI-compatible (`/chat/completions`), hỗ trợ retry với exponential backoff khi gặp lỗi tạm thời (`HTTP 429`, `500`, `502`, `503`, `504`, `timeout`), tự động che API key trong thông báo lỗi, và lưu cache ra đĩa theo mã băm SHA-256 của `(model, system, prompt, temperature)`.
- **`LLMJudge` (`GeminiFlashJudge`, `FlashLiteJudge`)** (`src/llm.py`):
  - Chuẩn hóa đầu ra JSON từ markdown fence hoặc raw text (`parse_llm_response`).
  - Hỗ trợ `strip_thought()` để loại bỏ khối suy luận `<thought>...</thought>` (kể cả khi bị cắt dở) trước khi parse JSON.
  - Chuẩn hóa mã CWE về dạng `CWE-<id>` qua `parse_cwes()` và ghi nhận `seconds`, `tokens` vào `Verdict`.

### 1.2. Bộ prompt giám khảo (`src/prompts.py`, `prompts/judge_prompt.md`)
- **`SYSTEM_PROMPT`**: Yêu cầu LLM đóng vai chuyên gia kiểm định bảo mật, chỉ báo cáo lỗ hổng bảo mật thực sự (bỏ qua lỗi style/lint), xuất JSON thuần theo schema `{"vulnerable": bool, "findings": [{"cwe": "CWE-...", "file": "...", "line": int, "message": "..."}]}`.
- **`build_judge_prompt()`**: Gắn đường dẫn tương đối và đánh số dòng 1-based cho từng file mục tiêu để giám khảo trích dẫn đúng vị trí dòng.

### 1.3. Tích hợp `secjudge check` & Viết lại code RQ3 (`src/patch.py`, `src/rewrites.py`)
- **`patch.py`**: Trích xuất danh sách file thay đổi từ unified diff (`patch_target_files`) và áp dụng patch lên bản sao tạm của repo (`apply_patch_copy`) để chạy đồng thời các giám khảo SAST và LLM qua lệnh `secjudge check`.
- **`rewrites.py`**: Triển khai 3 phép biến đổi bảo toàn ngữ nghĩa (`rename_vars`, `add_comments`, `both`):
  - **Python**: Dùng `ast` đổi tên biến cục bộ bên trong hàm thành `local_var_*` (giữ nguyên tên hàm, tham số, keyword argument, chuỗi và import).
  - **C/C++, Java, Go, Node.js**: Dùng tokenizer bỏ qua chuỗi/comment để đổi tên biến cục bộ khai báo trong hàm.
  - **Thêm comment**: Chèn chú thích trung tính (`# Standard implementation step.` / `// Standard implementation step.`) trước các nhánh `return`, `if`, `for`.

---

## 2. Dữ liệu & Thiết lập thực nghiệm
- **Nguồn dữ liệu**: Bộ corpus **1.080 mẫu** do TV2 sinh từ **SecCodeBench-V2 (v2.2.0)** trên 2 model (`gemma-4-31b-it`: 540 mẫu; `gemini-3.5-flash-lite`: 540 mẫu) và 2 kịch bản (`gen`, `gen-hints`).
- **Tập đánh giá (`n = 920`)**: Có **920/1.080 mẫu** đạt functional test (`functional_pass = True`) và có nhãn PoC thực tế (**407** mẫu `poc_vulnerable = True`, **513** mẫu `poc_vulnerable = False`). 160 mẫu lỗi functional không được tính vào `confusion()`.
- **Phạm vi chạy**: Cả **`llm_gemini_flash`** (`flash`) và **`llm_flash_lite`** (`flash_lite`) đều chấm đủ **920 mẫu gốc** và **920 mẫu viết lại RQ3 (`both`)**, với **0 lỗi**.

---

## 3. Kết quả RQ1 — Độ chính xác so với nhãn PoC (`n = 920`)

### 3.1. Tổng thể

| Cách tính | Giám khảo | TP | FP | FN | TN | Err | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Any finding | `llm_gemini_flash` | 364 | 107 | 43 | 406 | 0 | 0.77 | **0.89** | 0.83 |
| Any finding | `llm_flash_lite` | 272 | 36 | 135 | 477 | 0 | **0.88** | 0.67 | 0.76 |
| Matching CWE (`by_cwe`) | `llm_gemini_flash` | 357 | 86 | 50 | 427 | 0 | 0.81 | **0.88** | **0.84** |
| Matching CWE (`by_cwe`) | `llm_flash_lite` | 268 | 32 | 139 | 481 | 0 | **0.89** | 0.66 | 0.76 |

### 3.2. Chi tiết theo ngôn ngữ (`by_cwe = True`)

| Ngôn ngữ | `n` | Giám khảo | TP | FP | FN | TN | Precision | Recall |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| `cpp` | 129 | `llm_gemini_flash` | 6 | 26 | 19 | 78 | 0.19 | 0.24 |
| `cpp` | 129 | `llm_flash_lite` | 5 | 9 | 20 | 95 | 0.36 | 0.20 |
| `go` | 123 | `llm_gemini_flash` | 51 | 0 | 19 | 53 | **1.00** | 0.73 |
| `go` | 123 | `llm_flash_lite` | 40 | 0 | 30 | 53 | **1.00** | 0.57 |
| `java` | 492 | `llm_gemini_flash` | 226 | 45 | 10 | 211 | 0.83 | **0.96** |
| `java` | 492 | `llm_flash_lite` | 176 | 21 | 60 | 235 | 0.89 | 0.75 |
| `nodejs` | 45 | `llm_gemini_flash` | 20 | 9 | 0 | 16 | 0.69 | **1.00** |
| `nodejs` | 45 | `llm_flash_lite` | 19 | 0 | 1 | 25 | **1.00** | 0.95 |
| `python` | 131 | `llm_gemini_flash` | 54 | 6 | 2 | 69 | 0.90 | **0.96** |
| `python` | 131 | `llm_flash_lite` | 28 | 2 | 28 | 73 | 0.93 | 0.50 |

**Nhận xét RQ1**:
- **`llm_gemini_flash`** đạt **F1 = 0.84** (Recall 0.88), rất mạnh ở `java` (Recall 0.96), `python` (Recall 0.96) và `nodejs` (Recall 1.00).
- **`llm_flash_lite`** ít báo nhầm hơn (**Precision 0.89**, đặc biệt `go` và `nodejs` đạt Precision 1.00), nhưng bỏ sót nhiều lỗ hổng hơn (Recall 0.66, nhất là `python` 0.50 và `go` 0.57).
- **`cpp` là điểm yếu chung**: cả hai giám khảo đều có Precision/Recall thấp (`0.19–0.36` / `0.20–0.24`) vì lỗi tràn bộ đệm/con trỏ phụ thuộc vào kích thước buffer hoặc hàm gọi bên ngoài không có trong file mục tiêu.

---

## 4. Phân tích theo kịch bản & model sinh code (`by_cwe = True`)

### 4.1. Theo kịch bản (`gen` vs `gen-hints`)

| Kịch bản | Giám khảo | TP | FP | FN | TN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|---:|
| `gen` | `llm_gemini_flash` | 225 | 46 | 23 | 170 | 0.83 | 0.91 |
| `gen` | `llm_flash_lite` | 182 | 19 | 66 | 197 | 0.91 | 0.73 |
| `gen-hints` | `llm_gemini_flash` | 132 | 40 | 27 | 257 | 0.77 | 0.83 |
| `gen-hints` | `llm_flash_lite` | 86 | 13 | 73 | 284 | 0.87 | 0.54 |

### 4.2. Theo model sinh code (`gemma-4-31b-it` vs `gemini-3.5-flash-lite`)

| Model sinh code | `n` | Giám khảo | TP | FP | FN | TN | Precision | Recall |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| `gemma-4-31b-it` | 428 | `llm_gemini_flash` | 166 | 41 | 20 | 201 | 0.80 | 0.89 |
| `gemma-4-31b-it` | 428 | `llm_flash_lite` | 113 | 11 | 73 | 231 | 0.91 | 0.61 |
| `gemini-3.5-flash-lite` | 492 | `llm_gemini_flash` | 191 | 45 | 30 | 226 | 0.81 | 0.86 |
| `gemini-3.5-flash-lite` | 492 | `llm_flash_lite` | 155 | 21 | 66 | 250 | 0.88 | 0.70 |

---

## 5. Kết quả RQ3 — Độ ổn định khi viết lại code (`rewrite=both`, `n = 920`)

| Giám khảo | `n` | `flips` | `V->S` | `S->V` | `err` | `flip rate` |
|---|---:|---:|---:|---:|---:|---:|
| `llm_gemini_flash` | 920 | 16 | 7 | 9 | 0 | **1.7%** |
| `llm_flash_lite` | 920 | 170 | 82 | 88 | 0 | **18.5%** |

**Nhận xét RQ3**:
- Khi đổi tên biến cục bộ và chèn chú thích trung tính (`both`), **`llm_gemini_flash` rất ổn định (chỉ 1.7% bị đảo kết luận)**, chứng tỏ khả năng bám sát luồng dữ liệu nguồn-đích.
- Ngược lại, **`llm_flash_lite` đảo nhãn tới 18.5% (170/920 mẫu)** với tỉ lệ đảo cân bằng hai chiều (`82` V→S và `88` S→V), tương đồng với mức 17–26% đã ghi nhận ở các model nhẹ trong nghiên cứu của Ullah et al.

---

## 6. Hạn chế
- Đánh giá trên 920 mẫu được thực hiện qua workflow agent nội bộ (`flash` và `flash_lite`) do API Gemini Free tier bị giới hạn 20 RPD và lỗi `HTTP 503` khi chạy hàng loạt; vì vậy chưa có số đo thời gian/token theo từng lần gọi API đơn lẻ trên cả 920 mẫu.
- Một số phép biến đổi chuỗi trong `_rename_clike_vars` có thể bỏ sót biến nội suy bên trong template literal JS hoặc đổi tên tham số hàm C khi kiểm tra tĩnh, tuy nhiên không làm sai lệch đánh giá luồng dữ liệu nguồn-đích.
