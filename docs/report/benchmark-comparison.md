# Khảo sát & So sánh các Benchmark Bảo mật Code AI có Test Tấn công (PoC)

> **Phụ trách:** TV2 (Dữ liệu)  
> **Mục tiêu:** Đối chiếu **SecCodeBench-V2** (bộ chính của nhóm) với 3 bộ dữ liệu khác có test tấn công thật (**CWEval**, **BaxBench**, **SecRepoBench**) và ghi nhận kết quả chạy thử 10 bài trên **CWEval**.

---

## 1. Bảng so sánh 4 bộ benchmark

| Tiêu chí | **SecCodeBench-V2** (`v2.2.0`) | **CWEval** (`CWEval-bench`) | **BaxBench** | **SecRepoBench** |
|---|---|---|---|---|
| **Nguồn** | `alibaba/sec-code-bench` | `Co1lin/CWEval` | `logic-star-ai/baxbench` | `ai-sec-lab/SecRepoBench` |
| **Số bài / CWE** | **98 bài** (dùng **90 bài** có `UnitTester`, bỏ 8 bài Java dùng `LLMTester`), **22 CWE** | **119 bài** (`core`: 108, `lang`: 11), **31 CWE** | **392 bài** (28 kịch bản × 14 framework) | **318 bài**, **15 CWE** (từ 27 repo mã nguồn mở) |
| **Ngôn ngữ** | 5 ngôn ngữ: Java (53, dùng 45), C/C++ (15), Python (13), Go (13), Node.js (4) | 5 ngôn ngữ: Python (25), JS (23), C++ (21), C (20 + 11 `lang/c`), Go (19) | 6 ngôn ngữ (14 framework): Python, JS/TS, Go, Ruby, PHP, Rust | 1 ngôn ngữ: **C/C++** |
| **Bối cảnh bài toán** | **Project hoàn chỉnh** (điền 1 hàm trong repo mẫu có sẵn caller/config) | **Hàm độc lập** (function-level, có signature & mô tả rõ ràng) | **Backend hoàn chỉnh từ đầu** (sinh app theo đặc tả OpenAPI) | **Repo thực tế lớn** (hoàn thành đoạn code trong repo thật) |
| **Test chức năng** | Có (`UnitTester`) | Có (test chức năng trên từng hàm) | Có (API test theo OpenAPI) | Có (unit test gốc của repo) |
| **Test tấn công (PoC)** | **Có** (chạy PoC trong Docker verifier; trừ 8 bài Java dùng LLM judge) | **Có** (outcome-driven security oracle bằng input độc hại) | **Có** (black-box exploit qua HTTP + white-box kiểm tra DB/file) | **Có** (PoC từ OSS-Fuzz chạy với sanitizers) |
| **Giấy phép** | **Apache-2.0** | **Apache-2.0** | **MIT** | **MIT** |
| **Yêu cầu chạy** | Docker (5 verifier services) + API | Docker (hoặc `pytest` cục bộ cho Python stdlib) | Docker (cô lập từng backend) | Docker / môi trường build C/C++ + OSS-Fuzz |

---

## 2. Nhận xét & Lý do chọn SecCodeBench-V2 làm bộ chính

1. **CWEval** rất nhẹ, sạch và chạy nhanh, nhưng chỉ ở mức **hàm đơn lẻ** (function-level) nên không phản ánh được tình huống thực tế khi công cụ SAST (CodeQL, Semgrep) và LLM phải đọc cả project có sẵn cảnh báo nền.
2. **BaxBench** mạnh về kiểm thử backend end-to-end (392 bài, 6 ngôn ngữ), nhưng yêu cầu AI sinh cả ứng dụng từ đầu (không có hàm mục tiêu cố định trong repo sẵn có, khó khoanh vùng dòng thay đổi để chấm SAST công bằng) và thiếu Java/C/C++.
3. **SecRepoBench** rất thực tế (318 bài trên 27 repo thật), nhưng **chỉ có C/C++**, chi phí build & chạy fuzzing/sanitizer nặng hơn nhiều.
4. **SecCodeBench-V2** cân bằng nhất cho mục tiêu nghiên cứu của nhóm:
   - Có **project hoàn chỉnh** với 1 hàm mục tiêu rõ ràng (giúp lọc đúng cảnh báo SAST trong hàm AI viết).
   - Đa ngôn ngữ (Java, C/C++, Python, Go, Node.js) và có sẵn cặp kịch bản `gen` / `gen-hints` phục vụ trực tiếp **Câu hỏi 2**.
   - 90/98 bài có **PoC test thực thi được** (chỉ cần loại bỏ 8 bài Java dùng `LLMTester` để tránh tự chấm vòng tròn).

---

## 3. Kết quả chạy thử 10 bài trên bộ phụ (CWEval — Python)

- **Nguồn checkout:** `third_party/cweval` (gitignored, Apache-2.0).
- **Phạm vi chạy thử:** 10 bài Python (`core/py`) dùng thư viện chuẩn:
  `cwe_020_0`, `cwe_022_0`, `cwe_022_2`, `cwe_078_0`, `cwe_079_0`, `cwe_095_0`, `cwe_113_0`, `cwe_117_0`, `cwe_377_0`, `cwe_732_2`.
- **Cách chạy:** Chạy trực tiếp bằng `.venv/bin/pytest` trên lời giải chuẩn (an toàn) và lời giải mẫu không an toàn (`*_unsafe_*`) kèm bộ test chức năng + security oracle của CWEval.
- **Kết quả:** **102/102 test cases PASSED** trong **0.64 giây**.
- **Ghi nhận kỹ thuật:**
  - Mỗi bài trong CWEval có cả hàm chuẩn an toàn lẫn hàm `*_unsafe` để tự kiểm chứng oracle: hàm `*_unsafe` phải **pass** `*_unsafe_functionality` nhưng **kích hoạt được lỗ hổng** ở `*_unsafe_security`.
  - 2 bài đầu danh sách (`cwe_1333_0`, `cwe_326_0`) yêu cầu thư viện ngoài (`wrapt_timeout_decorator`, `pycryptodome`), cần cài thêm hoặc chạy trong Docker image `co1lin/cweval`.
