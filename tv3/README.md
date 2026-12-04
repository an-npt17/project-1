# TV3 — Giám khảo LLM (Judging the Judges)

Thư mục này chứa toàn bộ sản phẩm bàn giao của **Thành viên 3 (TV3 — LLM)** trong dự án *Judging the Judges*, đánh giá khả năng chấm bảo mật của 2 giám khảo LLM (**`llm_gemini_flash`** và **`llm_flash_lite`**) trên bộ corpus **1.080 mẫu** do TV2 sinh từ **SecCodeBench-V2 (v2.2.0)**.

## 1. Đối chiếu các đầu việc TV3

| # | Đầu việc | Tệp tương ứng trong `tv3/` |
|---|---|---|
| 1 | Thiết kế prompt giám khảo & lọc `<thought>` | [prompts/judge_prompt.md](prompts/judge_prompt.md), [src/prompts.py](src/prompts.py), [src/llm.py](src/llm.py) |
| 2 | Cài đặt client LLM, lưu cache theo prompt hash & chấm bộ mẫu | [src/gemini.py](src/gemini.py), [results/tv3_tv2_flash.jsonl](results/tv3_tv2_flash.jsonl), [results/tv3_tv2_flash_lite.jsonl](results/tv3_tv2_flash_lite.jsonl) |
| 3 | Viết lại code giữ nguyên ngữ nghĩa (RQ3: đổi tên biến, thêm comment) | [src/rewrites.py](src/rewrites.py) |
| 4 | Chạy và phân tích Câu hỏi 3 (`flip_rate`) | [results/tv3_tv2_flash_rq3.jsonl](results/tv3_tv2_flash_rq3.jsonl), [results/tv3_tv2_flash_lite_rq3.jsonl](results/tv3_tv2_flash_lite_rq3.jsonl) |
| 5 | Tích hợp giám khảo LLM vào lệnh `secjudge check` | [src/patch.py](src/patch.py), [src/llm.py](src/llm.py) |
| 6 | Viết báo cáo “Giám khảo LLM” | [report/tv3-llm-judge.md](report/tv3-llm-judge.md) |

## 2. Cấu trúc thư mục

```text
tv3/
├── README.md
├── prompts/
│   └── judge_prompt.md             # System prompt, format đánh số dòng, xử lý <thought>
├── report/
│   └── tv3-llm-judge.md            # Báo cáo đầy đủ kết quả RQ1, RQ2, RQ3
├── results/
│   ├── tv3_tv2_flash.jsonl         # 920 mẫu đạt functional test - llm_gemini_flash
│   ├── tv3_tv2_flash_rq3.jsonl     # 920 mẫu sau viết lại (both) - llm_gemini_flash
│   ├── tv3_tv2_flash_lite.jsonl    # 920 mẫu đạt functional test - llm_flash_lite
│   └── tv3_tv2_flash_lite_rq3.jsonl# 920 mẫu sau viết lại (both) - llm_flash_lite
└── src/
    ├── gemini.py                   # OpenAICompatClient + cache SHA-256 + retry/backoff
    ├── llm.py                      # LLMJudge, GeminiFlashJudge, FlashLiteJudge, strip_thought
    ├── prompts.py                  # SYSTEM_PROMPT & build_judge_prompt
    ├── patch.py                    # Tách target files & áp unified diff cho `secjudge check`
    └── rewrites.py                 # Viết lại code (rename_vars, add_comments, both) & flip_rate
```

## 3. Tóm tắt kết quả chính (`n = 920` mẫu đạt functional test)

| Giám khảo | Precision (any / CWE) | Recall (any / CWE) | F1 (CWE) | RQ3 Flip Rate (`both`) |
|---|---:|---:|---:|---:|
| **`llm_gemini_flash`** | 0.77 / **0.81** | 0.89 / **0.88** | **0.84** | **1.7%** (16/920) |
| **`llm_flash_lite`** | 0.88 / **0.89** | 0.67 / **0.66** | **0.76** | **18.5%** (170/920) |

Xem phân tích chi tiết theo từng ngôn ngữ, kịch bản và model sinh code tại [report/tv3-llm-judge.md](report/tv3-llm-judge.md).
