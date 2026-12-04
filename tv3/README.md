# TV3 — Giám khảo LLM (Judging the Judges)

Thư mục này chứa toàn bộ sản phẩm bàn giao của **TV3 — LLM** với 2 giám khảo **`flash`** (`llm_gemini_flash`) và **`flash_lite`** (`llm_flash_lite`) trên corpus **920 mẫu đạt functional test** của TV2.

## Cấu trúc thư mục

| Thành phần | Mô tả | Đường dẫn |
|---|---|---|
| Prompt giám khảo | `SYSTEM_PROMPT`, format đánh số dòng, xử lý `<thought>` | [prompts/judge_prompt.md](prompts/judge_prompt.md) |
| Báo cáo TV3 | Kết quả RQ1 (`TP/FP/FN/TN`, Precision, Recall), RQ2, và RQ3 (`flip_rate`) | [report/tv3-llm-judge.md](report/tv3-llm-judge.md) |
| Kết quả `flash` | 920 mẫu gốc + 920 mẫu RQ3 (`rewrite=both`) | [results/tv3_tv2_flash.jsonl](results/tv3_tv2_flash.jsonl), [results/tv3_tv2_flash_rq3.jsonl](results/tv3_tv2_flash_rq3.jsonl) |
| Kết quả `flash_lite` | 920 mẫu gốc + 920 mẫu RQ3 (`rewrite=both`) | [results/tv3_tv2_flash_lite.jsonl](results/tv3_tv2_flash_lite.jsonl), [results/tv3_tv2_flash_lite_rq3.jsonl](results/tv3_tv2_flash_lite_rq3.jsonl) |
| Mã nguồn TV3 | Client + cache, LLM judge, prompt builder, `secjudge check` patch, RQ3 rewrites | [src/](src/) |
