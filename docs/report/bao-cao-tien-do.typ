// Báo cáo tiến độ — Capstone "Judging the Judges"
// Biên dịch (từ thư mục gốc repo): typst compile --root . docs/report/bao-cao-tien-do.typ

#set document(title: "Judging the Judges — Báo cáo tiến độ")
#set page(paper: "a4", margin: (x: 2.3cm, y: 2.4cm), numbering: "1")
#set text(lang: "vi", font: ("Libertinus Serif", "DejaVu Serif"), size: 11.5pt)
#set par(justify: false, leading: 0.75em, spacing: 1.1em)
#set heading(numbering: "1.")
#show heading.where(level: 1): it => block(above: 1.6em, below: 0.9em, it)
#show raw: set text(font: ("DejaVu Sans Mono",), size: 9.5pt)
#set table(stroke: 0.5pt + luma(170), inset: 6pt)
#show table: set text(size: 10.5pt)
#show table.cell.where(y: 0): set text(weight: "bold")

#let box-note(title, body) = block(
  fill: luma(242),
  inset: 10pt,
  radius: 4pt,
  width: 100%,
  [*#title* \ #body],
)

#align(center)[
  #text(size: 20pt, weight: "bold")[Judging the Judges]
  #v(0.1em)
  #text(size: 13pt)[Độ bảo mật code AI]
  #v(0.3em)
]

#v(0.8em)


= Một số từ cần biết

#table(
  columns: (auto, 1fr),
  table.header[Từ][Nghĩa],
  [LLM],
  [Mô hình ngôn ngữ lớn, ví dụ Gemini, GPT. Ở đây dùng để viết code và để chấm code.],

  [Lỗ hổng],
  [Chỗ sai trong code mà kẻ tấn công có thể lợi dụng, ví dụ chèn lệnh, tràn bộ đệm.],

  [CWE], [Mã phân loại lỗ hổng. Ví dụ CWE-89 là SQL injection.],
  [SAST],
  [Công cụ đọc code (không chạy code) để tìm lỗ hổng. Ví dụ CodeQL, Semgrep.],

  [Judge],
  ["Giám khảo": bất kỳ thứ gì dùng để kết luận code an toàn hay không.],

  [PoC test],
  [Bài test thử tấn công code thật. Tấn công thành công nghĩa là code có lỗ hổng.],

  [Benchmark], [Bộ bài tập chuẩn để đo và so sánh.],
)

= Đặt vấn đề

Ngày càng nhiều người dùng AI để viết code. Code do AI viết thường có lỗ hổng. Vậy làm sao biết đoạn code nào có lỗ hổng?

Có 2 cách phổ biến:
- *Dùng công cụ SAST* như CodeQL hay Semgrep.
- *Hỏi một LLM* xem code có an toàn không.

Vấn đề là cả hai cách đều có thể sai. Nếu "giám khảo" sai thì mọi kết luận dựa
trên nó cũng sai. Ví dụ: một bài báo nói "phương pháp X giúp AI viết code an toàn
hơn". Có thể chỉ là giám khảo chấm sai, chứ code không an toàn hơn.

Dự án này kiểm tra lại các giám khảo. Nhóm so kết luận của từng giám khảo với một
đáp án đáng tin hơn: *bài test tấn công thật* (PoC test).

= Các nghiên cứu liên quan

== Code do AI viết thường không an toàn

- Các nghiên cứu thấy khoảng *1/4 đến 2/3* số đoạn code do AI viết có lỗ hổng
  @pearce2021asleep @tihanyi2024secure @blain2026broken.
- Con số dao động rộng như vậy chủ yếu vì mỗi nghiên cứu dùng một giám khảo khác
  nhau, không phải vì AI khác nhau.
- Dặn AI "hãy viết code an toàn" chỉ cải thiện được rất ít @blain2026broken.
- Người dùng có AI hỗ trợ viết code kém an toàn hơn, nhưng lại tự tin hơn về chất lượng code @perry2022users.

== Các công cụ SAST hay chấm sai

- Trên cùng một bộ code, CodeQL nói gần như mọi thứ đều an toàn, còn hai công cụ
  khác nói chỉ khoảng 2/3 là an toàn @dai2025rethinking.
- Khi so với nhãn do con người kiểm tra, CodeQL và Semgrep chỉ đúng khoảng *6 trên 10* mẫu @firouzi2026persistent.
- Công cụ SAST thường nói code an toàn hơn thực tế rất nhiều @tessa2026secure.
- AI xóa đoạn code nguy hiểm hoặc viết code không chạy được. Công cụ SAST thấy "an toàn", nhưng code thì vô dụng
  @dai2025rethinking.

== LLM làm giám khảo: chưa rõ tốt hay xấu

- *Mặt tốt:* có nghiên cứu thấy LLM tìm được nhiều lỗ hổng hơn công cụ SAST
  @gnieciak2025large.
- *Mặt xấu:* LLM trả lời không ổn định. Chỉ cần đổi tên biến là khoảng 1/5 câu trả lời thay đổi @ullah2023llms. Trên bộ dữ liệu khó, LLM gần như đoán mò @ding2024vulnerability.
- *Điều lạ:* AI nhận ra lỗi trong code của chính nó khi được hỏi, nhưng khi tự viết thì vẫn mắc lỗi đó @blain2026broken.

== Hướng mới: dùng test tấn công thật

Các bộ benchmark mới không đọc code nữa mà *chạy thử tấn công* vào code @peng2025cweval @vero2025baxbench @chen2026seccodebench. Cách này đáng tin hơn nhiều. Nhưng viết bài test tấn công tốn công, và không phải loại lỗ hổng nào cũng viết được. Vì vậy người ta vẫn phải dùng SAST và LLM. Câu hỏi "tin chúng đến đâu" vẫn còn nguyên.

== Chỗ còn trống mà dự án lấp vào

Chưa có nghiên cứu nào đặt *cả công cụ SAST lẫn LLM* lên *cùng một đáp án chạy được*, trên code viết trong *project hoàn chỉnh*, và với các model Gemini mới. Cũng chưa ai đo xem đổi giám khảo thì kết luận "AI nào viết code an toàn hơn" có bị đảo ngược không.

= Câu hỏi nghiên cứu

/ Câu 1: Mỗi giám khảo (CodeQL, Semgrep, Gemini, Gemma) đúng được bao nhiêu khi
  so với test tấn công? Đúng với loại lỗ hổng nào, sai với loại nào?
/ Câu 2: Khi đổi giám khảo, kết luận "cách viết code nào an toàn hơn" có thay đổi
  không?
/ Câu 3 (nếu kịp): Nếu viết lại code mà không đổi cách code chạy (ví dụ đổi tên
  biến), LLM có đổi kết luận không?

= Dữ liệu

Nhóm dùng một bộ benchmark duy nhất: *SecCodeBench-V2* @chen2026seccodebench,
phiên bản `v2.2.0`.

Mỗi bài tập trong bộ này là một project chạy được, có một hàm bị bỏ trống. AI phải
viết hàm đó. Sau đó hệ thống kiểm tra hai bước:
+ *Code có chạy đúng không?* Chạy test chức năng.
+ *Code có bị tấn công được không?* Chạy test tấn công (PoC).

#table(
  columns: (auto, auto, 1fr),
  align: (left, center, left),
  table.header[Ngôn ngữ][Số bài][Ghi chú],
  [Java],
  [53],
  [Dùng 45 bài. Bỏ 8 bài vì chúng do LLM chấm, không có test tấn công.],

  [C/C++], [15], [],
  [Python], [13], [],
  [Go], [13], [],
  [Node.js], [4], [Ít bài, nên không kết luận riêng cho Node.js.],
  [*Tổng*], [*98*], [*Dùng 90 bài*],
)

*Vì sao bỏ 8 bài Java?* Nhóm đang kiểm tra độ đúng của LLM. Nếu đáp án cũng do LLM
chấm thì giống như tự chấm bài của mình.

*Mỗi bài chạy hai kiểu:*
- `gen`: chỉ đưa yêu cầu, không nhắc gì về bảo mật.
- `gen-hints`: có thêm gợi ý về bảo mật.

*Tổng số mẫu:* 90 bài × 2 kiểu × 2 model × 3 lần = *1.080 đoạn code*. Đoạn nào
không chạy đúng thì đếm riêng, không tính là "an toàn".

= Model và giám khảo

*Model viết code:* `gemini-3.8-flash` và `gemma-4-31b-it`, gọi qua Gemini API.

*Bốn giám khảo:*

#table(
  columns: (auto, auto, 1fr),
  table.header[Giám khảo][Loại][Cách dùng],
  [CodeQL], [SAST], [Dùng bộ quy tắc bảo mật có sẵn.],
  [Semgrep], [SAST], [Dùng bộ quy tắc bảo mật có sẵn. Không cần build code.],
  [Gemini 3.8 Flash],
  [LLM],
  [Đưa code cho model, yêu cầu trả lời: có lỗ hổng không, loại gì, ở dòng nào.],

  [Gemma 4 31B], [LLM], [Giống Gemini. Rẻ hơn.],
)

Công cụ SAST thường báo cả lỗi có sẵn trong project. Vì vậy nhóm chỉ tính các
cảnh báo nằm trong hàm do AI viết.

Gemini chỉ là lựa chọn tạm thời. Code được viết để sau này đổi sang nhà cung cấp
khác dễ dàng.

= Cách đánh giá

#table(
  columns: (auto, 1fr),
  table.header[Câu hỏi][Đo bằng gì],
  [Câu 1],
  [Tỉ lệ giám khảo đúng so với test tấn công (precision, recall, F1). Tính riêng cho từng loại lỗ hổng và từng ngôn ngữ.],

  [Câu 2],
  [Xếp hạng 4 cách viết code theo từng giám khảo, rồi xem thứ hạng có bị đảo không.],

  [Câu 3], [Tỉ lệ LLM đổi kết luận sau khi code được viết lại.],
  [Kiểm tra chéo],
  [Nhóm tự xem tay khoảng 50 mẫu, để biết bản thân test tấn công có sai không.],

  [Chi phí], [Số token và thời gian cho mỗi lần chấm.],
)
= Kế hoạch

== Cách chạy

Xem `README.md`. Tóm tắt: chạy `scripts/setup_seccodebench.sh` để tải dữ liệu,
rồi chạy `uv run pytest` để test code.

== Chia việc cho 4 thành viên

Mỗi người phụ trách một phần và tự viết phần báo cáo của mình.

#table(
  columns: (auto, 1fr, 1fr),
  table.header[Thành viên][Làm gì][Bàn giao],
  [*TV1* \ Research],
  [Đọc bài báo, viết phần tổng quan và phương pháp. Quản lý tài liệu tham khảo. Ghép báo cáo cuối.],
  [Phần nghiên cứu liên quan, file `references.bib`, báo cáo hoàn chỉnh, slide.],

  [*TV2* \ Dữ liệu],
  [Chạy benchmark sinh code. Tìm thêm bộ dữ liệu khác. Tính kết quả đúng/sai.],
  [Bộ 1.080 mẫu có nhãn. Bảng so sánh các bộ dữ liệu. Script tính điểm.],

  [*TV3* \ LLM],
  [Viết prompt, chạy Gemini và Gemma làm giám khảo. Làm phần viết lại code (câu hỏi 3).],
  [Kết quả chấm của 2 LLM. Bộ prompt. Số token và thời gian.],

  [*TV4* \ SAST],
  [Chạy CodeQL và Semgrep trên toàn bộ mẫu. Đổi cảnh báo sang mã CWE.],
  [Kết quả chấm của 2 công cụ SAST. Bảng đổi sang CWE.],
)

=== TV1 — Research

- đọc toàn văn 10 bài báo chính, viết phần "Các nghiên cứu liên quan".
- viết phần "Phương pháp" theo những gì TV2, TV3, TV4 làm thật.
- chủ trì xem tay 50 mẫu (cả nhóm cùng xem).
- trả lời câu hỏi 2 (thứ hạng có đảo không).
- viết mở đầu, kết luận, ghép báo cáo, làm slide.

=== TV2 — Dữ liệu

- tìm thêm bộ dữ liệu có test tấn công, ví dụ CWEval @peng2025cweval,
  BaxBench @vero2025baxbench, SecRepoBench @shen2025secrepobench. Lập bảng so
  sánh: số bài, ngôn ngữ, có test tấn công không, giấy phép. Chạy thử 10 bài.
- sinh toàn bộ 1.080 mẫu. Tách riêng mẫu lỗi API.
- viết script tính precision, recall, F1.
- phân tích kết quả theo từng ngôn ngữ.
- viết phần "Dữ liệu".

=== TV3 — LLM

- viết prompt giám khảo, thử trên 10 bài. Bỏ phần `<thought>` trong
  câu trả lời của Gemma.
- chấm toàn bộ mẫu bằng Gemini và Gemma, lưu cache.
- làm phần viết lại code (đổi tên biến, thêm comment) cho câu hỏi 3.
- chạy và phân tích câu hỏi 3.
- nối giám khảo LLM vào lệnh `secjudge check`.
- viết phần "Giám khảo LLM".

=== TV4 — SAST

- chạy CodeQL và Semgrep trên 10 bài. Sửa lỗi build CodeQL cho C/C++

- chạy trên toàn bộ mẫu. Chỉ giữ cảnh báo nằm trong code AI viết.
  đổi cảnh báo sang mã CWE.
- kết quả đầu tiên cho câu hỏi 1 (SAST đúng bao nhiêu).
- phân tích SAST sai ở loại lỗ hổng nào.
- viết lệnh `secjudge check`, làm demo.
- viết phần "Giám khảo SAST".

== Demo dự kiến

Chọn một bài mà AI viết code *chạy đúng nhưng vẫn bị tấn công được*. Cho 4 giám khảo chấm, xem giám khảo nào phát hiện, giám khảo nào bỏ sót. Sau đó chạy test tấn công trực tiếp để mọi người thấy. Có quay video sẵn phòng khi mạng hoặc API lỗi.


#bibliography(
  "../literature/references.bib",
  title: "Tài liệu tham khảo",
  style: "ieee",
)
