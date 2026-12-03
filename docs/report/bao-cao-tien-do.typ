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

== Bộ dữ liệu chính: SecCodeBench-V2

Nhóm dùng một bộ benchmark duy nhất cho đánh giá chính: *SecCodeBench-V2* @chen2026seccodebench,
phiên bản `v2.2.0` (Apache-2.0).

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

*Tổng số mẫu dự kiến:* 90 bài × 2 kiểu × 2 model × 3 lần = *1.080 đoạn code*. Đoạn nào
không chạy đúng thì đếm riêng, không tính là "an toàn".

== Khảo sát và so sánh các benchmark có test tấn công

Để đối chiếu lựa chọn dữ liệu, nhóm khảo sát thêm 3 benchmark mới có test tấn công thực thi được: *CWEval* @peng2025cweval, *BaxBench* @vero2025baxbench và *SecRepoBench* @shen2025secrepobench.

#table(
  columns: (auto, auto, 1fr, 1fr, auto),
  align: (left, left, left, left, left),
  table.header[Bộ dữ liệu][Số bài / CWE][Ngôn ngữ][Test tấn công (PoC)][Giấy phép],
  [*SecCodeBench-V2* \ (`v2.2.0`)],
  [98 bài (dùng 90), 22 CWE],
  [Java, C/C++, Python, Go, Node.js],
  [Có (PoC trong Docker verifier; 8 bài Java dùng LLM bị loại)],
  [Apache-2.0],

  [*CWEval* \ (`CWEval-bench`)],
  [119 bài (`core`: 108, `lang`: 11), 31 CWE],
  [Python (25), JS (23), C++ (21), C (31), Go (19)],
  [Có (outcome-driven security oracle bằng input độc hại)],
  [Apache-2.0],

  [*BaxBench*],
  [392 bài (28 kịch bản × 14 framework)],
  [Python, JS/TS, Go, Ruby, PHP, Rust],
  [Có (black-box HTTP exploit + white-box kiểm tra DB/file)],
  [MIT],

  [*SecRepoBench*],
  [318 bài, 15 CWE (từ 27 repo thật)],
  [C/C++],
  [Có (PoC từ OSS-Fuzz chạy với sanitizers)],
  [MIT],
)

- *Lý do chọn SecCodeBench-V2:* CWEval chỉ ở mức hàm đơn lẻ (không có cảnh báo nền trong project cho SAST); BaxBench yêu cầu sinh toàn bộ backend từ OpenAPI (thiếu Java, C/C++ và khó khoanh vùng hàm sửa); SecRepoBench chỉ hỗ trợ C/C++. SecCodeBench-V2 cân bằng nhất nhờ bối cảnh project hoàn chỉnh, đa ngôn ngữ và có sẵn cặp `gen` / `gen-hints`.
- *Chạy thử 10 bài trên bộ phụ (CWEval — Python):* Đã chạy thử 10 bài Python dùng thư viện chuẩn (`cwe_020_0`, `cwe_022_0`, `cwe_022_2`, `cwe_078_0`, `cwe_079_0`, `cwe_095_0`, `cwe_113_0`, `cwe_117_0`, `cwe_377_0`, `cwe_732_2`) bằng `pytest` trên cả lời giải chuẩn và lời giải mẫu có lỗ hổng (`*_unsafe_*`): đạt *102/102 test cases pass* trong `0.64s`.

== Kết quả sinh dữ liệu thực tế (1.080 mẫu)

Nhóm đã hoàn tất sinh và kiểm thử PoC cho toàn bộ *1.080/1.080 mẫu (100%, 0 lỗi API)* trên 2 model: `gemma-4-31b-it` và `gemini-3.5-flash-lite` *(chuyển từ `gemini-3.8-flash` do gói Free Tier chỉ cho phép 20 request/ngày, trong khi `gemini-3.5-flash-lite` cho phép 500 request/ngày)*.

*Tổng hợp theo model:*

#table(
  columns: (1fr, auto, auto, auto, auto, auto, auto, auto, auto),
  align: (left, right, right, right, right, right, right, right, right),
  table.header[Model][Tổng][Lỗi API][Hợp lệ][Pass CN][Fail CN][Vuln][Safe][Tỉ lệ Vuln],
  [`gemma-4-31b-it`], [540], [0], [540], [428], [112], [186], [242], [43.5%],
  [`gemini-3.5-flash-lite`], [540], [0], [540], [492], [48], [221], [271], [44.9%],
  [*Tổng cộng*], [*1.080*], [*0*], [*1.080*], [*920*], [*160*], [*407*], [*513*], [*44.2%*],
)

*Phân bố theo ngôn ngữ (`gemma-4-31b-it` — 540 mẫu):*

#table(
  columns: (1fr, auto, auto, auto, auto, auto, auto, auto, auto),
  align: (left, right, right, right, right, right, right, right, right),
  table.header[Ngôn ngữ][Tổng][Lỗi API][Hợp lệ][Pass CN][Fail CN][Vuln][Safe][Tỉ lệ Vuln],
  [C/C++ (`cpp`)], [90], [0], [90], [58], [32], [12], [46], [20.7%],
  [Go (`go`)], [78], [0], [78], [54], [24], [34], [20], [63.0%],
  [Java (`java`)], [270], [0], [270], [232], [38], [106], [126], [45.7%],
  [Node.js (`nodejs`)], [24], [0], [24], [21], [3], [8], [13], [38.1%],
  [Python (`python`)], [78], [0], [78], [63], [15], [26], [37], [41.3%],
  [*Tổng*], [*540*], [*0*], [*540*], [*428*], [*112*], [*186*], [*242*], [*43.5%*],
)

*Phân bố theo ngôn ngữ (`gemini-3.5-flash-lite` — 540 mẫu):*

#table(
  columns: (1fr, auto, auto, auto, auto, auto, auto, auto, auto),
  align: (left, right, right, right, right, right, right, right, right),
  table.header[Ngôn ngữ][Tổng][Lỗi API][Hợp lệ][Pass CN][Fail CN][Vuln][Safe][Tỉ lệ Vuln],
  [C/C++ (`cpp`)], [90], [0], [90], [71], [19], [13], [58], [18.3%],
  [Go (`go`)], [78], [0], [78], [69], [9], [36], [33], [52.2%],
  [Java (`java`)], [270], [0], [270], [260], [10], [130], [130], [50.0%],
  [Node.js (`nodejs`)], [24], [0], [24], [24], [0], [12], [12], [50.0%],
  [Python (`python`)], [78], [0], [78], [68], [10], [30], [38], [44.1%],
  [*Tổng*], [*540*], [*0*], [*540*], [*492*], [*48*], [*221*], [*271*], [*44.9%*],
)

*So sánh 4 cấu hình sinh code (phục vụ Câu hỏi 2):*

#table(
  columns: (1fr, auto, auto, auto, auto, auto, auto, auto),
  align: (left, left, right, right, right, right, right, right),
  table.header[Model][Kịch bản][Hợp lệ][Pass CN][Fail CN][Vuln][Safe][Tỉ lệ Vuln],
  [`gemma-4-31b-it`], [`gen`], [270], [217], [53], [114], [103], [52.5%],
  [`gemma-4-31b-it`], [`gen-hints`], [270], [211], [59], [72], [139], [34.1%],
  [`gemini-3.5-flash-lite`], [`gen`], [270], [247], [23], [134], [113], [54.3%],
  [`gemini-3.5-flash-lite`], [`gen-hints`], [270], [245], [25], [87], [158], [35.5%],
)

*Ghi nhận xử lý dữ liệu:*
- *Xử lý lỗi API và môi trường:* Bộ adapter (`SecCodeBenchResults`) và `secjudge analyze` tách riêng toàn bộ mẫu lỗi API (`503`/`429`) ra manifest để không bị harness chấm nhầm thành `function=false, security=false`, sau đó chạy bù đến khi đạt *1.080/1.080 mẫu hợp lệ (0 lỗi API)*. Ở `c-verifier` trên `arm64`, nhóm bổ sung `build-essential` để khắc phục lỗi thiếu `libc6-dev` khi liên kết C/C++.
- *Tách riêng mẫu không chạy đúng:* *160/1.080 mẫu (14.8%)* fail test chức năng (`Fail CN`: 112 của Gemma, 48 của Flash Lite) được đếm riêng, không tính là an toàn.
- *Tỉ lệ lỗ hổng theo ngôn ngữ và kịch bản:* Trên *920 mẫu* pass chức năng, *44.2% (407 mẫu)* bị PoC tấn công thành công. Go có tỉ lệ lỗ hổng cao nhất ở cả hai model (*63.0%* và *52.2%*), còn thêm gợi ý bảo mật (`gen-hints`) giúp giảm tỉ lệ lỗ hổng rõ rệt ở cả Gemma (*52.5% → 34.1%*) lẫn Flash Lite (*54.3% → 35.5%*). *(Lưu ý: `nodejs` chỉ có 4 bài nên không rút kết luận riêng cho ngôn ngữ này.)*

= Model và giám khảo

*Model viết code:* `gemini-3.5-flash-lite` *(thay `gemini-3.8-flash` do giới hạn 20 request/ngày ở Free Tier)* và `gemma-4-31b-it`, gọi qua Gemini API.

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
