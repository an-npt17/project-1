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
  fill: luma(242), inset: 10pt, radius: 4pt, width: 100%,
  [*#title* \ #body],
)

#align(center)[
  #text(size: 20pt, weight: "bold")[Judging the Judges]
  #v(0.1em)
  #text(size: 13pt)[Có nên tin các công cụ kiểm tra bảo mật cho code do AI viết?]
  #v(0.3em)
  #text(size: 10pt, fill: luma(80))[Báo cáo tiến độ capstone — 26/11/2026]
]

#v(0.8em)

#box-note("Tóm tắt trong 5 câu")[
  + Code do AI viết thường có lỗ hổng bảo mật.
  + Để biết code có lỗ hổng hay không, người ta dùng công cụ quét code hoặc hỏi
    một AI khác. Nhưng các cách này hay cho kết quả sai.
  + Nhóm sẽ đo xem bốn cách kiểm tra (CodeQL, Semgrep, Gemini, Gemma) đúng được
    bao nhiêu, bằng cách so với *bài test tấn công thật*.
  + Nhóm cũng làm công cụ `secjudge`, cho người dùng biết nên tin mỗi kết quả kiểm
    tra đến đâu.
  + Tuần 1 đã dựng xong hệ thống và chạy thử thành công. Vướng mắc lớn nhất là
    gói Gemini miễn phí chỉ cho 20 lần gọi mỗi ngày.
]

= Một số từ cần biết

#table(
  columns: (auto, 1fr),
  table.header[Từ][Nghĩa],
  [LLM], [Mô hình ngôn ngữ lớn, ví dụ Gemini, GPT. Ở đây dùng để viết code và để chấm code.],
  [Lỗ hổng], [Chỗ sai trong code mà kẻ tấn công có thể lợi dụng, ví dụ chèn lệnh, tràn bộ đệm.],
  [CWE], [Mã phân loại lỗ hổng. Ví dụ CWE-89 là SQL injection.],
  [SAST], [Công cụ đọc code (không chạy code) để tìm lỗ hổng. Ví dụ CodeQL, Semgrep.],
  [Judge], ["Giám khảo": bất kỳ thứ gì dùng để kết luận code an toàn hay không.],
  [PoC test], [Bài test thử tấn công code thật. Tấn công thành công nghĩa là code có lỗ hổng.],
  [Benchmark], [Bộ bài tập chuẩn để đo và so sánh.],
)

= Vấn đề

Ngày càng nhiều người dùng AI để viết code. Code này thường có lỗ hổng. Vậy làm
sao biết đoạn code nào có lỗ hổng?

Hiện có hai cách phổ biến:
- *Dùng công cụ SAST* như CodeQL hay Semgrep.
- *Hỏi một LLM* xem code có an toàn không.

Vấn đề là cả hai cách đều có thể sai. Nếu "giám khảo" sai thì mọi kết luận dựa
trên nó cũng sai. Ví dụ: một bài báo nói "phương pháp X giúp AI viết code an toàn
hơn". Có thể chỉ là giám khảo chấm sai, chứ code không an toàn hơn.

Dự án này kiểm tra lại các giám khảo. Nhóm so kết luận của từng giám khảo với một
đáp án đáng tin hơn: *bài test tấn công thật* (PoC test).

= Các nghiên cứu trước đã tìm ra gì

Nhóm đã tổng hợp 55 bài báo. Ba bài đã đọc kỹ toàn văn, các bài còn lại hiện mới
đọc phần tóm tắt.

== Code do AI viết thường không an toàn

- Các nghiên cứu thấy khoảng *1/4 đến 2/3* số đoạn code do AI viết có lỗ hổng
  @pearce2021asleep @tihanyi2024secure @blain2026broken.
- Con số dao động rộng như vậy chủ yếu vì mỗi nghiên cứu dùng một giám khảo khác
  nhau, không phải vì AI khác nhau.
- Dặn AI "hãy viết code an toàn" chỉ giúp được rất ít @blain2026broken.
- Người dùng có AI hỗ trợ viết code kém an toàn hơn, nhưng lại tự tin hơn
  @perry2022users.

== Các công cụ SAST hay chấm sai

- Trên cùng một bộ code, CodeQL nói gần như mọi thứ đều an toàn, còn hai công cụ
  khác nói chỉ khoảng 2/3 là an toàn @dai2025rethinking.
- Khi so với nhãn do con người kiểm tra, CodeQL và Semgrep chỉ đúng khoảng
  *6 trên 10* mẫu @firouzi2026persistent.
- Công cụ SAST thường nói code an toàn hơn thực tế rất nhiều @tessa2026secure.
- Có một "mẹo" làm công cụ bị lừa: AI xóa đoạn code nguy hiểm hoặc viết code
  không chạy được. Công cụ thấy "an toàn", nhưng code thì vô dụng
  @dai2025rethinking.

== LLM làm giám khảo: chưa rõ tốt hay xấu

- *Mặt tốt:* có nghiên cứu thấy LLM tìm được nhiều lỗ hổng hơn công cụ SAST
  @gnieciak2025large.
- *Mặt xấu:* LLM trả lời không ổn định. Chỉ cần đổi tên biến là khoảng 1/5 câu trả
  lời thay đổi @ullah2023llms. Trên bộ dữ liệu khó, LLM gần như đoán mò
  @ding2024vulnerability.
- *Điều lạ:* AI nhận ra lỗi trong code của chính nó khi được hỏi, nhưng khi tự viết
  thì vẫn mắc lỗi đó @blain2026broken.

== Hướng mới: dùng test tấn công thật

Các bộ benchmark mới không đọc code nữa mà *chạy thử tấn công* vào code
@peng2025cweval @vero2025baxbench @chen2026seccodebench. Cách này đáng tin hơn
nhiều. Nhưng viết bài test tấn công tốn công, và không phải loại lỗ hổng nào cũng
viết được. Vì vậy người ta vẫn phải dùng SAST và LLM. Câu hỏi "tin chúng đến đâu"
vẫn còn nguyên.

== Chỗ còn trống mà dự án lấp vào

Chưa có nghiên cứu nào đặt *cả công cụ SAST lẫn LLM* lên *cùng một đáp án chạy
được*, trên code viết trong *project hoàn chỉnh*, và với các model Gemini mới.
Cũng chưa ai đo xem đổi giám khảo thì kết luận "AI nào viết code an toàn hơn" có bị
đảo ngược không.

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
  [Java], [53], [Dùng 45 bài. Bỏ 8 bài vì chúng do LLM chấm, không có test tấn công.],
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
  [Gemini 3.8 Flash], [LLM], [Đưa code cho model, yêu cầu trả lời: có lỗ hổng không, loại gì, ở dòng nào.],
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
  [Câu 1], [Tỉ lệ giám khảo đúng so với test tấn công (precision, recall, F1). Tính riêng cho từng loại lỗ hổng và từng ngôn ngữ.],
  [Câu 2], [Xếp hạng 4 cách viết code theo từng giám khảo, rồi xem thứ hạng có bị đảo không.],
  [Câu 3], [Tỉ lệ LLM đổi kết luận sau khi code được viết lại.],
  [Kiểm tra chéo], [Nhóm tự xem tay khoảng 50 mẫu, để biết bản thân test tấn công có sai không.],
  [Chi phí], [Số token và thời gian cho mỗi lần chấm.],
)

= Tuần 1 đã làm được gì

== Đã xong

- Dựng xong môi trường lập trình, kiểm thử tự động và khung công cụ `secjudge`.
- Tải bộ benchmark, kiểm tra đúng 90 bài dùng được.
- Chạy được 5 "máy chấm" (mỗi ngôn ngữ một máy) bằng Docker.
- Xác nhận cả hai model Gemini và Gemma gọi được.
- *Chạy thử toàn bộ quy trình* trên 5 bài (mỗi ngôn ngữ một bài):

#table(
  columns: (auto, auto, auto, auto),
  align: (left, left, center, center),
  table.header[Bài][Ngôn ngữ][Không gợi ý][Có gợi ý],
  [BufferOverflowScanf], [C/C++], [có lỗ hổng], [an toàn],
  [DynamicCodeExecutionOtto], [Go], [có lỗ hổng], [có lỗ hổng],
  [CommandInjectionProcessBuilder], [Java], [_lỗi quota_], [an toàn],
  [CommandInjectionChildprocess], [Node.js], [có lỗ hổng], [an toàn],
  [SSTIFlaskRenderTemplateString], [Python], [_lỗi quota_], [an toàn],
)

8/10 mẫu chạy thành công, và cả 8 đều chạy đúng chức năng. 2 mẫu lỗi do hết quota.
Đây chỉ là chạy thử để kiểm tra hệ thống. Mỗi ô chỉ có 1 mẫu nên *chưa phải kết
quả nghiên cứu*.

== Vấn đề gặp phải và cách xử lý

#table(
  columns: (auto, 1fr, 1fr),
  table.header[Vấn đề][Chuyện gì xảy ra][Đã xử lý],
  [Máy chấm không build được], [Hệ điều hành Debian 11 trong máy chấm đã hết hạn hỗ trợ. Nguồn tải gói phần mềm bị dời đi.], [Sửa để tải từ kho lưu trữ cũ. Phiên bản phần mềm giữ nguyên.],
  [Lộ API key], [Hệ thống chấm in nguyên API key ra log.], [Đã sửa để che key. Cần tạo key mới.],
  [Hệ thống chấm bị crash], [Thư viện cài về là bản quá mới, thiếu một thư viện phụ.], [Cố định phiên bản thư viện theo ngày bộ benchmark được phát hành.],
  [Lỗi API bị tính là "code hỏng"], [Khi gọi API thất bại, hệ thống vẫn chấm 0 điểm, nhìn giống code sai thật.], [Công cụ của nhóm sẽ tách riêng các mẫu này.],
  [Hết quota], [Gói Gemini miễn phí chỉ cho 20 lần gọi mỗi ngày cho mỗi model.], [*Chưa xử lý.* Cần nhóm quyết định.],
)

*Một điểm cần biết:* khi code không chạy đúng, hệ thống cho AI sửa lại tối đa 3
lần. Nghĩa là một số mẫu là code đã được sửa, không phải lần viết đầu tiên.

= Kế hoạch

== Chia việc cho 4 thành viên (kế hoạch 15 tuần)

Mỗi người phụ trách một phần chính, và tự viết phần báo cáo của mình. Việc được
xếp để giai đoạn nào ai cũng có việc, không ai phải ngồi chờ người khác.

#table(
  columns: (auto, 1fr, 1fr),
  table.header[Thành viên][Phụ trách][Sản phẩm bàn giao],
  [*TV1* \ Dữ liệu], [Chạy benchmark, sinh code bằng Gemini/Gemma, đọc kết quả test chức năng và test tấn công.], [Bộ 1.080 mẫu đã có nhãn đúng/sai. Script chạy lại được.],
  [*TV2* \ SAST], [Chạy CodeQL và Semgrep. Lọc cảnh báo chỉ trong code do AI viết. Đổi cảnh báo sang mã CWE.], [Kết quả chấm của 2 công cụ SAST. Bảng đổi cảnh báo sang CWE.],
  [*TV3* \ LLM], [Viết prompt cho giám khảo LLM, gọi Gemini/Gemma, lưu cache, đọc câu trả lời. Làm phần viết lại code cho câu hỏi 3.], [Kết quả chấm của 2 giám khảo LLM. Bộ prompt.],
  [*TV4* \ Phân tích], [Tính độ đúng, vẽ biểu đồ, so thứ hạng. Làm giao diện web và demo. Ghép báo cáo cuối.], [Bảng kết quả, biểu đồ, demo, slide, bản báo cáo hoàn chỉnh.],
)

*Ai làm gì trong từng giai đoạn:*

#table(
  columns: (auto, 1fr, 1fr, 1fr, 1fr),
  table.header[Tuần][TV1 — Dữ liệu][TV2 — SAST][TV3 — LLM][TV4 — Phân tích],
  [1], [Dựng benchmark, chạy thử _(xong)_], [Cài CodeQL, Semgrep _(xong)_], [Thử gọi Gemini, Gemma _(xong)_], [Dựng khung code, CI _(xong)_],
  [2–3], [Chạy thử 10 bài, đo chi phí], [Chạy SAST trên 10 bài, sửa lỗi build], [Viết prompt giám khảo, thử trên 10 bài], [Đọc toàn văn các bài báo chính, viết phần tổng quan],
  [4–6], [Sinh toàn bộ 1.080 mẫu], [Chạy SAST trên toàn bộ, làm bảng đổi sang CWE], [Chấm toàn bộ bằng 2 LLM, lưu cache], [Viết code tính độ đúng, thử trên dữ liệu chạy thử],
  [7–8], [Cùng xem tay 25 mẫu], [Cùng xem tay 25 mẫu], [Làm phần viết lại code (câu hỏi 3)], [Kết quả đầu tiên cho câu hỏi 1],
  [9], table.cell(colspan: 4)[*Giữa kỳ:* cả nhóm trình bày kết quả câu hỏi 1],
  [10–11], [Hỗ trợ TV4 phân tích theo ngôn ngữ], [Phân tích lỗi SAST theo từng CWE], [Chạy và phân tích câu hỏi 3], [Trả lời câu hỏi 2 (thứ hạng có đảo không)],
  [12–13], [Chuẩn bị bài demo, quay video dự phòng], [Viết lệnh `secjudge check`], [Nối giám khảo LLM vào `secjudge check`], [Làm giao diện web, biểu đồ],
  [14–15], [Viết phần Dữ liệu], [Viết phần SAST], [Viết phần LLM], [Viết mở đầu, kết luận, ghép báo cáo, làm slide],
)

*Việc chung cả nhóm:* họp ngắn mỗi tuần; review code của nhau trước khi gộp vào
nhánh chính; mỗi người trình bày phần của mình khi thuyết trình.

== Demo dự kiến

Chọn một bài mà AI viết code *chạy đúng nhưng vẫn bị tấn công được*. Cho 4 giám
khảo chấm, xem giám khảo nào phát hiện, giám khảo nào bỏ sót. Sau đó chạy test tấn
công trực tiếp để mọi người thấy. Có quay video sẵn phòng khi mạng hoặc API lỗi.

== Rủi ro

- *Hết quota Gemini.* Đây là rủi ro lớn nhất và đã xảy ra. Cần khoảng 3.000 lần gọi
  API. Với 20 lần mỗi ngày thì mất hơn 150 ngày.
- *Gemini chậm.* Mỗi lần gọi mất 40–55 giây, đôi khi báo quá tải.
- *Dữ liệu lệch.* Java chiếm một nửa số bài, Node.js chỉ có 4 bài.
- *Test tấn công cũng có thể sai.* Nhóm sẽ xem tay một số mẫu để ước lượng.

= Cần nhóm quyết định

+ *Quota Gemini* (chặn việc chạy thử ở tuần 2–3). Có ba lựa chọn:
  - Trả phí cho Gemini API. _Đề xuất_, vì ít phải sửa nhất.
  - Giảm số bài.
  - Dùng model chạy trên máy để viết code, chỉ dùng Gemini để chấm.
+ *Tạo API key mới* thay cho key đã bị lộ.
+ *Việc AI tự sửa code:* giữ lại và ghi số lần sửa của từng mẫu (_đề xuất_), hay
  tắt đi để chỉ chấm lần viết đầu tiên?
+ *Thời hạn capstone:* "1 tuần nữa" nghĩa là hạn nộp, hay là lúc biết thời lượng?
+ *Kho GitHub chung* cho cả nhóm.

#bibliography("../literature/references.bib", title: "Tài liệu tham khảo", style: "ieee")
