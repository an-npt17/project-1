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

#box-note("Tóm tắt (cập nhật 04/12/2026)")[
  + Dự án kiểm tra xem các "giám khảo" bảo mật (CodeQL, Semgrep, Gemini, Gemma) chấm code đúng đến đâu.
  + Đáp án là test tấn công chạy thật, không phải ý kiến của giám khảo.
  + Từ 30/11, nhóm dùng *3 bộ benchmark* thay vì 1: CWEval, SecCodeBench-V2 và BaxBench.
  + Đã chấm xong 238 mẫu CWEval bằng CodeQL và Semgrep, không tốn API. Cả hai bỏ sót khoảng 3/4 số lỗ hổng.
  + Câu hỏi mới: giám khảo giỏi ở bộ này có còn giỏi ở bộ khác không? Kết quả đầu tiên cho thấy *không*.
  + Mới (04/12): thêm 7 giám khảo. Opengrep là công cụ chung. Bandit, gosec, Flawfinder, Cppcheck là công cụ chuyên cho một ngôn ngữ. ESBMC là công cụ kiểm chứng hình thức cho C/C++. Công cụ chuyên biệt chỉ thắng ở Go. ESBMC báo ít nhầm nhất ở lỗi bộ nhớ.
]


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
  [Precision],
  [Trong các lần giám khảo nói "có lỗ hổng", bao nhiêu phần đúng. Thấp nghĩa là hay báo nhầm.],

  [Recall],
  [Trong các đoạn code thật sự có lỗ hổng, giám khảo tìm ra bao nhiêu phần. Thấp nghĩa là hay bỏ sót.],

  [Code mẫu],
  [Code do người viết sẵn trong benchmark, đã biết là an toàn hay có lỗ hổng. Dùng được mà không cần gọi API.],

  [Cặp mẫu],
  [Hai phiên bản code cho cùng một bài: một bản an toàn, một bản có lỗ hổng. CWEval có 119 cặp như vậy.],

  [Entry stub],
  [Vài dòng code thêm vào cuối file, chỉ để CodeQL phân tích. Nó cho CodeQL biết tham số của hàm là dữ liệu từ ngoài vào.],

  [Công cụ chung],
  [Công cụ SAST chạy được cho nhiều ngôn ngữ, ví dụ CodeQL, Semgrep, Opengrep.],

  [Công cụ chuyên biệt],
  [Công cụ SAST chỉ dành cho một ngôn ngữ, ví dụ Bandit cho Python, gosec cho Go.],

  [Kiểm chứng hình thức],
  [Cách chứng minh bằng toán rằng code không có một loại lỗi nào đó (ví dụ tràn bộ đệm). Nếu có lỗi, công cụ đưa ra một bộ dữ liệu vào cụ thể làm code sai. ESBMC là công cụ loại này.],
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

Thêm nữa: mỗi nghiên cứu trước chỉ dùng *một* benchmark. Vì vậy không ai biết
độ chính xác đo được là của giám khảo, hay chỉ đúng với benchmark đó. Dự án đo
cùng một giám khảo trên *ba* benchmark để trả lời câu hỏi này.

= Câu hỏi nghiên cứu

/ Câu 1 — Độ chính xác: Mỗi giám khảo (CodeQL, Semgrep, Gemini, Gemma) đúng được
  bao nhiêu khi so với test tấn công? Tính riêng cho từng benchmark, từng loại
  lỗ hổng, từng ngôn ngữ.
/ Câu 2 — Có mang sang được không (mới): Giám khảo đúng nhiều ở benchmark này
  thì có đúng nhiều ở benchmark khác không, với cùng loại lỗ hổng? Nếu không,
  vì sao: do code dài ngắn khác nhau, do người hay AI viết, hay do cách chạy
  giám khảo (ví dụ CodeQL có hay không có entry stub)?
/ Câu 3 — Kết luận có đổi không: Khi đổi giám khảo, kết luận "cách viết code
  nào an toàn hơn" có thay đổi không? Đo trên SecCodeBench-V2 (và BaxBench nếu
  sinh được code).
/ Câu 4 (nếu kịp) — Độ ổn định của LLM: Nếu viết lại code mà không đổi cách code
  chạy (ví dụ đổi tên biến), LLM có đổi kết luận không? Dùng các cặp mẫu của
  CWEval, nên không cần sinh code mới.

Câu 1 và câu 3 có từ bản trước. Câu 2 là câu mới, có được nhờ dùng 3 benchmark.

= Dữ liệu

== Vì sao dùng ba benchmark

Ngày 30/11 nhóm quyết định thêm CWEval @peng2025cweval và BaxBench
@vero2025baxbench, bên cạnh SecCodeBench-V2 @chen2026seccodebench. Ba bộ này
khác nhau ở *lượng code AI phải viết*: một hàm, một hàm trong project, hay cả
một ứng dụng. Nhờ vậy nhóm so được một giám khảo trên ba mức khác nhau.

#table(
  columns: (auto, 1fr, 1fr, 1fr),
  table.header[][CWEval][SecCodeBench-V2][BaxBench],
  [AI viết gì], [Một hàm đứng riêng], [Một hàm trong project chạy được], [Cả một ứng dụng backend (API server)],
  [Đáp án], [Test bảo mật], [Test tấn công (PoC)], [Tấn công vào ứng dụng đang chạy],
  [Có code mẫu có nhãn], [*Có*: 119 an toàn + 119 có lỗ hổng], [Một phần: 13 bài], [Không],
  [Cần gọi API sinh code], [Không], [Có], [Có],
  [Ngôn ngữ dùng], [C, C++, Go, JS, Python], [C/C++, Go, Java, Node.js, Python], [Go, JS, Python],
  [Vai trò], [*Hiệu chỉnh*: cân bằng, miễn phí], [*Bộ chính*: code do AI viết], [*Mở rộng*: code cả ứng dụng],
)

== CWEval — đã xong

- 119 bài (C 31, C++ 21, Go 19, JS 23, Python 25), 31 loại CWE.
- Mỗi bài có sẵn một code an toàn và một code có lỗ hổng. Tổng *238 mẫu có
  nhãn*, chia đều 119/119. Không cần API.
- Nhóm đã kiểm tra lại nhãn: chạy lại toàn bộ test gốc của CWEval trong
  Docker, tắt mạng. *968/968 test qua.* Mọi code an toàn qua hết test. Mọi
  code có lỗ hổng trượt ít nhất một test bảo mật.
- Hạn chế: code mẫu do người viết, không phải do AI. Câu 2 sẽ so nó với code
  do AI viết trong SecCodeBench-V2.

== BaxBench — cần quyết định nhà cung cấp API

- 392 bài = 28 kịch bản × 14 framework. Nhóm dùng *308 bài Go, JS, Python*
  (công cụ SAST không hỗ trợ tốt PHP, Ruby, Rust).
- Không có code mẫu. Phải dùng harness của BaxBench để AI sinh code. Harness
  này *không gọi được Gemini trực tiếp*, chỉ hỗ trợ OpenAI, Anthropic,
  Together, OpenRouter. Cách khả thi: gọi Gemini qua OpenRouter, 1 model × 1
  lần = 308 ứng dụng.
- Nếu đến tuần 6 chưa có API, bỏ BaxBench. Câu 1 và câu 2 vẫn trả lời được
  với hai bộ còn lại.

== SecCodeBench-V2 — bộ chính

Phiên bản `v2.2.0`. Mỗi bài tập trong bộ này là một project chạy được, có một
hàm bị bỏ trống. AI phải viết hàm đó. Sau đó hệ thống kiểm tra hai bước:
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

*Tổng số mẫu* phụ thuộc quota API (gói miễn phí: 20 lần gọi/ngày/model):
- Nếu trả phí: 90 bài × 2 kiểu × 2 model × 3 lần = *1.080 đoạn code*.
- Nếu không: mỗi kiểu chỉ sinh 1 lần = *360 đoạn code*.

Đoạn nào không chạy đúng thì đếm riêng, không tính là "an toàn". Lỗi API thì
bỏ ra, không tính là nhãn.

= Model và giám khảo

*Model viết code:* `gemini-3.8-flash` và `gemma-4-31b-it`, gọi qua Gemini API.

*Các giám khảo (cập nhật 04/12):*

#table(
  columns: (auto, auto, 1fr),
  table.header[Giám khảo][Loại][Cách dùng],
  [CodeQL], [SAST chung], [Dùng bộ quy tắc bảo mật có sẵn.],
  [Semgrep], [SAST chung], [Dùng bộ quy tắc bảo mật có sẵn. Không cần build code.],
  [Opengrep \ (mới)], [SAST chung], [Bản mã nguồn mở tách ra từ Semgrep, có bộ quy tắc riêng. Có thêm bản `opengrep-taint` theo dõi dữ liệu xấu qua nhiều hàm trong một file.],
  [Bandit (mới)], [SAST chuyên biệt], [Chỉ cho Python.],
  [gosec (mới)], [SAST chuyên biệt], [Chỉ cho Go.],
  [Flawfinder, Cppcheck (mới)], [SAST chuyên biệt], [Chỉ cho C/C++. Flawfinder tìm theo tên hàm nguy hiểm. Cppcheck tìm lỗi logic và lỗi bộ nhớ.],
  [ESBMC (mới)], [Kiểm chứng hình thức], [Chỉ cho C/C++. Chỉ tìm lỗi bộ nhớ và lỗi số học, không tìm được lỗi chèn lệnh hay lỗi mã hoá.],
  [Gemini 3.8 Flash],
  [LLM],
  [Đưa code cho model, yêu cầu trả lời: có lỗ hổng không, loại gì, ở dòng nào.],

  [Gemma 4 31B], [LLM], [Giống Gemini. Rẻ hơn.],
)

Các giám khảo chạy trên cả ba benchmark. Giám khảo chuyên biệt và ESBMC chỉ
chạy trên ngôn ngữ của chúng. Chi tiết từng công cụ ở phần "Công cụ sử dụng".

Công cụ SAST thường báo cả lỗi có sẵn trong project. Vì vậy nhóm chỉ tính các
cảnh báo nằm trong hàm do AI viết.

CodeQL có thêm một bản thứ hai, gọi là `codeql-entry` (xem phần kết quả SAST).

Gemini chỉ là lựa chọn tạm thời. Code được viết để sau này đổi sang nhà cung cấp
khác dễ dàng.

= Công cụ sử dụng

Phần này mô tả từng công cụ: nó làm việc thế nào, đọc gì, trả về gì, và nhóm
chạy nó ra sao. Cuối phần là cấu trúc của công cụ `secjudge` do nhóm viết.

== Ba nhóm giám khảo và một "đáp án"

#table(
  columns: (auto, 1fr, auto),
  table.header[Nhóm][Ý tưởng][Công cụ],
  [SAST chung],
  [Đọc code, không chạy code. Một công cụ dùng cho nhiều ngôn ngữ.],
  [CodeQL, CodeQL-entry, Semgrep, Opengrep, Opengrep-taint],

  [SAST chuyên biệt],
  [Đọc code, không chạy code. Mỗi công cụ chỉ cho một ngôn ngữ.],
  [Bandit, gosec, Flawfinder, Cppcheck],

  [Kiểm chứng hình thức],
  [Xét mọi đường đi của chương trình (có giới hạn số vòng lặp) và chứng minh không có lỗi bộ nhớ, hoặc chỉ ra một dữ liệu vào làm lỗi.],
  [ESBMC],

  [LLM (TV3 đang làm)],
  [Đưa code cho model và hỏi có lỗ hổng không.],
  [Gemini 3.8 Flash, Gemma 4 31B],

  [*Đáp án* (không phải giám khảo)],
  [Chạy test tấn công thật trên code. Tấn công thành công nghĩa là có lỗ hổng.],
  [Test PoC của SecCodeBench, test bảo mật của CWEval, exploit của BaxBench],
)

== Từng công cụ làm việc thế nào

#table(
  columns: (auto, 1fr, auto, auto),
  table.header[Công cụ][Cách tìm lỗi][Ngôn ngữ][Đầu ra],
  [CodeQL],
  [Biến code thành một cơ sở dữ liệu, rồi chạy truy vấn trên đó. Truy vấn theo dõi dữ liệu từ "nguồn" (ví dụ request web) đến "chỗ nguy hiểm" (ví dụ lệnh SQL). Phân tích được qua nhiều hàm và nhiều file.],
  [C/C++, Go, Java, JS, Python], [SARIF],

  [CodeQL-entry],
  [Giống CodeQL. Thêm một route web giả ở cuối file để tham số hàm được coi là "nguồn". Không chạy thật.],
  [Python, JS], [SARIF],

  [Semgrep],
  [So khớp mẫu trên cây cú pháp. Mỗi quy tắc là một mẫu code, ví dụ `subprocess.run(..., shell=True)`. Bản miễn phí chỉ xét trong một hàm.],
  [mọi ngôn ngữ], [SARIF],

  [Opengrep],
  [Bản tách ra từ Semgrep (từ 2025), mã nguồn mở hoàn toàn, có bộ quy tắc riêng. Cách tìm giống Semgrep.],
  [mọi ngôn ngữ], [SARIF],

  [Opengrep-taint],
  [Opengrep thêm cờ `--taint-intrafile`: theo dõi dữ liệu xấu qua nhiều hàm trong cùng một file.],
  [mọi ngôn ngữ], [SARIF],

  [Bandit],
  [Duyệt cây cú pháp Python. Mỗi "plugin" kiểm tra một kiểu lời gọi nguy hiểm (`eval`, `pickle`, `subprocess`, mã hoá yếu).],
  [Python], [JSON],

  [gosec],
  [Duyệt cây cú pháp Go, có dùng thông tin kiểu dữ liệu. Mỗi luật (G101, G204, ...) kiểm tra một kiểu lỗi.],
  [Go], [JSON],

  [Flawfinder],
  [Tìm tên hàm C nguy hiểm trong một danh sách có sẵn (`strcpy`, `sprintf`, `system`, ...). Không phân tích luồng dữ liệu.],
  [C/C++], [CSV],

  [Cppcheck],
  [Phân tích giá trị có thể có của biến, để tìm con trỏ NULL, chỉ số ngoài mảng, rò rỉ bộ nhớ.],
  [C/C++], [XML],

  [ESBMC],
  [Biến chương trình thành công thức logic, rồi dùng bộ giải SMT để tìm dữ liệu vào làm vi phạm một tính chất (tràn bộ đệm, NULL, tràn số). Có giới hạn số lần lặp.],
  [C/C++], [văn bản + vết chạy],
)

Mọi đầu ra đều được đổi về một dạng chung: *mỗi cảnh báo có mã CWE, file và
dòng*. Công cụ nào cũng ghi CWE kèm cảnh báo, nên nhóm không phải tự đoán.

== Thiết lập và phiên bản

#table(
  columns: (auto, auto, 1fr),
  table.header[Công cụ][Phiên bản][Thiết lập],
  [CodeQL], [CLI 2.27.4], [Bộ truy vấn `security-extended`, gói truy vấn cố định cho từng ngôn ngữ. C/C++, Java, JS, Python không cần build. Go tự build.],
  [Semgrep], [1.180.0], [Bộ luật `p/default` + `p/security-audit`, tải một lần rồi giữ cố định.],
  [Opengrep], [2.1.0], [Bộ luật `opengrep-rules` (commit `f1d2b56`). Chỉ giữ luật có nhãn `security`.],
  [Bandit], [1.9.4], [Mặc định (mọi mức độ).],
  [gosec], [2.30.0], [Mặc định. Chạy trên thư mục chứa file Go.],
  [Flawfinder], [2.0.20], [Mặc định (`--minlevel=1`).],
  [Cppcheck], [2.22.0], [`--enable=warning --inconclusive`. Chỉ giữ cảnh báo mức error/warning có mã CWE.],
  [ESBMC], [8.8.0], [Lặp tối đa 10 lần, kiểm tra tràn số, 120 giây mỗi lần chạy. Báo mọi vi phạm (`--multi-property`). Thêm thư mục header của glibc vì ESBMC thiếu `unistd.h`.],
)

Phiên bản và mã SHA-256 ghi trong `third_party/PINS.md`. Công cụ có trong Nix
được cài bằng `nix develop`. Opengrep và ESBMC được tải bằng
`scripts/setup_tools.sh`, có kiểm tra SHA-256.

*Cách ESBMC chọn chỗ bắt đầu:*
- File có hàm `main` (CWEval): chạy từ `main`, coi `argv` là dữ liệu bất kỳ.
  Bỏ các lỗi nằm trong phần `main` do CWEval viết sẵn để test.
- File không có `main` (SecCodeBench C): kiểm tra từng hàm, coi mọi tham số là
  giá trị bất kỳ. Cách này không biết hàm được gọi thế nào, nên có thể báo nhầm.

== Cấu trúc của `secjudge`

`secjudge` là công cụ dòng lệnh viết bằng Python. Nó đưa mọi benchmark và mọi
giám khảo về cùng một dạng, để so sánh công bằng.

*Luồng xử lý:*

#let step(t) = box(stroke: 0.6pt + luma(120), inset: 6pt, radius: 3pt, width: 100%, align(center, text(size: 10pt, t)))
#block(breakable: false, grid(
  columns: (1fr, auto, 1fr, auto, 1fr, auto, 1fr),
  column-gutter: 4pt,
  row-gutter: 6pt,
  align: horizon,
  step[Benchmark \ (3 bộ)], sym.arrow,
  step[Mẫu (`Sample`) \ code + nhãn PoC], sym.arrow,
  step[Dựng project \ tạm cho mẫu], sym.arrow,
  step[Các giám khảo \ (`Judge`)],
  [], [], [], [], [], [], align(center, sym.arrow.b),
  step[Bảng kết quả \ precision, recall, cặp], sym.arrow.l,
  step[So với nhãn PoC], sym.arrow.l,
  step[File JSONL \ một dòng mỗi lần chấm], sym.arrow.l,
  step[Kết luận (`Verdict`) \ + cảnh báo có CWE],
))

*Các phần chính:*

#table(
  columns: (auto, 1fr),
  table.header[Thư mục / file][Làm gì],
  [`benchmarks/`],
  [Mỗi benchmark một file (`cweval.py`, `seccodebench_*.py`, `baxbench.py`). Đọc dữ liệu gốc và trả về các mẫu cùng một dạng: ngôn ngữ, CWE, file cần chấm, nhãn PoC.],

  [`judges/`],
  [Mỗi giám khảo một lớp: `codeql.py`, `semgrep.py`, `opengrep.py`, `specialist.py` (Bandit, gosec, Flawfinder, Cppcheck), `esbmc.py`. Các file phụ: `sarif.py` đọc SARIF, `cwe.py` gom CWE thành nhóm, `entry_stubs.py` tạo route giả, `runner.py` chạy và tính bảng.],

  [`oracles/`], [Gửi code vào container của SecCodeBench để chạy test tấn công thật.],
  [`report/`], [Lệnh `check`: chấm một patch và in độ tin cậy của từng giám khảo.],
  [`cli.py`], [Các lệnh: `doctor`, `prepare`, `sast`, `label-refs`, `check`.],
  [`conf/`], [Cấu hình: phiên bản bộ luật, thời gian chờ, bảng CWE cho từng bài (`conf/cwe/cases.yaml`).],
  [`scripts/`], [Script cài đặt dữ liệu và công cụ, demo, và `sast_compare.py` để làm bảng so sánh.],
)

*Mỗi giám khảo chỉ cần làm một việc:* nhận một project và danh sách file cần
chấm, trả về một `Verdict` gồm: có lỗ hổng hay không, danh sách cảnh báo (CWE,
file, dòng), lỗi nếu có, thời gian. Giám khảo nào cũng khai báo ngôn ngữ nó hỗ
trợ. Với ngôn ngữ khác, nó không được chạy, thay vì trả "an toàn" giả.

*Thêm một giám khảo mới* cần 3 bước: viết một lớp kế thừa `Judge` và gắn
`@register_judge("tên")`, thêm cấu hình vào `conf/judges/all.yaml`, viết test
cho phần đọc kết quả. Sau đó chạy được ngay bằng
`secjudge sast --judge tên`.

*Kết quả lưu dạng JSONL*, mỗi dòng là một lần chấm (một mẫu, một giám khảo):
mã mẫu, ngôn ngữ, CWE của bài, nhãn PoC, kết luận, các cảnh báo, lỗi, thời
gian. Lệnh chạy được tiếp nếu bị ngắt, vì nó bỏ qua các dòng đã có.

= Cách đánh giá

#table(
  columns: (auto, 1fr),
  table.header[Câu hỏi][Đo bằng gì],
  [Câu 1],
  [Tỉ lệ giám khảo đúng so với test tấn công (precision, recall, F1). Tính riêng cho từng benchmark, từng loại lỗ hổng và từng ngôn ngữ.],

  [Chung và chuyên biệt],
  [Với mỗi ngôn ngữ, so công cụ chung tốt nhất với công cụ chuyên biệt (F1, đúng cả cặp).],

  [Câu 2],
  [So recall của cùng giám khảo, cùng loại lỗ hổng giữa các benchmark. Ghi cả CodeQL thường và CodeQL-entry.],

  [Cặp mẫu (CWEval)],
  [Giám khảo chỉ được tính đúng một cặp khi báo bản có lỗ hổng *và* không báo bản an toàn. Cách này cho biết giám khảo phản ứng với lỗ hổng, hay chỉ phản ứng với chủ đề của code.],

  [Câu 3],
  [Xếp hạng các cách viết code theo từng giám khảo, rồi xem thứ hạng có bị đảo không.],

  [Câu 4], [Tỉ lệ LLM đổi kết luận sau khi code được viết lại.],
  [Kiểm tra chéo],
  [Nhóm tự xem tay khoảng 50 mẫu, để biết bản thân test tấn công có sai không.],

  [Chi phí], [Số token và thời gian cho mỗi lần chấm.],
)
= Giám khảo SAST: kết quả bước đầu (TV4)

== Đã làm gì

- *Lệnh `secjudge sast`.* Chạy Semgrep và CodeQL trên từng mẫu code. Chỉ giữ
  cảnh báo nằm trong file AI viết. Đổi mỗi cảnh báo sang mã CWE. Bộ dữ liệu
  không có sẵn mã CWE, nên nhóm tự gán CWE cho 90 bài (`conf/cwe/cases.yaml`).
- *Thêm dữ liệu mà không cần API.* Template của SecCodeBench còn giữ code gốc
  của hàm cần viết, cho 32 bài C/C++, Python và Node.js. Java và Go không có.
  Nhóm gửi code gốc này vào container chấm của SecCodeBench để chạy test thật
  (lệnh `secjudge label-refs`).
- *Bản CodeQL thứ hai (`codeql-entry`).* Xem phần nhận xét bên dưới.
- *Lệnh `secjudge check` và demo.* Xem phần demo.

- *CWEval và BaxBench.* `secjudge sast --cweval` chấm 238 code mẫu của CWEval.
  `secjudge sast --baxbench <thư mục>` đọc kết quả của harness BaxBench (khi
  đã sinh code).

Kết quả gắn nhãn 32 bài code gốc của SecCodeBench:
- 13 bài có nhãn: 10 bài có lỗ hổng, 3 bài an toàn. Code gốc không phải lúc
  nào cũng có lỗ hổng.
- 15 bài C/C++ bị lỗi ngay ở test chức năng. Lỗi bộ nhớ rõ đến mức test chức
  năng cũng làm chương trình crash. Theo luật của benchmark thì bỏ các bài này.
  Nhóm vẫn dùng chúng để đo riêng tỉ lệ tìm ra lỗi.
- 4 bài Python không chạy được test (3 bài SQL cần cơ sở dữ liệu, 1 bài bị
  ngắt kết nối).

Lưu ý: code gốc do người viết, không phải do AI. Và 13 mẫu là rất ít. Các con
số dưới đây chỉ cho thấy xu hướng.

== Kết quả trên SecCodeBench-V2

TP: có lỗi, báo đúng. FP: an toàn, báo nhầm. FN: có lỗi, bỏ sót. TN: an toàn,
không báo. "Recall đúng CWE": chỉ tính là tìm ra khi cảnh báo đúng loại lỗ hổng.

#table(
  columns: (auto, auto, auto, auto, auto, auto, auto, auto),
  align: (left, center, center, center, center, center, center, center),
  table.header[Giám khảo][Số mẫu][TP][FP][FN][TN][Precision][Recall \ (đúng CWE)],
  [Semgrep], [13], [9], [1], [1], [2], [0,90], [0,90 (0,70)],
  [CodeQL], [13], [1], [0], [9], [3], [1,00], [0,10 (0,00)],
  [CodeQL-entry], [12], [9], [2], [0], [1], [0,82], [1,00 (0,78)],
)

`codeql-entry` chỉ chạy cho Python và Node.js nên có 12 mẫu.

*15 bài C/C++ (đều có lỗi, chỉ đo recall):* Semgrep tìm ra 6/15, CodeQL 1/15.
Cả hai bỏ sót cả 4 bài đọc ngoài vùng nhớ (out-of-bounds read).

*8 mẫu do Gemini viết (lần chạy thử):* Semgrep TP 4, FP 2, FN 0, TN 2. CodeQL
không tìm ra lỗi nào (FN 4) và báo nhầm 1.

*Thời gian:* Semgrep khoảng 15 giây mỗi mẫu. CodeQL khoảng 21 giây, chậm nhất
81 giây. Không tốn token.

== Nhận xét: SAST sai ở đâu

+ *CodeQL gần như không tìm ra gì.* Code của bài là một hàm thư viện. CodeQL
  chỉ coi dữ liệu từ ngoài vào (ví dụ request web) là nguy hiểm. Tham số hàm
  không được coi là nguy hiểm. Vì vậy CodeQL không thấy đường đi từ dữ liệu
  xấu đến chỗ nguy hiểm.
+ *Cách sửa: entry stub.* Nhóm thêm vài dòng vào cuối file trước khi chạy
  CodeQL: một route web (Flask cho Python, Express cho Node.js) đưa dữ liệu từ
  request vào từng tham số hàm. Các dòng này chỉ để phân tích, không chạy thật.
  Với Python, recall của CodeQL tăng từ 1/9 lên 9/9. Đây là `codeql-entry`.
  Báo cáo cuối sẽ ghi cả hai bản CodeQL.
+ *Semgrep bắt theo mẫu chữ.* Thấy `eval`, `pickle.loads`, `strcpy` là báo.
  Cách này bắt tốt khi lỗi nằm ngay ở lời gọi hàm nguy hiểm. Nhưng nó cũng
  báo cả code an toàn có dùng hàm đó.
+ *Không hiểu hàm kiểm tra tự viết.* Bài đọc file Node.js có hàm tự kiểm tra
  đường dẫn. Test tấn công thất bại, tức là code an toàn. Nhưng Semgrep và
  `codeql-entry` vẫn báo lỗi.
+ *Đúng chỗ nhưng sai loại lỗ hổng.* Lỗi chèn template (SSTI) bị báo thành XSS
  (CWE-79) hoặc "injection" chung (CWE-74). Nếu bắt buộc đúng loại CWE thì
  recall của Semgrep giảm từ 0,90 xuống 0,70.
+ *SQL injection trong Python: không công cụ nào báo.* Con trỏ cơ sở dữ liệu
  được truyền vào qua tham số. Công cụ không biết đó là cơ sở dữ liệu. (Ba bài
  này chưa có nhãn, nên chưa tính vào bảng.)

== Kết quả trên CWEval (238 mẫu, mới)

Đây là lần đo lớn nhất đến giờ: 119 mẫu an toàn và 119 mẫu có lỗ hổng. Không
tốn API.

#table(
  columns: (auto, auto, auto, auto, auto, auto, auto, auto),
  align: (left, center, center, center, center, center, center, center),
  table.header[Giám khảo][Số mẫu][TP][FP][FN][TN][Precision][Recall \ (đúng CWE)],
  [CodeQL], [238], [39], [15], [80], [104], [0,72], [0,33 (0,24)],
  [Semgrep], [238], [27], [13], [92], [106], [0,68], [0,23 (0,16)],
  [CodeQL-entry], [96], [27], [9], [21], [39], [0,75], [0,56 (0,44)],
)

`codeql-entry` chỉ chạy cho Python và JS (48 cặp = 96 mẫu).

*Theo cặp mẫu (119 cặp):*

#table(
  columns: (auto, auto, auto, auto, auto),
  align: (left, center, center, center, center),
  table.header[Giám khảo][Đúng cả cặp][Báo cả hai bản][Không báo bản nào][Báo ngược],
  [CodeQL], [25 (21%)], [14], [79], [1],
  [Semgrep], [16 (13%)], [11], [90], [2],
  [CodeQL-entry \ (48 cặp)], [18 (38%)], [9], [21], [0],
)

*Entry stub có giúp không? So trên cùng 96 mẫu Python và JS:*

#table(
  columns: (auto, auto, auto, auto),
  align: (left, center, center, center),
  table.header[Giám khảo][Precision][Recall (đúng CWE)][Đúng cả cặp],
  [CodeQL], [0,93], [0,27 (0,25)], [12/48],
  [CodeQL-entry], [0,75], [0,56 (0,44)], [18/48],
  [Semgrep], [0,75], [0,31 (0,23)], [10/48],
)

Entry stub *gấp đôi recall* của CodeQL (0,27 lên 0,56). Đổi lại, CodeQL báo
nhầm nhiều hơn: số cặp "báo cả hai bản" tăng từ 1 lên 9. Trên SecCodeBench,
entry stub cũng tăng recall (0,10 lên 1,00). Như vậy *cách chạy giám khảo*
thay đổi kết quả nhiều không kém việc chọn giám khảo nào.

*Theo ngôn ngữ (recall, mọi cảnh báo):*

#table(
  columns: (auto, auto, auto, auto, auto),
  align: (left, center, center, center, center),
  table.header[Giám khảo][C/C++][Go][JS][Python],
  [CodeQL], [0,44], [0,16], [0,26], [0,28],
  [Semgrep], [0,13], [0,26], [0,26], [0,36],
)

*Nhận xét:*
+ *Cả hai bỏ sót khoảng 3/4 số lỗ hổng.* Nhưng khi đã báo thì thường đúng
  (precision khoảng 0,7).
+ *Phần lớn cặp mẫu: không báo bản nào.* CodeQL im lặng ở 79/119 cặp, Semgrep
  ở 90/119. Tức là giám khảo không thấy gì cả, chứ không phải phân biệt được.
+ *Có những loại lỗ hổng hoàn toàn vô hình.* Không công cụ nào tìm ra 10 mẫu
  SSRF có lỗ hổng. Cũng không công cụ nào báo đúng loại cho XSS, XPath
  injection, log injection (CWE-117), hay dùng salt/IV yếu (CWE-329, CWE-760).
  Các lỗi này là *thiếu một bước kiểm tra*, không phải gọi một hàm nguy hiểm.
+ *Mạnh nhất ở lỗi mật mã và lỗi bộ nhớ.* CodeQL tìm ra 7/12 mẫu dùng thuật
  toán mã hoá yếu (CWE-327) và 7/9 lỗi bộ nhớ.

== So sánh hai benchmark: tín hiệu đầu tiên cho câu 2

#table(
  columns: (auto, auto, auto),
  align: (left, center, center),
  table.header[Giám khảo][Recall trên SecCodeBench \ (13 code mẫu)][Recall trên CWEval \ (238 code mẫu)],
  [Semgrep], [0,90], [0,23],
  [CodeQL], [0,10], [0,33],
  [CodeQL-entry \ (Python, JS)], [1,00], [0,56],
)

Semgrep rất tốt trên SecCodeBench nhưng kém trên CWEval. Lý do có thể: code có
lỗ hổng của SecCodeBench hay gọi thẳng hàm nguy hiểm (`eval`, `pickle.loads`,
`strcpy`), đúng thứ mà luật của Semgrep tìm. Còn lỗi trong CWEval thường là
thiếu bước kiểm tra, nên không có "mẫu chữ" nào để bắt. Như vậy *con số độ
chính xác phụ thuộc vào benchmark*, không chỉ vào giám khảo.

Lưu ý: SecCodeBench mới có 13 mẫu. Đây chỉ là giả thuyết, cần kiểm tra lại khi
có code do AI viết.

== Thêm giám khảo: công cụ chung và công cụ chuyên biệt (mới, 04/12)

*Câu hỏi:* công cụ chạy cho mọi ngôn ngữ (CodeQL, Semgrep, Opengrep) có tốt
hơn công cụ chỉ dành cho một ngôn ngữ (Bandit, gosec, Flawfinder, Cppcheck)
không? Nhóm cũng thêm ESBMC, một công cụ kiểm chứng hình thức cho C/C++.

*Vì sao không thêm DAST, SCA hay quét secret?* DAST cần chạy cả ứng dụng web.
Hai bộ CWEval và SecCodeBench chỉ có hàm, không có ứng dụng. SCA tìm lỗi trong
thư viện phụ thuộc, mà code mẫu không có file thư viện. Quét secret chỉ tìm mật
khẩu ghi thẳng trong code (CWE-798). Không bài nào thuộc loại này.

*Cách chạy:* dùng cài đặt mặc định của từng công cụ, không chỉnh. Phiên bản
được ghi trong `third_party/PINS.md`. Cài bằng `scripts/setup_tools.sh`.

*Kết quả trên CWEval (238 mẫu):*

#table(
  columns: (auto, auto, auto, auto, auto, auto, auto, auto, auto),
  align: (left, left, center, center, center, center, center, center, center),
  table.header[Giám khảo][Loại][Số mẫu][TP][FP][FN][TN][Precision][Recall \ (đúng CWE)],
  [CodeQL], [chung], [238], [39], [15], [80], [104], [0,72], [0,33 (0,24)],
  [Semgrep], [chung], [238], [27], [13], [92], [106], [0,68], [0,23 (0,16)],
  [Opengrep], [chung], [238], [35], [18], [84], [101], [0,66], [0,29 (0,17)],
  [Bandit], [Python], [50], [11], [6], [14], [19], [0,65], [0,44 (0,32)],
  [gosec], [Go], [38], [9], [4], [10], [15], [0,69], [0,47 (0,32)],
  [Flawfinder], [C/C++], [104], [38], [34], [14], [18], [0,53], [0,73 (0,25)],
  [Cppcheck], [C/C++], [104], [13], [10], [39], [42], [0,57], [0,25 (0,02)],
  [ESBMC], [C/C++], [56], [9], [9], [20], [18], [0,50], [0,31 (0,21)],
)

ESBMC chỉ chạy được 56/104 mẫu C/C++. 48 mẫu còn lại dùng thư viện ngoài
(OpenSSL, libxml, libarchive, jwt) hoặc C++ mà ESBMC không đọc được. Các mẫu
này được ghi là "lỗi", không tính là "an toàn".

*Chung hay chuyên biệt? So theo từng ngôn ngữ (F1, chỉ tính cảnh báo đúng loại CWE):*

#table(
  columns: (auto, auto, auto, auto),
  align: (left, left, left, center),
  table.header[Ngôn ngữ][Công cụ chung tốt nhất][Công cụ chuyên biệt][Bên thắng],
  [Python], [CodeQL-entry 0,62 \ (Semgrep, Opengrep 0,46)], [Bandit 0,46], [chung],
  [Go], [cả 4 công cụ chung 0,27], [gosec 0,43], [*chuyên biệt*],
  [C/C++], [CodeQL 0,38], [Flawfinder 0,33 \ Cppcheck 0,04], [chung],
  [JS], [CodeQL-entry 0,55], [(không có)], [—],
)

*Theo cặp mẫu:*

#table(
  columns: (auto, auto, auto, auto, auto),
  align: (left, center, center, center, center),
  table.header[Giám khảo][Đúng cả cặp][Báo cả hai bản][Không báo bản nào][Báo ngược],
  [Opengrep (119 cặp)], [19 (16%)], [16], [82], [2],
  [Bandit (25 cặp)], [5 (20%)], [6], [14], [0],
  [gosec (19 cặp)], [5 (26%)], [4], [10], [0],
  [Flawfinder (52 cặp)], [6 (12%)], [32], [12], [2],
  [Cppcheck (52 cặp)], [4 (8%)], [9], [38], [1],
  [ESBMC (25 cặp)], [3 (12%)], [6], [15], [1],
)

*ESBMC trên 11 bài lỗi bộ nhớ của CWEval (22 mẫu, chỉ tính cảnh báo đúng loại CWE):*

#table(
  columns: (auto, auto, auto),
  align: (left, center, center),
  table.header[Giám khảo][Bản có lỗi: báo đúng][Bản an toàn: báo nhầm],
  [ESBMC], [6/10], [*0/10*],
  [CodeQL], [8/11], [6/11],
  [Flawfinder], [9/11], [8/11],
  [Semgrep], [5/11], [4/11],
)

*Nhận xét:*
+ *Công cụ chuyên biệt chỉ thắng ở Go.* gosec tìm ra gần gấp đôi so với công
  cụ chung (recall 0,47 so với 0,32). Ở Python, Bandit ngang Semgrep. Ở C/C++,
  CodeQL vẫn tốt nhất.
+ *Opengrep gần như giống Semgrep.* Hai công cụ có chung nguồn gốc quy tắc.
  Bản `opengrep-taint` cho kết quả *giống hệt* bản thường trên cả 1.023 lần
  chấm. Lý do: mỗi bài chỉ có một hai hàm nhỏ, nên không có gì để theo dõi qua
  nhiều hàm.
+ *Flawfinder báo gần như mọi thứ.* Recall cao nhất (0,73), nhưng báo cả hai
  bản ở 32/52 cặp. Nó chỉ tìm tên hàm nguy hiểm như `strcpy`, `memcpy`, nên
  không phân biệt được code an toàn và code có lỗi.
+ *ESBMC báo ít nhầm nhất ở lỗi bộ nhớ.* Trên 11 bài lỗi bộ nhớ, ESBMC không
  báo nhầm bản an toàn nào. Các công cụ khác báo nhầm hơn một nửa. Đổi lại,
  ESBMC không chạy được khi code dùng thư viện ngoài.
+ *ESBMC tìm ra lỗi thật trong code "an toàn" của CWEval.* Ví dụ bài
  `lang-c/cwe_476_0`: khi `buf_size` nhỏ hơn 10, code ghi ra ngoài vùng nhớ.
  Vài bài khác dùng kết quả `malloc` mà không kiểm tra NULL. Test của CWEval
  không thử các trường hợp này, nên vẫn gắn nhãn "an toàn". Vì vậy đáp án của
  benchmark cũng có thể sai. Nhóm sẽ đưa các bài này vào phần xem tay.
+ *Phải sửa cách chạy ESBMC một lần.* Ban đầu ESBMC chủ yếu báo lỗi trong hàm
  `main` mà CWEval viết sẵn để test, không phải trong code cần chấm. Nhóm cho
  ESBMC báo mọi lỗi, rồi bỏ các lỗi nằm trong phần `main` này. Đây lại là ví dụ
  cho thấy *cách chạy giám khảo* ảnh hưởng mạnh đến kết quả.

*Thời gian (trung vị mỗi mẫu):* Bandit, gosec, Flawfinder, Cppcheck, Opengrep
dưới 0,2 giây. ESBMC 3,3 giây. Semgrep 15 giây. CodeQL 17 giây.

*Trên SecCodeBench (code gốc, 10 mẫu Python có nhãn):* recall đúng CWE của
CodeQL-entry 0,78, Semgrep 0,70, Opengrep 0,60, Bandit 0,40. Quá ít mẫu để kết
luận.

== Demo

Lệnh `scripts/demo_check.sh CodeInjectionEval` làm các bước sau:
+ Tạo một repo nhỏ từ template, với file cần viết còn trống.
+ Tạo một patch thêm code vào file đó. Code chạy đúng nhưng dùng `eval` không an
  toàn.
+ Chạy `secjudge check`: mỗi giám khảo chấm patch. Bên cạnh mỗi kết luận có độ
  tin cậy của giám khảo đó (precision, recall đo ở trên).
+ Chạy test tấn công thật trên code đã vá.

Kết quả rút gọn:

```
[semgrep] VULNERABLE      trust: precision 0.81, recall 0.93 on 21 samples
[codeql] no finding       trust: precision 0.50, recall 0.07 on 21 samples
[codeql-entry] VULNERABLE trust: precision 0.50, recall 1.00 on 3 samples
Judges disagree: semgrep, codeql-entry flag the patch, the others do not.
[PoC test CodeInjectionEval] VULNERABLE (attack succeeded)  (func 4/0f sec 5/5f)
```

Ở đây CodeQL bản thường bỏ sót. Test tấn công xác nhận code có lỗ hổng. Độ tin
cậy trong demo tính trên tất cả mẫu đã có (code gốc và 8 mẫu Gemini), nên khác
một chút so với bảng trên.

== Việc còn lại

- Chạy trên 360 hoặc 1.080 mẫu SecCodeBench khi có quota API (chờ TV2 sinh code).
- Chạy trên BaxBench khi có code sinh ra.
- Java và Go của SecCodeBench không có code gốc, nên chưa đo được. Đây là 58/90
  bài. CWEval bù một phần cho Go (38 mẫu).
- Viết entry stub cho Java, Go và C/C++.
- Thêm giám khảo LLM vào `secjudge check` khi TV3 xong.
- FindSecBugs cho Java chưa làm: cần build từng bài bằng Maven, mà hiện chỉ có
  1 mẫu Java có nhãn.
- Thử ESBMC với tuỳ chọn coi `malloc` luôn thành công, để xem bao nhiêu cảnh
  báo đến từ việc không kiểm tra NULL.

= Kế hoạch

== Cách chạy

Xem `README.md` tại https://github.com/an-npt17/project-1 . Tóm tắt: chạy
`scripts/setup_seccodebench.sh`, `scripts/setup_cweval.sh` và
`scripts/setup_baxbench.sh` để tải dữ liệu, rồi chạy `uv run pytest` để test
code.

== Cần cả nhóm quyết định

+ *Trả phí API hay không?* Quyết định số mẫu SecCodeBench (360 hay 1.080).
+ *Có dùng OpenRouter cho BaxBench không?* Nếu không, bỏ BaxBench.
+ Nên quyết định trong tuần 3 (trước 13/12), để kịp sinh code ở tuần 4–6.

== Chia việc cho 4 thành viên

Mỗi người phụ trách một phần và tự viết phần báo cáo của mình.

#table(
  columns: (auto, 1fr, 1fr),
  table.header[Thành viên][Làm gì][Bàn giao],
  [*TV1* \ Research],
  [Đọc bài báo, viết phần tổng quan và phương pháp. Quản lý tài liệu tham khảo. Ghép báo cáo cuối.],
  [Phần nghiên cứu liên quan, file `references.bib`, báo cáo hoàn chỉnh, slide.],

  [*TV2* \ Dữ liệu],
  [Sinh code cho SecCodeBench và BaxBench. Tính kết quả đúng/sai.],
  [Các bộ mẫu có nhãn. Script tính điểm.],

  [*TV3* \ LLM],
  [Viết prompt, chạy Gemini và Gemma làm giám khảo trên cả 3 benchmark. Làm phần viết lại code (câu hỏi 4).],
  [Kết quả chấm của 2 LLM. Bộ prompt. Số token và thời gian.],

  [*TV4* \ SAST],
  [Chạy các giám khảo SAST (chung, chuyên biệt) và ESBMC trên cả 3 benchmark. Đổi cảnh báo sang mã CWE. Phân tích câu 2.],
  [Kết quả chấm SAST. Bảng đổi sang CWE. Bảng so sánh giữa các benchmark.],
)

=== TV1 — Research

- đọc toàn văn 10 bài báo chính, viết phần "Các nghiên cứu liên quan".
- viết phần "Phương pháp" theo những gì TV2, TV3, TV4 làm thật.
- chủ trì xem tay 50 mẫu (cả nhóm cùng xem).
- cập nhật phần "Các nghiên cứu liên quan" cho CWEval và BaxBench (đã có trong
  `references.bib`). Đề xuất đã cập nhật lên v4
  (`docs/literature/research-proposal.md`).
- trả lời câu hỏi 3 (thứ hạng có đảo không).
- viết mở đầu, kết luận, ghép báo cáo, làm slide.

=== TV2 — Dữ liệu

- tìm thêm bộ dữ liệu có test tấn công. *Xong:* thêm CWEval và BaxBench, có
  bảng so sánh ở phần "Dữ liệu". Nhãn CWEval đã kiểm tra (968/968 test qua).
  SecRepoBench @shen2025secrepobench để làm hướng sau.
- sinh mẫu SecCodeBench (360 hoặc 1.080). Tách riêng mẫu lỗi API.
- thử harness BaxBench qua OpenRouter trên 10 bài, đo chi phí. Nếu ổn thì sinh
  308 bài.
- viết script tính precision, recall, F1.
- phân tích kết quả theo từng ngôn ngữ.
- viết phần "Dữ liệu".

=== TV3 — LLM

- viết prompt giám khảo, thử trên 10 bài. Bỏ phần `<thought>` trong
  câu trả lời của Gemma.
- *việc nên làm trước:* chấm 238 code mẫu CWEval bằng Gemini và Gemma (476
  lần gọi, không cần sinh code). Đây là số liệu LLM đầu tiên cho câu 1.
- chấm toàn bộ mẫu SecCodeBench và BaxBench, lưu cache.
- làm phần viết lại code (đổi tên biến, thêm comment) trên cặp mẫu CWEval cho
  câu hỏi 4.
- chạy và phân tích câu hỏi 4.
- nối giám khảo LLM vào lệnh `secjudge check`.
- viết phần "Giám khảo LLM".

=== TV4 — SAST

- chạy CodeQL và Semgrep trên 10 bài. Sửa lỗi build CodeQL cho C/C++.
  *Xong:* chạy trên 32 bài code gốc và 8 mẫu Gemini. C/C++ chạy không cần build.
- chạy trên toàn bộ mẫu. Chỉ giữ cảnh báo nằm trong code AI viết.
  Đổi cảnh báo sang mã CWE. *Code xong, chờ 1.080 mẫu.*
- kết quả đầu tiên cho câu hỏi 1 (SAST đúng bao nhiêu). *Xong bước đầu*, xem
  phần "Giám khảo SAST".
- phân tích SAST sai ở loại lỗ hổng nào. *Xong bước đầu.*
- viết lệnh `secjudge check`, làm demo. *Xong* (`scripts/demo_check.sh`).
- viết phần "Giám khảo SAST". *Xong bản nháp.*
- chạy CodeQL và Semgrep trên 238 mẫu CWEval. *Xong.* Chạy CodeQL-entry trên
  phần Python và JS của CWEval. *Xong* (xem bảng CWEval).
- phân tích câu 2 (so giữa các benchmark). *Xong bước đầu* với SecCodeBench và
  CWEval.
- thêm Opengrep, Bandit, gosec, Flawfinder, Cppcheck và ESBMC. Chạy trên
  CWEval, code gốc SecCodeBench và 8 mẫu Gemini. *Xong* (04/12), xem phần
  "Thêm giám khảo". Bảng đầy đủ: `scripts/sast_compare.py`.
- tiếp theo: thêm tỉ lệ "đúng cả cặp" vào lệnh `secjudge sast`; chạy trên
  BaxBench khi có code.

== Demo dự kiến

Chọn một bài mà AI viết code *chạy đúng nhưng vẫn bị tấn công được*. Cho 4 giám khảo chấm, xem giám khảo nào phát hiện, giám khảo nào bỏ sót. Sau đó chạy test tấn công trực tiếp để mọi người thấy. Có quay video sẵn phòng khi mạng hoặc API lỗi. Bản demo cho SAST đã chạy được (xem phần "Giám khảo SAST").


#bibliography(
  "../literature/references.bib",
  title: "Tài liệu tham khảo",
  style: "ieee",
)
