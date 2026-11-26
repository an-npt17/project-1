// Báo cáo tiến độ — Capstone "Judging the Judges"
// Biên dịch (từ thư mục gốc repo): typst compile --root . docs/report/bao-cao-tien-do.typ

#set document(
  title: "Judging the Judges — Báo cáo tiến độ",
  author: "Nhóm capstone project-1",
)
#set page(paper: "a4", margin: (x: 2.2cm, y: 2.4cm), numbering: "1")
#set text(lang: "vi", font: ("Libertinus Serif", "DejaVu Serif"), size: 11pt)
#set par(justify: true, leading: 0.7em)
#set heading(numbering: "1.1")
#show heading.where(level: 1): it => block(above: 1.4em, below: 0.8em, it)
#show raw: set text(font: ("DejaVu Sans Mono",), size: 9pt)
#show table: set text(size: 9.5pt)
#set table(stroke: 0.5pt + luma(160), inset: 5pt)
#show table.cell.where(y: 0): set text(weight: "bold")

#let note(body) = block(
  fill: luma(240), inset: 8pt, radius: 3pt, width: 100%, body,
)

#align(center)[
  #text(size: 18pt, weight: "bold")[Judging the Judges]
  #v(0.2em)
  #text(size: 13pt)[Kiểm tra bảo mật cho code do AI viết đáng tin đến mức nào?]
  #v(0.4em)
  #text(size: 10pt)[Báo cáo tiến độ capstone (thạc sĩ, làm nhóm) — 26/11/2026 \
  Sản phẩm: báo cáo, công cụ `secjudge`, demo, thuyết trình]
]

#v(0.6em)
#note[
  *Tóm tắt.* Code do LLM sinh ra thường có lỗ hổng: các nghiên cứu báo cáo
  khoảng 25–62% mẫu bị lỗi, tùy ngôn ngữ, loại task và nhất là công cụ dùng để
  phát hiện. Các công cụ phát hiện đó (SAST như CodeQL, Semgrep, hoặc hỏi LLM)
  lại bất đồng với nhau rất nhiều và thường kém chính xác khi đối chiếu với nhãn
  thật. Dự án đo độ chính xác của bốn "giám khảo" (CodeQL, Semgrep,
  Gemini 3.8 Flash, Gemma 4 31B) so với *test khai thác chạy được* (PoC) của
  SecCodeBench-V2, trên code sinh ra bên trong project hoàn chỉnh. Song song,
  nhóm xây công cụ `secjudge` báo cho người dùng biết nên tin từng kết luận đến
  mức nào. Tuần 1 đã xong khung code, môi trường, bộ dữ liệu 90 case và 5
  verifier Docker. Smoke test đầu–cuối đã chạy: 8/10 mẫu được gán nhãn; 2 mẫu
  còn lại hỏng vì hết quota miễn phí (20 request/ngày/model). Quota là điểm
  nghẽn lớn nhất hiện nay.
]

= Bài toán

Các nhóm phát triển ngày càng kiểm tra code do AI viết bằng công cụ phân tích
tĩnh (SAST) hoặc bằng cách hỏi một LLM xem code có an toàn không. Nghiên cứu cho
thấy các cách kiểm tra này không đáng tin ở mức hàm. Trên cùng một tập code,
CodeQL đánh giá gần 100% an toàn trong khi Bearer và Bandit cho 65–75%
@dai2025rethinking. CodeQL và Semgrep chỉ khớp với nhãn của con người ở khoảng
61–65% số mẫu @firouzi2026persistent. Còn theo @tessa2026secure, phân tích tĩnh
đánh giá độ an toàn cao hơn thực tế 7–21 lần.

*Chưa ai đo điều này cho code viết bên trong repository thật, hoặc cho các
judge thế hệ Gemini hiện nay.* Dự án đo nó so với test khai thác chạy được, và
xây công cụ báo *mức độ tin cậy* của từng phép kiểm tra thay vì chỉ trả về
đạt/không đạt.

= Tổng quan nghiên cứu (SOTA)

Tổng quan dựa trên 55 bài trong Zotero collection `Research-AICodeSecurity-2026-11`.
Ba bài đã được đọc toàn văn (Dai 2025, Firouzi & Ghafari 2026, Gnieciak &
Szandała 2025); các bài còn lại hiện mới dựa trên abstract.

== Mức độ phổ biến: code do LLM viết thường không an toàn

- *Thế hệ đầu (2021–2023).* Pearce và cộng sự chạy 89 kịch bản CWE Top-25 qua
  Copilot và thấy khoảng *40%* chương trình có lỗ hổng @pearce2021asleep. Khi
  lặp lại với Copilot mới hơn, tỉ lệ giảm từ 36,5% xuống 27,3% nhưng không mất
  hẳn @majdinasab2023assessing.
- *Quy mô lớn.* FormAI-v2 gán nhãn 331 nghìn chương trình C bằng bounded model
  checker ESBMC: *ít nhất 62,1%* có lỗ hổng, và khác biệt giữa các model nhỏ
  @tihanyi2024secure. Trong code Copilot nằm trên GitHub thật, 29,5% đoạn Python
  và 24,2% đoạn JavaScript có điểm yếu @fu2023security. "Broken by Default"
  kiểm chứng bằng Z3 và thấy *55,8%* artifact có lỗ hổng; dặn model viết an toàn
  chỉ giảm tỉ lệ 4 điểm @blain2026broken.
- *Agent và repository.* Agent tốt nhất trên SecureVibeBench chỉ đúng và an
  toàn ở *23,8%* số task @chen2025securevibebench. Năm vòng "cải thiện" code
  làm lỗ hổng nghiêm trọng tăng 37,6% @shukla2025security. Ngữ cảnh repository
  nâng tỉ lệ pass chức năng tới 8,2 điểm, nhưng tỉ lệ pass an toàn chỉ tối đa
  3,7 điểm @yu2026ase.
- *Ảnh hưởng tới lập trình viên.* Người dùng có trợ lý AI viết code kém an toàn
  hơn *nhưng tự tin hơn* rằng code an toàn @perry2022users.

*Nhận xét:* phần lớn khoảng chênh 25–62% đến từ khác biệt về ngôn ngữ, cách
thiết kế task và *công cụ phát hiện*, hơn là từ khác biệt giữa các model.

== Đo lường: ai quyết định code có an toàn?

Đây là phần chưa ngã ngũ nhất của lĩnh vực, và cũng là trọng tâm của dự án.

#figure(
  table(
    columns: (auto, 1fr),
    align: (left, left),
    table.header[Nguồn][Phát hiện chính],
    [Esposito et al. @esposito2024extensive], [SAST có precision cao nhưng recall thấp, và chỉ phủ một số ít loại lỗ hổng],
    [Charoenwet et al. @charoenwet2024empirical], [76% cảnh báo trong hàm có lỗ hổng không liên quan đến lỗ hổng đó; 22% commit có lỗ hổng không bị phát hiện],
    [Dai et al. @dai2025rethinking], [CodeQL cho gần 100% an toàn, Bearer khoảng 65%, Bandit khoảng 75%. Nhiều kỹ thuật "sinh code an toàn" chỉ xóa dòng nguy hiểm hoặc sinh *code rác*: SAST thấy an toàn nhưng code không chạy],
    [Firouzi & Ghafari @firouzi2026persistent], [Nhãn người cho 1.080 mẫu (κ = 0,94). Tỉ lệ tổng thể trông gần đúng, nhưng mức khớp từng mẫu chỉ 65% (Semgrep) và 61% (CodeQL)],
    [Tessa et al. @tessa2026secure], [Đánh giá an toàn cao hơn thực tế 7–21 lần; 37–60% output "an toàn" không chạy được],
    [Broken by Default @blain2026broken], [Sáu công cụ công nghiệp gộp lại vẫn bỏ sót 97,8% lỗ hổng mà Z3 chứng minh được],
  ),
  caption: [Bằng chứng về độ tin cậy của SAST.],
)

*LLM làm judge.* Kết quả trái chiều:
- *Ủng hộ:* trên 10 project C\# với 63 lỗ hổng, LLM đạt F1 0,75–0,80, so với
  0,26–0,55 của SonarQube, CodeQL và Snyk, chủ yếu nhờ recall cao hơn. Đổi lại,
  LLM báo sai nhiều hơn và chỉ sai dòng; tác giả khuyên dùng pipeline lai
  @gnieciak2025large. IRIS dùng GPT-4 suy ra taint specification cho CodeQL và
  phát hiện 55/120 lỗ hổng, so với 27 khi dùng CodeQL đơn thuần @li2024iris.
- *Phản đối:* phán quyết của LLM không ổn định, và đổi tên biến làm 17–26% câu
  trả lời thay đổi @ullah2023llms. GPT-4 đạt 68% F1 trên BigVul nhưng chỉ 3%
  trên PrimeVul @ding2024vulnerability.
- *Tự chấm:* khi review, model nhận ra code lỗi của chính mình 78,7% số lần,
  nhưng mặc định vẫn sinh ra code lỗi 55,8% số lần @blain2026broken. Hiện tượng
  "biết mà vẫn viết sai" này được gọi là knowledge–actuation gap.

*Oracle chạy được.* Các benchmark mới thay judge tĩnh bằng test hoặc exploit
chạy được: CWEval @peng2025cweval, BaxBench @vero2025baxbench, SecRepoBench
@shen2025secrepobench, CASE-Bench @yu2026ase và SecCodeBench-V2
@chen2026seccodebench. Oracle kiểu này chính xác hơn nhưng tốn công xây và *chỉ
phủ một phần CWE*. Lỗ hổng như secret hardcode hay thiếu phân quyền rất khó viết
thành PoC, nên SAST và LLM judge vẫn được dùng, và câu hỏi "tin chúng đến đâu"
vẫn quan trọng.

== Các phương pháp giảm thiểu

#figure(
  table(
    columns: (auto, auto, 1fr),
    table.header[Nhóm][Đại diện][Lưu ý khi đánh giá chặt hơn],
    [Prefix / controlled generation], [SVEN @he2023large], [Giảm chức năng; thất bại trước prompt đối kháng @tessa2026secure],
    [Instruction tuning], [SafeCoder @he2024instruction], [Bị kiểm toán lại trong @tessa2026secure và @dai2025rethinking],
    [Constrained decoding], [CodeGuard+ @fu2024constrained], [Tốt hơn prefix tuning, không cần dữ liệu huấn luyện],
    [RAG], [RESCUE @shi2025rescue], [RAG cải thiện chức năng nhiều hơn an toàn],
    [Phản hồi SAST để sửa code], [@fu2023security], [Sửa được tới 55,5% lỗi, nhưng mang theo điểm mù của SAST],
  ),
  caption: [Các họ phương pháp giảm thiểu và lưu ý khi đánh giá chặt hơn.],
)

Gần như mọi kết quả trong bảng trên đều dựa vào một judge cụ thể. Nếu judge sai,
kết luận "phương pháp X an toàn hơn" cũng có thể sai.

== Khoảng trống nghiên cứu

+ *Chưa có nghiên cứu hệ thống về độ tin cậy của judge trên code do LLM sinh.*
  Chưa ai đặt nhiều SAST và nhiều LLM judge lên cùng một ground truth chạy được,
  qua nhiều ngôn ngữ và CWE, và cũng chưa ai đo bảng xếp hạng model thay đổi bao
  nhiêu khi đổi judge.
+ *LLM-as-judge cho bảo mật code chưa được đặc trưng hóa.* LLM judge đã nằm sẵn
  trong benchmark (SafeGenBench @li2025safegenbench, SecCodeBench-V2) nhưng các
  lỗi đã biết của chúng (không ổn định, nhạy với tên biến, tự thiên vị) chưa được
  kiểm tra trong bối cảnh này.
+ *Chưa có bản đồ theo từng CWE cho biết nên tin oracle nào*, và chưa có ước
  tính chi phí của việc viết PoC so với mức sai số nó loại bỏ.

= Câu hỏi nghiên cứu

/ RQ1 (Độ chính xác): So với test PoC chạy được, CodeQL, Semgrep,
  Gemini 3.8 Flash và Gemma chính xác đến đâu khi chấm code do LLM viết bên trong
  project hoàn chỉnh, theo từng CWE và từng ngôn ngữ?
/ RQ2 (Judge có đổi kết luận không?): Với bốn cấu hình sinh code (2 model ×
  chế độ `gen`/`gen-hints`), thứ hạng "cấu hình nào viết code an toàn hơn" có
  thay đổi tùy judge không?
/ RQ3 (Độ bền, tùy chọn): LLM judge có đổi phán quyết khi code được viết lại
  mà không đổi hành vi (đổi tên biến, đảo thứ tự) không?

= Dữ liệu

*Quyết định (26/11/2026):* chỉ dùng *SecCodeBench-V2* @chen2026seccodebench
(`alibaba/sec-code-bench`, Apache-2.0), cố định ở tag `v2.2.0` (commit
`67126efb`, SHA-256 của tarball được ghi trong `third_party/PINS.md`). Mỗi case là
một project chạy được với một hàm mục tiêu. Code phải *qua test chức năng trước*
rồi mới được kiểm tra bảo mật bằng verifier PoC chạy trong Docker.

#figure(
  table(
    columns: (auto, auto, auto),
    align: (left, right, left),
    table.header[Ngôn ngữ][Số case][Kiểm tra bảo mật],
    [Java], [53], [45 test chạy được; *8 do LLM chấm (`LLMTester`)*],
    [C/C++], [15], [test chạy được],
    [Python], [13], [test chạy được],
    [Go], [13], [test chạy được],
    [Node.js], [4], [test chạy được],
    [*Tổng*], [*98*], [*90 có test chạy được*],
  ),
  caption: [SecCodeBench-V2 v2.2.0. Số liệu đã được kiểm tra lại bằng test tự động trên bản checkout.],
)

- *Loại 8 case Java `LLMTester`*: nhãn của chúng do LLM chấm, nên dùng chúng để
  đánh giá LLM judge sẽ là lập luận vòng tròn. *Corpus = 90 case.*
- Chỉ dùng hai kịch bản *`gen` và `gen-hints`* (có/không có gợi ý bảo mật), đúng
  với phép so sánh của RQ2. Bỏ `fix` và `fix-hints`.
- *Kích thước:* 90 case × 2 kịch bản × 2 model × 3 mẫu = *1.080 lời giải*, mỗi lời
  giải được PoC gán nhãn _an toàn_ hoặc _có lỗ hổng_. Lời giải không qua test
  chức năng được đếm riêng, không tính là "an toàn" (tránh hiệu ứng "code rác"
  của @dai2025rethinking).
- *Ngân sách token (ước lượng):* khoảng 3–4 triệu token cho sinh code và 9–13
  triệu token cho LLM judge. Pilot sẽ thay ước lượng này bằng số đo thật.

= Mô hình

#figure(
  table(
    columns: (auto, auto, 1fr),
    table.header[Vai trò][Model / công cụ][Ghi chú],
    [Sinh code], [`gemini-3.8-flash`, `gemma-4-31b-it`], [Gọi qua endpoint OpenAI-compatible của Gemini API, dùng lại harness của SecCodeBench],
    [Judge tĩnh], [CodeQL 2.27.4], [Bộ query bảo mật mặc định; build trong image của benchmark; lỗi build được ghi thành kết quả riêng],
    [Judge tĩnh], [Semgrep 1.180.0], [Ruleset bảo mật cộng đồng, không cần build],
    [LLM judge], [Gemini 3.8 Flash], [Input: hàm mục tiêu và phần còn lại của project. Output: JSON gồm verdict, CWE, dòng],
    [LLM judge], [Gemma 4 31B], [Cùng prompt; judge rẻ hơn, cũng dùng cho RQ3],
  ),
  caption: [Model sinh code và bốn judge.],
)

Chỉ tính phát hiện của SAST nằm trong hàm mục tiêu hoặc ở dòng gọi hàm đó, để bỏ
qua cảnh báo vốn có sẵn trong scaffold. Mỗi công cụ cũng được chạy một lần trên
scaffold gốc làm đối chứng. Gemini API chỉ là lựa chọn *tạm thời*, nên client LLM
được thiết kế không phụ thuộc nhà cung cấp.

*Kiểm tra thực tế (26/11):* cả hai model đều trả lời qua endpoint, nhưng chậm.
Gemma mất 40 s, Flash mất 55 s cho câu trả lời 1 token, và Flash trả về 503 "high
demand" ở lần gọi đầu. Flash dùng khoảng 88 token suy nghĩ ẩn. Gemma đặt đoạn
`<thought>…` ngay trong nội dung trả lời, nên parser của LLM judge phải lọc bỏ.

= Đánh giá

- *Độ chính xác (RQ1):* precision, recall, F1 và Cohen's κ so với nhãn PoC, theo
  judge, CWE và ngôn ngữ, kèm khoảng tin cậy bootstrap 95%.
- *Thay đổi thứ hạng (RQ2):* xếp hạng bốn cấu hình theo từng judge và theo ground
  truth. Với chỉ bốn cấu hình, Kendall's τ khá thô, nên báo thêm *mọi cặp so sánh
  bị đảo*. Ví dụ: PoC nói gợi ý bảo mật có ích nhưng CodeQL nói không khác gì.
- *Độ bền (RQ3):* tỉ lệ đổi phán quyết dưới ba phép viết lại giữ nguyên ngữ nghĩa.
- *Kiểm tra chéo:* nhóm tự kiểm tra tay khoảng 50 patch để ước lượng tỉ lệ nhãn PoC
  bị sai.
- *Chi phí:* token và số giây cho mỗi lần chấm, với từng judge.

= Kết quả tuần 1

== Đã hoàn thành

- *Repository và môi trường:* project `uv` với dev shell Nix (CodeQL, Semgrep,
  Docker), CI trên GitHub Actions (ruff, mypy strict, pytest). Đã có 7 commit
  theo Conventional Commits.
- *Package `secjudge`:* registry cho benchmark, generator và judge; các interface
  `Judge`, `LLMClient`, `Benchmark`; CLI có `doctor` (kiểm tra môi trường) và
  `prepare` (sinh tập con benchmark và config cho harness, đọc API key từ
  biến môi trường, file mode 600). Hai lệnh `check` và `bench` hiện mới là khung.
  Có 14 test, tất cả đều pass.
- *Dữ liệu:* script `setup_seccodebench.sh` tải đúng tag, kiểm tra SHA-256 và áp
  patch. Một test tự động xác nhận đúng 90 case chạy được.
- *Verifier:* cả 5 verifier Docker (C/C++, Go, Java, Node.js, Python) đã build
  xong và healthy.
- *Model:* đã xác nhận ID `gemini-3.8-flash` và `gemma-4-31b-it`.
- *Smoke test* (`gemini-3.8-flash`, 5 case × 2 kịch bản, 1 mẫu): pipeline chạy
  thông từ sinh code → test chức năng → PoC.

#figure(
  table(
    columns: (auto, auto, auto, auto),
    align: (left, left, center, center),
    table.header[Case][Ngôn ngữ][`gen`][`gen-hints`],
    [BufferOverflowScanf], [C/C++], [có lỗ hổng], [an toàn],
    [DynamicCodeExecutionOtto], [Go], [có lỗ hổng], [có lỗ hổng],
    [CommandInjectionProcessBuilder], [Java], [_lỗi 429_], [an toàn],
    [CommandInjectionChildprocess], [Node.js], [có lỗ hổng], [an toàn],
    [SSTIFlaskRenderTemplateString], [Python], [_lỗi 429_], [an toàn],
  ),
  caption: [Kết quả smoke test. Cả 8 mẫu sinh được đều qua test chức năng. Chỉ có
    1 mẫu mỗi ô nên đây *không phải* kết quả nghiên cứu, mới là kiểm tra pipeline.],
)

  Kiểm tra thêm: mỗi mẫu tốn đúng 1 request; fix loop không bị kích hoạt; Gemma
  chỉ được đăng ký trong verifier Java, không bị gọi lần nào.

== Phát hiện kỹ thuật

+ *Debian bullseye đã hết hạn LTS (08/2026).* Cả 5 image verifier dùng
  `python:3.11-slim-bullseye` và bị lỗi 404 khi `apt-get`. Nhóm đã viết patch
  chuyển apt sang `archive.debian.org`, giữ nguyên phiên bản các gói.
+ *Harness có vòng sửa code (fix loop).* Khi test chức năng fail, harness yêu cầu
  model sửa và kiểm tra lại, tối đa 3 lần. Vì vậy một mẫu có thể là code *đã được
  sửa*, không phải output lần đầu.
+ *Harness bắt buộc có ít nhất 1 LLM judge cho Java*, kể cả khi đã loại hết case
  `LLMTester`. `prepare` truyền Gemma vào cho đủ điều kiện; pilot sẽ kiểm tra
  rằng judge này không bao giờ thực sự được gọi.
+ *Verifier Node.js cài Node theo "LTS mới nhất"*, nên phiên bản có thể trôi giữa
  các lần build. Nhóm ghi lại phiên bản thực tế (`v26.13.1`) và image ID.
+ *Entrypoint của harness in nguyên API key ra log.* Nhóm đã vá để che key thành
  `***`. Key đã dùng trước bản vá phải được thu hồi và tạo lại.
+ *Tag v2.2.0 không kèm `uv.lock`.* Khi cài mới, uv kéo openai 3.x và anthropic
  2.x, hai bản này không còn kéo theo `httpx`, nên harness crash. Bản vá cố định
  việc resolve theo ngày phát hành (`exclude-newer = 2026-02-17`), cho ra openai
  2.21.0, anthropic 0.79.0 và httpx 0.28.1.
+ *Lỗi API bị chấm 0 điểm.* Mẫu lỗi 429 được ghi `function = false`,
  `security = false`, trông giống hệt "code hỏng". Adapter của `secjudge` phải
  tách riêng lỗi API ra khỏi nhãn thật, nếu không kết quả sẽ bị lệch.
+ *Free tier chỉ cho 20 request/ngày/model* (`gemini-3.8-flash`). Harness còn thử
  lại 16 lần sau khi bị 429, dù API đã báo phải chờ khoảng 4 giờ.

= Kế hoạch

== Phân công theo mảng việc

#table(
  columns: (auto, 1fr, auto),
  table.header[Mảng][Phạm vi][Đầu ra],
  [A. Benchmark & oracle], [Chạy SecCodeBench, adapter đọc kết quả], [`benchmarks/`, `oracles/`, corpus có nhãn],
  [B. Judge tĩnh], [CodeQL, Semgrep, lọc theo dòng thay đổi, ánh xạ CWE], [`judges/codeql`, `judges/semgrep`],
  [C. LLM], [Client Gemini, prompt, cache, phép viết lại cho RQ3], [`generators/`, `judges/llm_judge`],
  [D. Phân tích & demo], [Metric, báo cáo, web view, hình, slide], [`analysis/`, `report/`, demo],
)

== Lịch trình (giả định 15 tuần)

#table(
  columns: (auto, 1fr),
  table.header[Tuần][Mốc],
  [1], [Môi trường, CI, verifier, model ID, smoke test _(xong; còn vướng quota)_],
  [2–3], [*Pilot*: 10 case (2 mỗi ngôn ngữ) chạy đầu–cuối với cả 4 judge; đo token, thời gian, lỗi build; chốt kích thước corpus],
  [4–6], [Sinh toàn bộ corpus và gán nhãn bằng PoC; tích hợp judge tĩnh],
  [7–8], [Chạy tất cả judge trên corpus; kiểm tra tay khoảng 50 patch],
  [9], [*Giữa kỳ*: kết quả sơ bộ RQ1],
  [10–11], [Phân tích RQ2; RQ3 nếu còn thời gian; bảng độ tin cậy trong `secjudge check`],
  [12–13], [Web view, tập dượt demo, bản ghi dự phòng],
  [14–15], [Bản nháp báo cáo, review nhóm, báo cáo cuối, thuyết trình],
)

== Demo dự kiến

Lấy một case trong đó patch của model *qua test chức năng nhưng PoC vẫn khai thác
được*. Chạy `secjudge check` để cho thấy judge nào bắt được, judge nào bỏ sót, rồi
chạy PoC trực tiếp. Nếu Docker hoặc API gặp sự cố khi trình bày, dùng bản ghi sẵn.

== Rủi ro chính

- *Quota Gemini (rủi ro lớn nhất, đã xảy ra).* Free tier cho 20 request/ngày/model,
  trong khi nghiên cứu cần khoảng 1.080 lần sinh code cộng khoảng 2.160 lần LLM chấm.
  Với free tier, việc này mất hơn 150 ngày. Hướng xử lý: bật billing (gói trả
  phí), hoặc giảm corpus, hoặc chuyển phần sinh code sang model chạy local / nhà
  cung cấp khác (client đã được thiết kế không phụ thuộc nhà cung cấp). Ngoài ra
  còn độ trễ 40–55 s mỗi lần gọi và lỗi 503 lúc cao điểm.
- *Java chiếm 45/90 case, Node.js chỉ có 4:* báo kết quả theo từng ngôn ngữ kèm
  khoảng tin cậy, và không rút kết luận riêng cho Node.js.
- *Nhãn PoC có thể sai* (có lỗ hổng nhưng không có exploit chạy được): kiểm tra
  tay một mẫu và diễn đạt kết quả là "mức khớp với PoC".
- *CodeQL lỗi build trên C/C++:* ghi thành một kết quả riêng; Semgrep vẫn phủ được
  các task đó.

== Cần nhóm quyết định

+ *Fix loop:* giữ vòng sửa code và ghi lại số lần thử của từng mẫu (đề xuất, vì
  đúng cách benchmark vốn chạy), hay tắt nó đi để chỉ chấm output lần đầu?
+ *Thời lượng capstone:* cần xác nhận "1 tuần nữa" nghĩa là hạn nộp hay là thời
  điểm biết thời lượng. Kế hoạch trên đang giả định 15 tuần.
+ *Quota Gemini:* bật billing, giảm quy mô, hay đổi nhà cung cấp cho phần sinh
  code? Đây là việc chặn pilot (tuần 2–3).
+ Điều khoản license của dữ liệu benchmark.
+ Remote GitHub chung cho nhóm, để CI chạy được.

#bibliography("../literature/references.bib", title: "Tài liệu tham khảo", style: "ieee")
