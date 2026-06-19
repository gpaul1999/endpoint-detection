# DEVLOG.md — Development Log

> Ghi lại những gì đã làm theo ngày.

---

## 2026-06-20

### ✅ Completed
- Thêm REST API + web dashboard với SSE live updates (Javalin 6)
- `EndpointRegistry`: thêm listener callback để stream endpoint realtime
- `Orchestrator`: nhận external registry, `outputPath` nullable (bỏ qua report generation nếu null)
- `ScanJob`, `ScanJobManager`: quản lý background scan jobs
- `ApiServer`: `POST /api/scans`, `GET /api/scans`, `GET /api/scans/{id}`, `GET /api/scans/{id}/stream` (SSE)
- `ServeCommand` (Picocli subcommand): `endpoint-hunter serve --port 7070`
- Dashboard HTML: dark theme, live endpoint table filter/sort, SSE live feed, risk stats

### 📝 Notes
- SSE stream gửi existing endpoints ngay khi connect, sau đó push real-time khi có mới
- Chạy: `.\gradlew.bat bootRun` → mở `http://localhost:7171`

### 🐛 Bug fixes (WebCrawlerModule + JsAnalyzerModule)
- `resolveUrl`: `getHost()` → `getAuthority()` — fix mất port trong URL (localhost:7171 vs localhost)
- Thêm `EventSource` vào FETCH_URL pattern — extract SSE endpoint URLs
- Thêm `FETCH_TEMPLATE` pattern — normalize template literals `${id}` → `{id}`
- `JsAnalyzerModule`: thêm `analyzeHtmlInlineScripts()` — parse `<script>` inline trong HTML, không chỉ file `.js` ngoài

---

## 2026-06-19

### ✅ Completed
- Migrate build system từ Maven sang Gradle (build.gradle + settings.gradle + Gradle wrapper đã có sẵn)
- Xóa `target/` directory (Maven build output)
- Cập nhật `CLAUDE.md`: build tool, project structure, module status

---

## 2026-06-18

### ✅ Completed
- Đọc spec `docs/endpoint-hunter-spec.md` và implement toàn bộ project từ đầu
- Tạo `pom.xml` với đầy đủ dependencies (OkHttp, Jsoup, Java-WebSocket, gRPC, Picocli, Jackson, Thymeleaf, Logback)
- Data model: `Endpoint` record, `EndpointSource`, `AuthRequirement`, `RiskLevel` enums
- Core: `ScanConfig`, `EndpointRegistry` (ConcurrentHashMap + SHA-256 dedup key), `Orchestrator`
- 5 modules: `PassiveReconModule`, `WebCrawlerModule`, `JsAnalyzerModule`, `FuzzerModule`, `ProtocolScannerModule`
- `Aggregator` + `UrlNormalizer` (normalize URL: lowercase, remove default ports, sort query params, decode percent-encoding)
- `RiskClassifier` với 8 heuristic rules từ spec
- Report generators: `JsonReportGenerator`, `MarkdownReportGenerator`, `HtmlReportGenerator` (Thymeleaf, sortable/filterable table)
- CLI: `CliCommand` (Picocli) + `Main`
- Resources: bundled wordlists, Thymeleaf HTML template, logback config
- Unit tests: `UrlNormalizerTest` (7 test cases)
- Cập nhật `CLAUDE.md` với thông tin project thực tế

### 📝 Notes
- gRPC detection dùng OkHttp HTTP/2 probe thay vì grpc-java stubs (tránh phức tạp proto compilation)
- Playwright và jsluice là best-effort subprocesses — fail gracefully nếu không có
- Bundled wordlists là placeholder nhỏ — production nên dùng SecLists qua `-w` flag
- Gradle wrapper tự download Gradle 8.7 lần đầu (~30s), các lần sau cached
- Wayback Machine + crt.sh hay timeout từ mạng dân dụng — bình thường, tăng `--timeout` hoặc dùng proxy
- Commit đầu tiên: `d47af65`
