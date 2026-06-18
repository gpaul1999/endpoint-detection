# DEVLOG.md — Development Log

> Ghi lại những gì đã làm theo ngày.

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
- Chưa chạy `mvn compile` để verify — cần Maven cài sẵn
