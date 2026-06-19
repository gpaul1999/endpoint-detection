# CLAUDE.md — Endpoint Hunter

> Claude đọc file này đầu mỗi session. Cập nhật sau mỗi thay đổi lớn.

---

## 1. Project Overview

| Field | Value |
|---|---|
| **Project name** | Endpoint Hunter |
| **Description** | Modular recon tool for discovering HTTP and non-HTTP endpoints. Dùng cho authorized bug bounty / pentest. |
| **Domain** | Security tooling / Offensive security |
| **Stage** | MVP — đang implement từ spec |

---

## 2. Tech Stack

```
Language:   Java 17+
Build:      Gradle 8.x (fat jar via Shadow plugin 8.1.1)
HTTP:       OkHttp 4.12.0
HTML parse: Jsoup 1.17.2
WebSocket:  Java-WebSocket 1.5.6
gRPC:       grpc-netty-shaded + grpc-protobuf 1.63.0
CLI:        Picocli 4.7.5
JSON:       Jackson 2.17.0 + jackson-datatype-jsr310
Template:   Thymeleaf 3.1.2 (HTML report, no external CDN)
API server: Javalin 6.3.0 (REST + SSE, bundles Jetty)
Logging:    SLF4J + Logback
Testing:    JUnit Jupiter 5.10.2
```

---

## 3. Project Structure

```
endpoint-hunter/
├── src/main/java/io/endpointhunter/
│   ├── Main.java
│   ├── cli/
│   │   ├── CliCommand.java
│   │   └── ServeCommand.java
│   ├── api/
│   │   ├── ApiServer.java
│   │   ├── ScanJob.java
│   │   └── ScanJobManager.java
│   ├── core/
│   │   ├── Orchestrator.java
│   │   ├── ScanConfig.java
│   │   └── EndpointRegistry.java
│   ├── model/
│   │   ├── Endpoint.java
│   │   ├── EndpointSource.java
│   │   ├── AuthRequirement.java
│   │   └── RiskLevel.java
│   ├── modules/
│   │   ├── ReconModule.java (interface)
│   │   ├── ModuleType.java
│   │   ├── PassiveReconModule.java
│   │   ├── WebCrawlerModule.java
│   │   ├── JsAnalyzerModule.java
│   │   ├── FuzzerModule.java
│   │   └── ProtocolScannerModule.java
│   ├── aggregator/
│   │   ├── Aggregator.java
│   │   └── UrlNormalizer.java
│   ├── classifier/RiskClassifier.java
│   └── report/
│       ├── ReportGenerator.java (interface + ScanMeta record)
│       ├── OutputFormat.java
│       ├── JsonReportGenerator.java
│       ├── MarkdownReportGenerator.java
│       └── HtmlReportGenerator.java
├── src/main/resources/
│   ├── wordlists/common.txt
│   ├── wordlists/api-objects.txt
│   ├── templates/report.html
│   ├── static/index.html          ← dashboard
│   └── logback.xml
├── src/test/java/io/endpointhunter/
│   └── aggregator/UrlNormalizerTest.java
├── docs/endpoint-hunter-spec.md
├── build.gradle
├── settings.gradle
├── gradlew
└── gradlew.bat
```

---

## 4. Architecture Decisions

- **Concurrency**: Orchestrator dùng `FixedThreadPool(config.threadPoolSize)` cho modules, Fuzzer dùng pool riêng `threadPoolSize/2`
- **Dedup key**: `SHA-256(normalize(url) + "|" + method)` trong `EndpointRegistry` (ConcurrentHashMap)
- **Merge**: Khi duplicate, giữ RiskLevel cao hơn + merge metadata
- **gRPC detection**: Dùng OkHttp HTTP/2 probe thay vì grpc-java stubs (tránh phức tạp proto compilation)
- **Modules stateless**: Mọi state qua `ScanConfig`, kết quả incremental qua `registry.register()`
- **Report**: `ReportGenerator` interface với nested `ScanMeta` record

---

## 5. Module Status

| Module | Status | Notes |
|---|---|---|
| build.gradle | ✅ | All deps from spec, Shadow plugin for fat jar |
| Data model | ✅ | Endpoint record + enums |
| Core (Orchestrator, Registry, ScanConfig) | ✅ | |
| PassiveReconModule | ✅ | Wayback + crt.sh + OTX |
| WebCrawlerModule | ✅ | BFS + Jsoup + Playwright fallback |
| JsAnalyzerModule | ✅ | Regex + jsluice subprocess |
| FuzzerModule | ✅ | Wordlist + 403 bypass + API versioning |
| ProtocolScannerModule | ✅ | WS + GraphQL + gRPC probe |
| Aggregator + UrlNormalizer | ✅ | |
| RiskClassifier | ✅ | 8 heuristic rules từ spec |
| ReportGenerator (JSON/MD/HTML) | ✅ | HTML dùng Thymeleaf |
| CLI (Picocli) | ✅ | Tất cả flags từ spec |
| REST API + Dashboard | ✅ | Javalin 6, SSE live updates, `serve` subcommand |

---

## 6. Known Issues / Notes

- gRPC reflection dùng OkHttp HTTP/2 probe (không dùng grpc-java stubs) — đủ để detect, không list services
- Playwright integration là best-effort — nếu không có `npx playwright` thì bỏ qua
- jsluice subprocess cũng best-effort — fallback về regex nếu không có
- Bundled wordlists là placeholder nhỏ — user nên cung cấp SecLists paths qua `-w`
