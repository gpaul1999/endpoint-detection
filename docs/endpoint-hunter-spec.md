# Endpoint Hunter — Technical Specification

**Version:** 1.0.0  
**Status:** Draft  
**Stack:** Java 17+, Maven

---

## 1. Overview

Endpoint Hunter is a modular reconnaissance tool for discovering HTTP and non-HTTP endpoints of a target web application. Designed for use in authorized bug bounty and penetration testing engagements.

**Primary goals:**
- Maximum endpoint coverage across passive, active, and protocol layers
- Concurrent execution across all modules
- Structured, deduplicated output suitable for downstream analysis

---

## 2. Architecture

```
Target URL
    │
    ▼
Orchestrator          ← configures & schedules all modules
    │
    ├── PassiveReconModule
    ├── WebCrawlerModule
    ├── JsAnalyzerModule
    ├── FuzzerModule
    └── ProtocolScannerModule
    │
    ▼
Aggregator            ← merge + deduplicate
    │
    ▼
RiskClassifier        ← tag and score each endpoint
    │
    ▼
ReportGenerator       ← JSON / HTML / Markdown output
```

All modules implement `ReconModule` and run concurrently via `ExecutorService`. Results are streamed into a thread-safe `EndpointRegistry`.

---

## 3. Data Model

### 3.1 `Endpoint`

```java
public record Endpoint(
    String url,                  // Normalized, absolute URL
    String method,               // HTTP method or "WS" / "GRAPHQL" / "GRPC"
    EndpointSource source,       // Which module discovered it
    HttpStatus statusCode,       // Nullable — populated post-probe
    AuthRequirement auth,        // NONE | REQUIRED | UNKNOWN
    RiskLevel risk,              // LOW | MEDIUM | HIGH | CRITICAL
    Map<String, String> meta,    // Arbitrary module-specific metadata
    Instant discoveredAt
) {}
```

### 3.2 Enums

```java
enum EndpointSource { PASSIVE, CRAWLER, JS_ANALYSIS, FUZZER, PROTOCOL_SCAN }
enum AuthRequirement { NONE, REQUIRED, UNKNOWN }
enum RiskLevel { LOW, MEDIUM, HIGH, CRITICAL }
```

### 3.3 `ScanConfig`

```java
public record ScanConfig(
    String targetUrl,
    int crawlDepth,              // Default: 3
    int threadPoolSize,          // Default: 20
    int requestTimeoutMs,        // Default: 5000
    List<String> wordlists,      // Paths to fuzzing wordlists
    List<String> cookies,        // Session cookies for authenticated scans
    Map<String, String> headers, // Custom headers (e.g. Authorization)
    boolean followRedirects,
    boolean scanSubdomains,
    Set<ModuleType> enabledModules,
    OutputFormat outputFormat
) {}
```

---

## 4. Module Specifications

### 4.1 PassiveReconModule

Collects endpoints without sending requests to the target.

**Sources:**
- Wayback Machine CDX API: `http://web.archive.org/cdx/search/cdx?url={target}/*&output=json&fl=original&collapse=urlkey`
- Certificate Transparency: `https://crt.sh/?q=%.{domain}&output=json`
- OTX AlienVault: `https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list`
- Google Dorking queries (via configurable search API key)

**Output:** Raw URL strings, normalized and deduplicated before registration.

**Key dependency:** `OkHttp` for external API calls.

---

### 4.2 WebCrawlerModule

BFS/DFS crawler with configurable depth.

**Extracts from:**
- `<a href>`, `<form action>`, `<script src>`, `<link href>`, `<img src>`
- `fetch()`, `axios`, `XMLHttpRequest` calls in inline scripts (regex-based)
- Redirect chains (301/302 Location headers)
- `robots.txt` and `sitemap.xml` at root

**Behavior:**
- Respects `ScanConfig.crawlDepth`
- Skips out-of-scope domains unless `scanSubdomains = true`
- Uses `Jsoup` for HTML parsing
- Spawns a headless browser subprocess (Playwright CLI) for JS-rendered pages when static HTML yields < 10 links

**Scope enforcement:**
```java
boolean inScope(String url, String target) {
    URI uri = URI.create(url);
    return uri.getHost().equals(URI.create(target).getHost())
        || (config.scanSubdomains() && uri.getHost().endsWith("." + baseDomain));
}
```

---

### 4.3 JsAnalyzerModule

Static analysis of JavaScript files to extract hidden API endpoints.

**Pipeline:**
1. Collect all `<script src>` URLs from crawler output
2. Download each JS file
3. Apply regex extraction patterns:

```java
static final List<Pattern> PATTERNS = List.of(
    Pattern.compile("[\"'`](/[a-zA-Z0-9/_\\-]{2,})[\"'`]"),
    Pattern.compile("https?://[\\w.\\-]+(/[\\w/\\-_%=&?#.]+)"),
    Pattern.compile("path:\\s*[\"'`](/[^\"'`]+)[\"'`]"),
    Pattern.compile("url:\\s*[\"'`](/[^\"'`]+)[\"'`]"),
    Pattern.compile("endpoint:\\s*[\"'`](/[^\"'`]+)[\"'`]")
);
```

4. For webpack bundles: invoke `jsluice` subprocess if available, fall back to regex
5. Bonus: flag any matches for `api_key`, `secret`, `password`, `token` as `RiskLevel.CRITICAL`

**Output:** Endpoint records tagged `source = JS_ANALYSIS`.

---

### 4.4 FuzzerModule

Dictionary-based path discovery.

**Default wordlists (bundled):**
- `SecLists/Discovery/Web-Content/api/objects.txt`
- `SecLists/Discovery/Web-Content/common.txt`
- `SecLists/Discovery/Web-Content/raft-medium-directories.txt`

**Request strategy:**
- Method: `GET` by default; optionally also `POST` per config
- Interesting status codes: `200, 201, 204, 301, 302, 401, 403, 405`
- 403 responses are flagged — not skipped — and marked for bypass attempt
- Rate limiting: configurable delay between requests (default 50ms)
- Thread count: isolated pool capped at `config.threadPoolSize / 2` to avoid saturating target

**403 bypass attempts** (per flagged endpoint):
```
X-Original-URL: /flagged-path
X-Rewrite-URL: /flagged-path
X-Forwarded-For: 127.0.0.1
```

**API versioning probe:** For each discovered path under `/api/vN/`, also probe `/api/v{N-1}/` and `/api/v{N+1}/`.

---

### 4.5 ProtocolScannerModule

Discovers non-HTTP endpoints.

**WebSocket:**
- Upgrade any discovered HTTP endpoint to `ws://` / `wss://` using `Java-WebSocket`
- Record as connected if handshake succeeds
- Probe common WS paths: `/ws`, `/websocket`, `/socket`, `/live`

**GraphQL:**
- Probe common paths: `/graphql`, `/gql`, `/api/graphql`, `/v1/graphql`, `/query`
- On 200 response, send introspection query:
```json
{ "query": "{ __schema { types { name } } }" }
```
- Parse schema and register each type's fields as sub-endpoints

**gRPC:**
- Attempt HTTP/2 connection on target host port 443 and 50051
- Send `grpc.reflection.v1alpha.ServerReflection` request via `grpc-java`
- Register discovered service methods as endpoints

---

## 5. Aggregator & Deduplicator

**Deduplication key:** `SHA-256(normalize(url) + method)`

**Normalization rules:**
- Lowercase scheme and host
- Remove default ports (`:80`, `:443`)
- Sort query parameters alphabetically
- Strip trailing slash (except root `/`)
- Decode percent-encoding where safe

**Merge strategy:** When duplicate keys are found, merge metadata from both records and retain the higher `RiskLevel`.

---

## 6. RiskClassifier

Scores each endpoint post-aggregation based on heuristics:

| Condition | Risk bump |
|---|---|
| Contains `admin`, `internal`, `staff`, `debug` | HIGH |
| Auth required but returns 200 without cookie | CRITICAL |
| Exposes version number in response | MEDIUM |
| GraphQL introspection enabled | HIGH |
| Credential-like string found in JS | CRITICAL |
| 403 bypassed successfully | CRITICAL |
| Deprecated API version responds | HIGH |
| `/_git/`, `/.env`, `/backup` accessible | CRITICAL |

---

## 7. ReportGenerator

Generates output in one or more formats from `EndpointRegistry`.

**JSON schema:**
```json
{
  "scan": {
    "target": "https://example.com",
    "startedAt": "2026-06-18T10:00:00Z",
    "completedAt": "2026-06-18T10:12:34Z",
    "totalDiscovered": 312,
    "uniqueEndpoints": 289
  },
  "endpoints": [
    {
      "url": "https://example.com/api/v1/users",
      "method": "GET",
      "source": "JS_ANALYSIS",
      "statusCode": 200,
      "auth": "REQUIRED",
      "risk": "HIGH",
      "meta": { "foundIn": "app.bundle.js", "line": "4821" }
    }
  ]
}
```

**Markdown report:** Groups endpoints by `RiskLevel` (CRITICAL → HIGH → MEDIUM → LOW), includes summary table and module breakdown.

**HTML report:** Sortable/filterable table using a single-file template (Thymeleaf). No external CDN dependencies.

---

## 8. Concurrency Model

```
Orchestrator
    │
    ├── moduleExecutor: FixedThreadPool(config.threadPoolSize)
    │       └── One Future<List<Endpoint>> per module
    │
    └── probeExecutor: FixedThreadPool(config.threadPoolSize / 2)
            └── Used by FuzzerModule and ProtocolScannerModule
                for per-endpoint HTTP probes
```

`EndpointRegistry` uses `ConcurrentHashMap` keyed by deduplication hash. Modules call `registry.register(endpoint)` at any time during scan.

Orchestrator calls `CompletableFuture.allOf(...)` on all module futures, then triggers Aggregator → Classifier → ReportGenerator in sequence.

---

## 9. CLI Interface (Picocli)

```
Usage: endpoint-hunter [OPTIONS] <target>

Arguments:
  <target>              Target base URL (e.g. https://example.com)

Options:
  -d, --depth INT       Crawl depth [default: 3]
  -t, --threads INT     Thread pool size [default: 20]
  -w, --wordlist PATH   Additional wordlist (repeatable)
  -c, --cookie STR      Cookie header value
  -H, --header STR      Custom header, format: "Name: Value" (repeatable)
  -m, --module STR      Enable specific module only (repeatable)
                        Values: passive, crawler, js, fuzzer, protocol
  -o, --output PATH     Output file path [default: ./report]
  -f, --format STR      Output format: json|markdown|html|all [default: json]
  --timeout INT         Request timeout in ms [default: 5000]
  --no-subdomains       Disable subdomain scanning
  -v, --verbose         Verbose logging
  --version             Print version
```

**Example:**
```bash
java -jar endpoint-hunter.jar \
  --depth 5 \
  --threads 30 \
  --wordlist /opt/SecLists/Discovery/Web-Content/api/objects.txt \
  --cookie "session=abc123" \
  --format all \
  --output ./reports/target \
  https://target.example.com
```

---

## 10. Project Structure

```
endpoint-hunter/
├── src/main/java/io/endpointhunter/
│   ├── Main.java
│   ├── cli/
│   │   └── CliCommand.java           # Picocli entry point
│   ├── core/
│   │   ├── Orchestrator.java
│   │   ├── ScanConfig.java
│   │   └── EndpointRegistry.java     # ConcurrentHashMap wrapper
│   ├── model/
│   │   ├── Endpoint.java
│   │   ├── EndpointSource.java
│   │   ├── AuthRequirement.java
│   │   └── RiskLevel.java
│   ├── modules/
│   │   ├── ReconModule.java          # Interface
│   │   ├── PassiveReconModule.java
│   │   ├── WebCrawlerModule.java
│   │   ├── JsAnalyzerModule.java
│   │   ├── FuzzerModule.java
│   │   └── ProtocolScannerModule.java
│   ├── aggregator/
│   │   ├── Aggregator.java
│   │   └── UrlNormalizer.java
│   ├── classifier/
│   │   └── RiskClassifier.java
│   └── report/
│       ├── ReportGenerator.java      # Interface
│       ├── JsonReportGenerator.java
│       ├── MarkdownReportGenerator.java
│       └── HtmlReportGenerator.java
├── src/main/resources/
│   ├── wordlists/                    # Bundled default wordlists
│   └── templates/report.html         # Thymeleaf template
├── src/test/java/io/endpointhunter/
│   └── modules/                      # Unit tests per module
└── pom.xml
```

---

## 11. Dependencies (Maven)

```xml
<!-- HTTP client -->
<dependency>
  <groupId>com.squareup.okhttp3</groupId>
  <artifactId>okhttp</artifactId>
  <version>4.12.0</version>
</dependency>

<!-- HTML parsing -->
<dependency>
  <groupId>org.jsoup</groupId>
  <artifactId>jsoup</artifactId>
  <version>1.17.2</version>
</dependency>

<!-- WebSocket -->
<dependency>
  <groupId>org.java-websocket</groupId>
  <artifactId>Java-WebSocket</artifactId>
  <version>1.5.6</version>
</dependency>

<!-- gRPC -->
<dependency>
  <groupId>io.grpc</groupId>
  <artifactId>grpc-netty-shaded</artifactId>
  <version>1.63.0</version>
</dependency>
<dependency>
  <groupId>io.grpc</groupId>
  <artifactId>grpc-protobuf</artifactId>
  <version>1.63.0</version>
</dependency>

<!-- CLI -->
<dependency>
  <groupId>info.picocli</groupId>
  <artifactId>picocli</artifactId>
  <version>4.7.5</version>
</dependency>

<!-- JSON -->
<dependency>
  <groupId>com.fasterxml.jackson.core</groupId>
  <artifactId>jackson-databind</artifactId>
  <version>2.17.0</version>
</dependency>

<!-- HTML report templating -->
<dependency>
  <groupId>org.thymeleaf</groupId>
  <artifactId>thymeleaf</artifactId>
  <version>3.1.2.RELEASE</version>
</dependency>

<!-- Logging -->
<dependency>
  <groupId>org.slf4j</groupId>
  <artifactId>slf4j-api</artifactId>
  <version>2.0.13</version>
</dependency>
<dependency>
  <groupId>ch.qos.logback</groupId>
  <artifactId>logback-classic</artifactId>
  <version>1.5.6</version>
</dependency>
```

---

## 12. Module Interface Contract

```java
public interface ReconModule {
    ModuleType type();
    List<Endpoint> run(ScanConfig config, EndpointRegistry registry) throws Exception;
}
```

Each module must:
- Be stateless — all state passed via `ScanConfig`
- Register results incrementally via `registry.register()` during execution
- Also return the full list at completion (for testing)
- Throw only checked exceptions; `Orchestrator` handles recovery per-module

---

## 13. Out of Scope (v1.0)

- Authenticated scan flows beyond static cookie/header injection
- Active vulnerability testing (SQLi, XSS, etc.) — discovery only
- Browser automation beyond Playwright subprocess for JS rendering
- Cloud storage enumeration (S3, GCS buckets)
- Mobile APK decompilation — planned for v1.1

---

## 14. Legal Notice

This tool is intended for use only against systems where explicit written authorization has been granted. Unauthorized scanning may violate applicable laws including the Computer Fraud and Abuse Act (CFAA) and equivalent statutes. The authors assume no liability for misuse.
