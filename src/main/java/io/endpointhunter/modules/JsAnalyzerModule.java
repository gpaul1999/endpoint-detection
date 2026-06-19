package io.endpointhunter.modules;

import io.endpointhunter.core.EndpointRegistry;
import io.endpointhunter.core.ScanConfig;
import io.endpointhunter.model.AuthRequirement;
import io.endpointhunter.model.Endpoint;
import io.endpointhunter.model.EndpointSource;
import io.endpointhunter.model.RiskLevel;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class JsAnalyzerModule implements ReconModule {
    private static final Logger log = LoggerFactory.getLogger(JsAnalyzerModule.class);

    static final List<Pattern> PATTERNS = List.of(
        Pattern.compile("[\"'`](/[a-zA-Z0-9/_\\-]{2,})[\"'`]"),
        Pattern.compile("https?://[\\w.\\-]+(/[\\w/\\-_%=&?#.]+)"),
        Pattern.compile("path:\\s*[\"'`](/[^\"'`]+)[\"'`]"),
        Pattern.compile("url:\\s*[\"'`](/[^\"'`]+)[\"'`]"),
        Pattern.compile("endpoint:\\s*[\"'`](/[^\"'`]+)[\"'`]")
    );

    private static final Pattern SENSITIVE = Pattern.compile(
        "(?i)(api_key|secret|password|token)\\s*[:=]\\s*[\"'`][^\"'`]{8,}[\"'`]");

    @Override
    public ModuleType type() {
        return ModuleType.JS_ANALYSIS;
    }

    @Override
    public List<Endpoint> run(ScanConfig config, EndpointRegistry registry) throws Exception {
        OkHttpClient client = new OkHttpClient.Builder()
            .connectTimeout(config.requestTimeoutMs(), TimeUnit.MILLISECONDS)
            .readTimeout(config.requestTimeoutMs(), TimeUnit.MILLISECONDS)
            .build();

        URI base = URI.create(config.targetUrl());
        String baseAuthority = base.getAuthority(); // host:port
        String scheme = base.getScheme();

        // Analyze external .js files discovered by crawler
        List<String> jsUrls = registry.all().stream()
            .map(Endpoint::url)
            .filter(url -> url.endsWith(".js") || url.contains(".js?"))
            .distinct()
            .toList();

        // Also analyze HTML pages for inline scripts
        List<String> htmlUrls = registry.all().stream()
            .map(Endpoint::url)
            .filter(url -> !url.endsWith(".js") && !url.contains(".js?")
                && !url.matches(".*\\.(css|png|jpg|gif|ico|woff|svg)(\\?.*)?$"))
            .distinct()
            .toList();

        List<Endpoint> results = new ArrayList<>();

        for (String jsUrl : jsUrls) {
            try {
                results.addAll(analyzeJsFile(jsUrl, baseAuthority, scheme, client, registry));
            } catch (Exception e) {
                log.debug("[JsAnalyzer] Failed to analyze {}: {}", jsUrl, e.getMessage());
            }
        }

        for (String htmlUrl : htmlUrls) {
            try {
                results.addAll(analyzeHtmlInlineScripts(htmlUrl, baseAuthority, scheme, client, registry));
            } catch (Exception e) {
                log.debug("[JsAnalyzer] Failed to analyze inline scripts in {}: {}", htmlUrl, e.getMessage());
            }
        }

        log.info("[JsAnalyzer] Discovered {} endpoints from {} JS files + {} HTML pages",
            results.size(), jsUrls.size(), htmlUrls.size());
        return results;
    }

    private List<Endpoint> analyzeHtmlInlineScripts(String htmlUrl, String baseAuthority, String scheme,
                                                      OkHttpClient client, EndpointRegistry registry) throws Exception {
        Request req = new Request.Builder().url(htmlUrl).build();
        List<Endpoint> results = new ArrayList<>();
        try (var resp = client.newCall(req).execute()) {
            if (!resp.isSuccessful() || resp.body() == null) return results;
            String html = resp.body().string();
            // Extract content of <script> tags without src
            Matcher scriptTag = Pattern.compile("<script(?![^>]*\\bsrc\\b)[^>]*>([\\s\\S]*?)</script>",
                Pattern.CASE_INSENSITIVE).matcher(html);
            while (scriptTag.find()) {
                String scriptContent = scriptTag.group(1);
                extractPathsFromScript(scriptContent, htmlUrl, baseAuthority, scheme, registry, results);
            }
        }
        return results;
    }

    private void extractPathsFromScript(String content, String sourceUrl, String baseAuthority,
                                         String scheme, EndpointRegistry registry, List<Endpoint> results) {
        Set<String> found = new HashSet<>();
        for (Pattern p : PATTERNS) {
            Matcher m = p.matcher(content);
            while (m.find()) found.add(m.group(1));
        }
        // Template literals: normalize ${...} → {id}
        Matcher tm = Pattern.compile("[\"'`](/[^\"'`]*\\$\\{[^\"'`]*)[\"'`]").matcher(content);
        while (tm.find()) {
            found.add(tm.group(1).replaceAll("\\$\\{[^}]+\\}", "{id}"));
        }
        for (String path : found) {
            String url = path.startsWith("http") ? path : scheme + "://" + baseAuthority + path;
            results.add(buildEndpoint(url, sourceUrl, RiskLevel.LOW, registry));
        }
    }

    private List<Endpoint> analyzeJsFile(String jsUrl, String baseAuthority, String scheme,
                                          OkHttpClient client, EndpointRegistry registry) throws Exception {
        Request req = new Request.Builder().url(jsUrl).build();
        List<Endpoint> results = new ArrayList<>();

        try (Response resp = client.newCall(req).execute()) {
            if (!resp.isSuccessful() || resp.body() == null) return results;
            String content = resp.body().string();

            if (isWebpackBundle(content)) {
                List<String> jsluiceResults = tryJsluice(jsUrl);
                if (!jsluiceResults.isEmpty()) {
                    for (String path : jsluiceResults) {
                        String url = toAbsolute(path, scheme, baseAuthority);
                        results.add(buildEndpoint(url, jsUrl, RiskLevel.LOW, registry));
                    }
                    checkSensitiveData(content, jsUrl, baseAuthority, scheme, registry, results);
                    return results;
                }
            }

            extractPathsFromScript(content, jsUrl, baseAuthority, scheme, registry, results);
            checkSensitiveData(content, jsUrl, baseAuthority, scheme, registry, results);
        }
        return results;
    }

    private void checkSensitiveData(String content, String jsUrl, String baseAuthority, String scheme,
                                     EndpointRegistry registry, List<Endpoint> results) {
        Matcher m = SENSITIVE.matcher(content);
        while (m.find()) {
            String url = scheme + "://" + baseAuthority + "/[credential-found]";
            Endpoint ep = new Endpoint(url, "GET", EndpointSource.JS_ANALYSIS, null,
                AuthRequirement.UNKNOWN, RiskLevel.CRITICAL,
                Map.of("foundIn", jsUrl, "credentialType", m.group(1)), Instant.now());
            registry.register(ep);
            results.add(ep);
            log.warn("[JsAnalyzer] Potential credential found in {}: {}", jsUrl, m.group(1));
        }
    }

    private Endpoint buildEndpoint(String url, String jsUrl, RiskLevel risk, EndpointRegistry registry) {
        Endpoint ep = new Endpoint(url, "GET", EndpointSource.JS_ANALYSIS, null,
            AuthRequirement.UNKNOWN, risk, Map.of("foundIn", jsUrl), Instant.now());
        registry.register(ep);
        return ep;
    }

    private String toAbsolute(String path, String scheme, String authority) {
        return scheme + "://" + authority + (path.startsWith("/") ? path : "/" + path);
    }

    private boolean isWebpackBundle(String content) {
        return content.contains("webpackJsonp") || content.contains("__webpack_require__")
            || content.contains("webpackChunk");
    }

    private List<String> tryJsluice(String jsUrl) {
        try {
            ProcessBuilder pb = new ProcessBuilder("jsluice", "urls", jsUrl);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            String output = new String(p.getInputStream().readAllBytes());
            p.waitFor(10, TimeUnit.SECONDS);
            if (p.exitValue() == 0) {
                return Arrays.stream(output.split("\n")).filter(s -> !s.isBlank()).toList();
            }
        } catch (Exception e) {
            log.debug("[JsAnalyzer] jsluice not available");
        }
        return List.of();
    }
}
