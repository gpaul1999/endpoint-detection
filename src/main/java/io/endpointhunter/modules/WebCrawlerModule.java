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
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class WebCrawlerModule implements ReconModule {
    private static final Logger log = LoggerFactory.getLogger(WebCrawlerModule.class);

    private static final Pattern FETCH_URL = Pattern.compile(
        "(?:fetch|axios\\.(?:get|post|put|delete|patch)|new\\s+EventSource)\\s*\\(\\s*[\"'`]([^\"'`$][^\"'`]*)[\"'`]");
    private static final Pattern FETCH_TEMPLATE = Pattern.compile(
        "(?:fetch|axios\\.(?:get|post|put|delete|patch)|new\\s+EventSource)\\s*\\(\\s*`([^`]*\\$\\{[^`]*)`");
    private static final Pattern XHR_URL = Pattern.compile(
        "XMLHttpRequest[^;]*\\.open\\s*\\([^,]+,\\s*[\"'`]([^\"'`]+)[\"'`]");

    private OkHttpClient client;

    @Override
    public ModuleType type() {
        return ModuleType.CRAWLER;
    }

    @Override
    public List<Endpoint> run(ScanConfig config, EndpointRegistry registry) throws Exception {
        this.client = buildClient(config);
        String baseDomain = URI.create(config.targetUrl()).getHost();

        Set<String> visited = ConcurrentHashMap.newKeySet();
        Queue<CrawlTask> queue = new LinkedList<>();
        List<Endpoint> results = new ArrayList<>();

        processRobotsAndSitemap(config.targetUrl(), registry, results);
        queue.add(new CrawlTask(config.targetUrl(), 0));

        while (!queue.isEmpty()) {
            CrawlTask task = queue.poll();
            if (task.depth() > config.crawlDepth() || visited.contains(task.url())) continue;
            visited.add(task.url());

            List<String> links = crawlPage(task.url(), config, results, registry);
            if (links.size() < 10 && task.depth() == 0) {
                links.addAll(crawlWithPlaywright(task.url()));
            }

            for (String link : links) {
                if (inScope(link, config.targetUrl(), baseDomain, config.scanSubdomains())
                    && !visited.contains(link)) {
                    queue.add(new CrawlTask(link, task.depth() + 1));
                }
            }
        }

        log.info("[WebCrawler] Discovered {} endpoints", results.size());
        return results;
    }

    private List<String> crawlPage(String url, ScanConfig config,
                                    List<Endpoint> results, EndpointRegistry registry) {
        List<String> links = new ArrayList<>();
        try {
            Request.Builder rb = new Request.Builder().url(url);
            config.headers().forEach(rb::addHeader);
            if (!config.cookies().isEmpty()) {
                rb.addHeader("Cookie", String.join("; ", config.cookies()));
            }
            try (Response resp = client.newCall(rb.build()).execute()) {
                if (resp.body() == null) return links;
                String html = resp.body().string();
                Document doc = Jsoup.parse(html, url);

                for (Element el : doc.select("a[href], form[action], script[src], link[href], img[src]")) {
                    String attr = "";
                    if (el.hasAttr("href")) attr = el.attr("abs:href");
                    else if (el.hasAttr("action")) attr = el.attr("abs:action");
                    else if (el.hasAttr("src")) attr = el.attr("abs:src");

                    if (!attr.isEmpty()) {
                        links.add(attr);
                        String method = el.tagName().equals("form") ? "POST" : "GET";
                        registerEndpoint(attr, method, resp.code(), registry, results);
                    }
                }

                for (Element script : doc.select("script:not([src])")) {
                    extractFromInlineScript(script.data(), url, registry, results, links);
                }
            }
        } catch (Exception e) {
            log.debug("[WebCrawler] Failed to crawl {}: {}", url, e.getMessage());
        }
        return links;
    }

    private void extractFromInlineScript(String scriptContent, String baseUrl,
                                          EndpointRegistry registry, List<Endpoint> results,
                                          List<String> links) {
        for (Pattern p : List.of(FETCH_URL, XHR_URL)) {
            Matcher m = p.matcher(scriptContent);
            while (m.find()) {
                String resolved = resolveUrl(m.group(1), baseUrl);
                if (resolved != null) {
                    links.add(resolved);
                    registerEndpoint(resolved, "GET", null, registry, results);
                }
            }
        }
        // Template literals: fetch(`/api/${id}/x`) → normalize ${...} → /api/{id}/x
        Matcher tm = FETCH_TEMPLATE.matcher(scriptContent);
        while (tm.find()) {
            String normalized = tm.group(1).replaceAll("\\$\\{[^}]+\\}", "{id}");
            String resolved = resolveUrl(normalized, baseUrl);
            if (resolved != null) {
                registerEndpoint(resolved, "GET", null, registry, results);
            }
        }
    }

    private void processRobotsAndSitemap(String baseUrl, EndpointRegistry registry, List<Endpoint> results) {
        for (String path : List.of("/robots.txt", "/sitemap.xml")) {
            String url = baseUrl.replaceAll("/$", "") + path;
            try {
                Request req = new Request.Builder().url(url).build();
                try (Response resp = client.newCall(req).execute()) {
                    if (resp.isSuccessful() && resp.body() != null) {
                        parseRobotsOrSitemap(resp.body().string(), path, baseUrl, registry, results);
                    }
                }
            } catch (Exception e) {
                log.debug("[WebCrawler] Could not fetch {}", path);
            }
        }
    }

    private void parseRobotsOrSitemap(String content, String path, String baseUrl,
                                       EndpointRegistry registry, List<Endpoint> results) {
        if (path.contains("robots")) {
            for (String line : content.split("\n")) {
                if (line.startsWith("Allow:") || line.startsWith("Disallow:")) {
                    String p = line.substring(line.indexOf(':') + 1).trim();
                    if (!p.isEmpty() && !p.equals("/")) {
                        String full = baseUrl.replaceAll("/$", "") + (p.startsWith("/") ? p : "/" + p);
                        registerEndpoint(full, "GET", null, registry, results);
                    }
                }
            }
        } else {
            Matcher m = Pattern.compile("<loc>([^<]+)</loc>").matcher(content);
            while (m.find()) registerEndpoint(m.group(1).trim(), "GET", null, registry, results);
        }
    }

    private List<String> crawlWithPlaywright(String url) {
        List<String> links = new ArrayList<>();
        try {
            ProcessBuilder pb = new ProcessBuilder("npx", "playwright", "chromium",
                "--dump-har-path=/tmp/ep-hunter-har.json", url);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            p.waitFor(30, TimeUnit.SECONDS);
        } catch (Exception e) {
            log.debug("[WebCrawler] Playwright not available");
        }
        return links;
    }

    private void registerEndpoint(String url, String method, Integer status,
                                   EndpointRegistry registry, List<Endpoint> results) {
        if (url == null || url.isEmpty() || !url.startsWith("http")) return;
        Endpoint ep = new Endpoint(url, method, EndpointSource.CRAWLER, status,
            AuthRequirement.UNKNOWN, RiskLevel.LOW, Map.of(), Instant.now());
        registry.register(ep);
        results.add(ep);
    }

    private String resolveUrl(String path, String baseUrl) {
        try {
            if (path.startsWith("http")) return path;
            URI base = URI.create(baseUrl);
            // getAuthority() preserves port (e.g. localhost:7171), getHost() drops it
            if (path.startsWith("/")) return base.getScheme() + "://" + base.getAuthority() + path;
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    boolean inScope(String url, String target, String baseDomain, boolean scanSubdomains) {
        try {
            URI uri = URI.create(url);
            String host = uri.getHost();
            if (host == null) return false;
            return host.equals(URI.create(target).getHost())
                || (scanSubdomains && host.endsWith("." + baseDomain));
        } catch (Exception e) {
            return false;
        }
    }

    private OkHttpClient buildClient(ScanConfig config) {
        return new OkHttpClient.Builder()
            .connectTimeout(config.requestTimeoutMs(), TimeUnit.MILLISECONDS)
            .readTimeout(config.requestTimeoutMs(), TimeUnit.MILLISECONDS)
            .followRedirects(config.followRedirects())
            .build();
    }

    private record CrawlTask(String url, int depth) {}
}
