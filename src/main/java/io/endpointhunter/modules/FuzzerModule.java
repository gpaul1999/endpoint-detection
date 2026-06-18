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

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class FuzzerModule implements ReconModule {
    private static final Logger log = LoggerFactory.getLogger(FuzzerModule.class);

    private static final Set<Integer> INTERESTING_CODES = Set.of(200, 201, 204, 301, 302, 401, 403, 405);
    private static final List<String[]> BYPASS_HEADERS = List.of(
        new String[]{"X-Original-URL", ""},
        new String[]{"X-Rewrite-URL", ""},
        new String[]{"X-Forwarded-For", "127.0.0.1"}
    );
    private static final Pattern API_VERSION = Pattern.compile("/api/v(\\d+)/");

    @Override
    public ModuleType type() {
        return ModuleType.FUZZER;
    }

    @Override
    public List<Endpoint> run(ScanConfig config, EndpointRegistry registry) throws Exception {
        OkHttpClient client = buildClient(config);
        String base = config.targetUrl().replaceAll("/$", "");
        List<String> wordlist = loadWordlists(config);
        List<Endpoint> results = Collections.synchronizedList(new ArrayList<>());

        int poolSize = Math.max(1, config.threadPoolSize() / 2);
        ExecutorService executor = Executors.newFixedThreadPool(poolSize);
        List<Future<?>> futures = new ArrayList<>();

        for (String word : wordlist) {
            String path = word.startsWith("/") ? word : "/" + word;
            String url = base + path;
            futures.add(executor.submit(() -> probe(url, path, config, client, registry, results)));
        }

        for (Future<?> f : futures) {
            try { f.get(); } catch (Exception ignored) {}
        }
        executor.shutdown();

        log.info("[Fuzzer] Discovered {} endpoints from {} words", results.size(), wordlist.size());
        return results;
    }

    private void probe(String url, String path, ScanConfig config,
                       OkHttpClient client, EndpointRegistry registry, List<Endpoint> results) {
        try {
            TimeUnit.MILLISECONDS.sleep(50);
            int code = doGet(url, config, client);
            if (!INTERESTING_CODES.contains(code)) return;

            RiskLevel risk = code == 403 ? RiskLevel.MEDIUM : RiskLevel.LOW;
            AuthRequirement auth = (code == 401 || code == 403) ? AuthRequirement.REQUIRED : AuthRequirement.UNKNOWN;

            Endpoint ep = new Endpoint(url, "GET", EndpointSource.FUZZER, code,
                auth, risk, Map.of(), Instant.now());
            registry.register(ep);
            results.add(ep);

            if (code == 403) attemptBypass(url, path, config, client, registry, results);

            probeApiVersions(url, path, config, client, registry, results);
        } catch (Exception e) {
            log.debug("[Fuzzer] Error probing {}: {}", url, e.getMessage());
        }
    }

    private void attemptBypass(String url, String path, ScanConfig config,
                                OkHttpClient client, EndpointRegistry registry, List<Endpoint> results) {
        for (String[] header : BYPASS_HEADERS) {
            try {
                String value = header[1].isEmpty() ? path : header[1];
                Request.Builder rb = new Request.Builder().url(url).addHeader(header[0], value);
                config.headers().forEach(rb::addHeader);
                try (Response resp = client.newCall(rb.build()).execute()) {
                    if (resp.code() == 200) {
                        Endpoint bypassed = new Endpoint(url, "GET", EndpointSource.FUZZER, 200,
                            AuthRequirement.NONE, RiskLevel.CRITICAL,
                            Map.of("bypassHeader", header[0]), Instant.now());
                        registry.register(bypassed);
                        results.add(bypassed);
                        log.warn("[Fuzzer] 403 bypass via {} on {}", header[0], url);
                    }
                }
            } catch (Exception e) {
                log.debug("[Fuzzer] Bypass failed for {}: {}", url, e.getMessage());
            }
        }
    }

    private void probeApiVersions(String url, String path, ScanConfig config,
                                   OkHttpClient client, EndpointRegistry registry, List<Endpoint> results) {
        Matcher m = API_VERSION.matcher(path);
        if (!m.find()) return;

        int version = Integer.parseInt(m.group(1));
        for (int v : new int[]{version - 1, version + 1}) {
            if (v <= 0) continue;
            String vUrl = url.replaceFirst("/api/v" + version + "/", "/api/v" + v + "/");
            try {
                int code = doGet(vUrl, config, client);
                if (INTERESTING_CODES.contains(code)) {
                    RiskLevel risk = v < version ? RiskLevel.HIGH : RiskLevel.LOW;
                    Endpoint ep = new Endpoint(vUrl, "GET", EndpointSource.FUZZER, code,
                        AuthRequirement.UNKNOWN, risk, Map.of("apiVersion", String.valueOf(v)), Instant.now());
                    registry.register(ep);
                    results.add(ep);
                    if (v < version) log.warn("[Fuzzer] Deprecated API version responds: {}", vUrl);
                }
            } catch (Exception ignored) {}
        }
    }

    private int doGet(String url, ScanConfig config, OkHttpClient client) throws Exception {
        Request.Builder rb = new Request.Builder().url(url);
        config.headers().forEach(rb::addHeader);
        if (!config.cookies().isEmpty()) rb.addHeader("Cookie", String.join("; ", config.cookies()));
        try (Response resp = client.newCall(rb.build()).execute()) {
            return resp.code();
        }
    }

    private List<String> loadWordlists(ScanConfig config) {
        List<String> words = new ArrayList<>();
        for (String resource : List.of("/wordlists/common.txt", "/wordlists/api-objects.txt")) {
            try (InputStream is = getClass().getResourceAsStream(resource)) {
                if (is == null) continue;
                try (BufferedReader br = new BufferedReader(new InputStreamReader(is))) {
                    br.lines().filter(l -> !l.isBlank() && !l.startsWith("#")).forEach(words::add);
                }
            } catch (Exception e) {
                log.debug("[Fuzzer] Could not load bundled wordlist {}", resource);
            }
        }
        for (String path : config.wordlists()) {
            try (BufferedReader br = new BufferedReader(new FileReader(path))) {
                br.lines().filter(l -> !l.isBlank() && !l.startsWith("#")).forEach(words::add);
            } catch (Exception e) {
                log.warn("[Fuzzer] Could not load wordlist {}: {}", path, e.getMessage());
            }
        }
        return words;
    }

    private OkHttpClient buildClient(ScanConfig config) {
        return new OkHttpClient.Builder()
            .connectTimeout(config.requestTimeoutMs(), TimeUnit.MILLISECONDS)
            .readTimeout(config.requestTimeoutMs(), TimeUnit.MILLISECONDS)
            .followRedirects(false)
            .build();
    }
}
