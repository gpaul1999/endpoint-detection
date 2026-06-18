package io.endpointhunter.modules;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

public class PassiveReconModule implements ReconModule {
    private static final Logger log = LoggerFactory.getLogger(PassiveReconModule.class);

    private final OkHttpClient client = new OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .build();
    private final ObjectMapper mapper = new ObjectMapper();

    @Override
    public ModuleType type() {
        return ModuleType.PASSIVE;
    }

    @Override
    public List<Endpoint> run(ScanConfig config, EndpointRegistry registry) throws Exception {
        String domain = URI.create(config.targetUrl()).getHost();
        Set<String> collected = new HashSet<>();

        collected.addAll(queryWaybackMachine(config.targetUrl()));
        collected.addAll(queryCertificateTransparency(domain));
        collected.addAll(queryOtxAlienVault(domain));

        List<Endpoint> results = new ArrayList<>();
        for (String url : collected) {
            Endpoint ep = new Endpoint(url, "GET", EndpointSource.PASSIVE, null,
                AuthRequirement.UNKNOWN, RiskLevel.LOW, Map.of(), Instant.now());
            registry.register(ep);
            results.add(ep);
        }
        log.info("[PassiveRecon] Discovered {} endpoints", results.size());
        return results;
    }

    private List<String> queryWaybackMachine(String targetUrl) {
        String apiUrl = "http://web.archive.org/cdx/search/cdx?url=" + targetUrl
            + "/*&output=json&fl=original&collapse=urlkey&limit=10000";
        try {
            Request req = new Request.Builder().url(apiUrl).build();
            try (Response resp = client.newCall(req).execute()) {
                if (!resp.isSuccessful() || resp.body() == null) return List.of();
                JsonNode root = mapper.readTree(resp.body().string());
                List<String> urls = new ArrayList<>();
                for (JsonNode row : root) {
                    if (row.isArray() && !row.isEmpty()) {
                        String url = row.get(0).asText();
                        if (!url.equals("original")) urls.add(url);
                    }
                }
                return urls;
            }
        } catch (Exception e) {
            log.warn("[PassiveRecon] Wayback Machine failed: {}", e.getMessage());
            return List.of();
        }
    }

    private List<String> queryCertificateTransparency(String domain) {
        String apiUrl = "https://crt.sh/?q=%25." + domain + "&output=json";
        try {
            Request req = new Request.Builder().url(apiUrl).build();
            try (Response resp = client.newCall(req).execute()) {
                if (!resp.isSuccessful() || resp.body() == null) return List.of();
                JsonNode root = mapper.readTree(resp.body().string());
                Set<String> domains = new HashSet<>();
                for (JsonNode node : root) {
                    String nameValue = node.path("name_value").asText();
                    for (String name : nameValue.split("\n")) {
                        name = name.trim().replaceAll("^\\*\\.", "");
                        if (name.endsWith(domain)) domains.add("https://" + name);
                    }
                }
                return new ArrayList<>(domains);
            }
        } catch (Exception e) {
            log.warn("[PassiveRecon] crt.sh failed: {}", e.getMessage());
            return List.of();
        }
    }

    private List<String> queryOtxAlienVault(String domain) {
        String apiUrl = "https://otx.alienvault.com/api/v1/indicators/domain/" + domain + "/url_list";
        try {
            Request req = new Request.Builder().url(apiUrl).build();
            try (Response resp = client.newCall(req).execute()) {
                if (!resp.isSuccessful() || resp.body() == null) return List.of();
                JsonNode root = mapper.readTree(resp.body().string());
                List<String> urls = new ArrayList<>();
                for (JsonNode entry : root.path("url_list")) {
                    String url = entry.path("url").asText();
                    if (!url.isEmpty()) urls.add(url);
                }
                return urls;
            }
        } catch (Exception e) {
            log.warn("[PassiveRecon] OTX AlienVault failed: {}", e.getMessage());
            return List.of();
        }
    }
}
