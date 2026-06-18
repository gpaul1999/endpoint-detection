package io.endpointhunter.modules;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.endpointhunter.core.EndpointRegistry;
import io.endpointhunter.core.ScanConfig;
import io.endpointhunter.model.AuthRequirement;
import io.endpointhunter.model.Endpoint;
import io.endpointhunter.model.EndpointSource;
import io.endpointhunter.model.RiskLevel;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import org.java_websocket.client.WebSocketClient;
import org.java_websocket.handshake.ServerHandshake;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

public class ProtocolScannerModule implements ReconModule {
    private static final Logger log = LoggerFactory.getLogger(ProtocolScannerModule.class);

    private static final List<String> WS_PATHS = List.of("/ws", "/websocket", "/socket", "/live");
    private static final List<String> GRAPHQL_PATHS = List.of(
        "/graphql", "/gql", "/api/graphql", "/v1/graphql", "/query");
    private static final String INTROSPECTION = "{\"query\":\"{ __schema { types { name } } }\"}";
    private static final int[] GRPC_PORTS = {443, 50051};

    @Override
    public ModuleType type() {
        return ModuleType.PROTOCOL_SCAN;
    }

    @Override
    public List<Endpoint> run(ScanConfig config, EndpointRegistry registry) throws Exception {
        OkHttpClient client = new OkHttpClient.Builder()
            .connectTimeout(config.requestTimeoutMs(), TimeUnit.MILLISECONDS)
            .readTimeout(config.requestTimeoutMs(), TimeUnit.MILLISECONDS)
            .build();

        URI target = URI.create(config.targetUrl());
        String base = config.targetUrl().replaceAll("/$", "");

        List<Endpoint> results = new ArrayList<>();
        scanWebSockets(base, target, registry, results);
        scanGraphQL(base, client, config, registry, results);
        scanGrpc(target.getHost(), registry, results);

        log.info("[ProtocolScanner] Discovered {} protocol endpoints", results.size());
        return results;
    }

    private void scanWebSockets(String base, URI target, EndpointRegistry registry, List<Endpoint> results) {
        String wsScheme = target.getScheme().equals("https") ? "wss" : "ws";
        String host = target.getHost();

        Set<String> paths = new LinkedHashSet<>(WS_PATHS);
        registry.all().stream()
            .map(e -> { try { return URI.create(e.url()).getPath(); } catch (Exception ex) { return null; } })
            .filter(Objects::nonNull)
            .forEach(paths::add);

        for (String path : paths) {
            String wsUrl = wsScheme + "://" + host + path;
            if (tryWebSocketConnect(wsUrl)) {
                Endpoint ep = new Endpoint(wsUrl, "WS", EndpointSource.PROTOCOL_SCAN, 101,
                    AuthRequirement.UNKNOWN, RiskLevel.MEDIUM, Map.of("protocol", "WebSocket"), Instant.now());
                registry.register(ep);
                results.add(ep);
                log.info("[ProtocolScanner] WebSocket found: {}", wsUrl);
            }
        }
    }

    private boolean tryWebSocketConnect(String wsUrl) {
        CountDownLatch latch = new CountDownLatch(1);
        boolean[] connected = {false};
        try {
            WebSocketClient ws = new WebSocketClient(new URI(wsUrl)) {
                @Override public void onOpen(ServerHandshake h) { connected[0] = true; latch.countDown(); }
                @Override public void onMessage(String m) {}
                @Override public void onClose(int c, String r, boolean remote) { latch.countDown(); }
                @Override public void onError(Exception e) { latch.countDown(); }
            };
            ws.connectBlocking(5, TimeUnit.SECONDS);
            latch.await(5, TimeUnit.SECONDS);
            ws.close();
        } catch (Exception e) {
            log.debug("[ProtocolScanner] WS probe failed {}: {}", wsUrl, e.getMessage());
        }
        return connected[0];
    }

    private void scanGraphQL(String base, OkHttpClient client, ScanConfig config,
                              EndpointRegistry registry, List<Endpoint> results) {
        ObjectMapper mapper = new ObjectMapper();
        for (String path : GRAPHQL_PATHS) {
            String url = base + path;
            try {
                RequestBody body = RequestBody.create(INTROSPECTION, MediaType.parse("application/json"));
                Request.Builder rb = new Request.Builder().url(url).post(body);
                config.headers().forEach(rb::addHeader);

                try (Response resp = client.newCall(rb.build()).execute()) {
                    if (resp.code() != 200 || resp.body() == null) continue;
                    String responseBody = resp.body().string();
                    if (!responseBody.contains("__schema") && !responseBody.contains("types")) continue;

                    Endpoint ep = new Endpoint(url, "GRAPHQL", EndpointSource.PROTOCOL_SCAN, 200,
                        AuthRequirement.NONE, RiskLevel.HIGH,
                        Map.of("protocol", "GraphQL", "introspection", "enabled"), Instant.now());
                    registry.register(ep);
                    results.add(ep);
                    log.warn("[ProtocolScanner] GraphQL introspection enabled: {}", url);

                    extractGraphQLTypes(responseBody, url, mapper, registry, results);
                }
            } catch (Exception e) {
                log.debug("[ProtocolScanner] GraphQL probe failed {}: {}", url, e.getMessage());
            }
        }
    }

    private void extractGraphQLTypes(String responseBody, String graphqlUrl, ObjectMapper mapper,
                                      EndpointRegistry registry, List<Endpoint> results) {
        try {
            JsonNode types = mapper.readTree(responseBody)
                .path("data").path("__schema").path("types");
            for (JsonNode type : types) {
                String name = type.path("name").asText();
                if (name.startsWith("__") || name.isEmpty()) continue;
                Endpoint ep = new Endpoint(graphqlUrl + "/" + name, "GRAPHQL",
                    EndpointSource.PROTOCOL_SCAN, null, AuthRequirement.UNKNOWN, RiskLevel.MEDIUM,
                    Map.of("graphqlType", name), Instant.now());
                registry.register(ep);
                results.add(ep);
            }
        } catch (Exception e) {
            log.debug("[ProtocolScanner] Failed to parse GraphQL schema: {}", e.getMessage());
        }
    }

    private void scanGrpc(String host, EndpointRegistry registry, List<Endpoint> results) {
        for (int port : GRPC_PORTS) {
            if (probeGrpcEndpoint(host, port)) {
                String grpcUrl = "grpc://" + host + ":" + port;
                Endpoint ep = new Endpoint(grpcUrl, "GRPC", EndpointSource.PROTOCOL_SCAN, null,
                    AuthRequirement.UNKNOWN, RiskLevel.MEDIUM,
                    Map.of("protocol", "gRPC", "port", String.valueOf(port)), Instant.now());
                registry.register(ep);
                results.add(ep);
                log.info("[ProtocolScanner] gRPC endpoint found: {}", grpcUrl);
            }
        }
    }

    private boolean probeGrpcEndpoint(String host, int port) {
        try {
            OkHttpClient grpcClient = new OkHttpClient.Builder()
                .connectTimeout(5, TimeUnit.SECONDS)
                .protocols(List.of(Protocol.H2_PRIOR_KNOWLEDGE))
                .build();
            // Minimal 5-byte gRPC frame (no compression, 0-length body)
            RequestBody body = RequestBody.create(new byte[]{0, 0, 0, 0, 0},
                MediaType.parse("application/grpc"));
            Request req = new Request.Builder()
                .url("http://" + host + ":" + port
                    + "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo")
                .post(body)
                .addHeader("content-type", "application/grpc")
                .addHeader("te", "trailers")
                .build();
            try (Response resp = grpcClient.newCall(req).execute()) {
                String ct = resp.header("content-type", "");
                return ct != null && ct.contains("application/grpc");
            }
        } catch (Exception e) {
            log.debug("[ProtocolScanner] gRPC probe failed {}:{}: {}", host, port, e.getMessage());
            return false;
        }
    }
}
