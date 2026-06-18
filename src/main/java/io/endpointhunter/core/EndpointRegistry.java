package io.endpointhunter.core;

import io.endpointhunter.aggregator.UrlNormalizer;
import io.endpointhunter.model.Endpoint;
import io.endpointhunter.model.RiskLevel;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collection;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class EndpointRegistry {

    private final ConcurrentHashMap<String, Endpoint> store = new ConcurrentHashMap<>();

    public void register(Endpoint endpoint) {
        String key = computeKey(endpoint.url(), endpoint.method());
        store.merge(key, endpoint, this::merge);
    }

    public Collection<Endpoint> all() {
        return store.values();
    }

    public int size() {
        return store.size();
    }

    private String computeKey(String url, String method) {
        String normalized = UrlNormalizer.normalize(url) + "|" + method.toUpperCase();
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(normalized.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            return normalized;
        }
    }

    private Endpoint merge(Endpoint existing, Endpoint incoming) {
        RiskLevel higherRisk = incoming.risk().isHigherThan(existing.risk())
            ? incoming.risk() : existing.risk();

        Map<String, String> mergedMeta = new HashMap<>(existing.meta());
        mergedMeta.putAll(incoming.meta());

        return new Endpoint(
            existing.url(), existing.method(), existing.source(),
            incoming.statusCode() != null ? incoming.statusCode() : existing.statusCode(),
            existing.auth(), higherRisk, mergedMeta, existing.discoveredAt()
        );
    }
}
