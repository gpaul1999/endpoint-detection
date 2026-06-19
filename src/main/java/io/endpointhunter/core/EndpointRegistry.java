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
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

public class EndpointRegistry {

    private final ConcurrentHashMap<String, Endpoint> store = new ConcurrentHashMap<>();
    private final CopyOnWriteArrayList<Consumer<Endpoint>> listeners = new CopyOnWriteArrayList<>();

    public void addListener(Consumer<Endpoint> listener) {
        listeners.add(listener);
    }

    public void removeListener(Consumer<Endpoint> listener) {
        listeners.remove(listener);
    }

    public void register(Endpoint endpoint) {
        String key = computeKey(endpoint.url(), endpoint.method());
        Endpoint[] newEntry = new Endpoint[1];
        store.compute(key, (k, existing) -> {
            if (existing == null) {
                newEntry[0] = endpoint;
                return endpoint;
            }
            return merge(existing, endpoint);
        });
        if (newEntry[0] != null) {
            for (Consumer<Endpoint> listener : listeners) {
                try { listener.accept(newEntry[0]); } catch (Exception ignored) {}
            }
        }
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
