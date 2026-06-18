package io.endpointhunter.model;

import java.time.Instant;
import java.util.Map;

public record Endpoint(
    String url,
    String method,
    EndpointSource source,
    Integer statusCode,
    AuthRequirement auth,
    RiskLevel risk,
    Map<String, String> meta,
    Instant discoveredAt
) {
    public Endpoint withRisk(RiskLevel newRisk) {
        return new Endpoint(url, method, source, statusCode, auth, newRisk, meta, discoveredAt);
    }

    public Endpoint withStatus(Integer code) {
        return new Endpoint(url, method, source, code, auth, risk, meta, discoveredAt);
    }
}
