package io.endpointhunter.aggregator;

import io.endpointhunter.core.EndpointRegistry;
import io.endpointhunter.model.Endpoint;

import java.util.ArrayList;
import java.util.List;

public class Aggregator {

    public List<Endpoint> aggregate(EndpointRegistry registry) {
        List<Endpoint> result = new ArrayList<>();
        for (Endpoint ep : registry.all()) {
            String normalized = UrlNormalizer.normalize(ep.url());
            if (!normalized.equals(ep.url())) {
                result.add(new Endpoint(normalized, ep.method(), ep.source(),
                    ep.statusCode(), ep.auth(), ep.risk(), ep.meta(), ep.discoveredAt()));
            } else {
                result.add(ep);
            }
        }
        return result;
    }
}
