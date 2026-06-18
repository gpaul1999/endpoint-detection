package io.endpointhunter.classifier;

import io.endpointhunter.model.AuthRequirement;
import io.endpointhunter.model.Endpoint;
import io.endpointhunter.model.RiskLevel;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

public class RiskClassifier {
    private static final Logger log = LoggerFactory.getLogger(RiskClassifier.class);

    private static final Pattern ADMIN_PATHS = Pattern.compile("(?i)/?(admin|internal|staff|debug)(/|$|\\?)");
    private static final Pattern SENSITIVE_PATHS = Pattern.compile("(?i)/(\\.git|\\.env|backup|_git)(/|$)");

    public List<Endpoint> classify(List<Endpoint> endpoints) {
        List<Endpoint> classified = new ArrayList<>();
        for (Endpoint ep : endpoints) {
            classified.add(applyRules(ep));
        }
        log.info("[RiskClassifier] Classified {} endpoints", classified.size());
        return classified;
    }

    private Endpoint applyRules(Endpoint ep) {
        RiskLevel risk = ep.risk();
        String url = ep.url().toLowerCase();

        if (ADMIN_PATHS.matcher(url).find()) {
            risk = bump(risk, RiskLevel.HIGH);
        }

        if (ep.auth() == AuthRequirement.REQUIRED && ep.statusCode() != null && ep.statusCode() == 200) {
            risk = bump(risk, RiskLevel.CRITICAL);
        }

        if ("GRAPHQL".equals(ep.method()) && "enabled".equals(ep.meta().get("introspection"))) {
            risk = bump(risk, RiskLevel.HIGH);
        }

        if (ep.meta().containsKey("credentialType")) {
            risk = RiskLevel.CRITICAL;
        }

        if (ep.meta().containsKey("bypassHeader")) {
            risk = bump(risk, RiskLevel.CRITICAL);
        }

        if (ep.meta().containsKey("apiVersion")) {
            try {
                int v = Integer.parseInt(ep.meta().get("apiVersion"));
                int urlV = Integer.parseInt(url.replaceAll(".*/api/v(\\d+)/.*", "$1"));
                if (v < urlV) risk = bump(risk, RiskLevel.HIGH);
            } catch (NumberFormatException ignored) {}
        }

        if (SENSITIVE_PATHS.matcher(url).find()) {
            risk = bump(risk, RiskLevel.CRITICAL);
        }

        return risk == ep.risk() ? ep : ep.withRisk(risk);
    }

    private RiskLevel bump(RiskLevel current, RiskLevel minimum) {
        return minimum.isHigherThan(current) ? minimum : current;
    }
}
