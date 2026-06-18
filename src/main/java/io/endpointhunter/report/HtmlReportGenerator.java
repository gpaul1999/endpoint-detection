package io.endpointhunter.report;

import io.endpointhunter.model.Endpoint;
import io.endpointhunter.model.RiskLevel;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.Context;
import org.thymeleaf.templatemode.TemplateMode;
import org.thymeleaf.templateresolver.ClassLoaderTemplateResolver;

import java.io.IOException;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Collectors;

public class HtmlReportGenerator implements ReportGenerator {
    private static final Logger log = LoggerFactory.getLogger(HtmlReportGenerator.class);

    private final TemplateEngine templateEngine;

    public HtmlReportGenerator() {
        ClassLoaderTemplateResolver resolver = new ClassLoaderTemplateResolver();
        resolver.setTemplateMode(TemplateMode.HTML);
        resolver.setPrefix("/templates/");
        resolver.setSuffix(".html");
        resolver.setCharacterEncoding("UTF-8");
        templateEngine = new TemplateEngine();
        templateEngine.setTemplateResolver(resolver);
    }

    @Override
    public void generate(List<Endpoint> endpoints, ScanMeta meta, Path outputPath) throws IOException {
        Path file = outputPath.toString().endsWith(".html")
            ? outputPath : Path.of(outputPath + ".html");
        Files.createDirectories(file.getParent());

        Context ctx = new Context();
        ctx.setVariable("meta", meta);
        ctx.setVariable("endpoints", endpoints);
        ctx.setVariable("totalCount", endpoints.size());
        ctx.setVariable("criticalCount", countByRisk(endpoints, RiskLevel.CRITICAL));
        ctx.setVariable("highCount", countByRisk(endpoints, RiskLevel.HIGH));
        ctx.setVariable("mediumCount", countByRisk(endpoints, RiskLevel.MEDIUM));
        ctx.setVariable("lowCount", countByRisk(endpoints, RiskLevel.LOW));
        ctx.setVariable("bySource", endpoints.stream()
            .collect(Collectors.groupingBy(e -> e.source().name(), Collectors.counting())));

        try (Writer writer = Files.newBufferedWriter(file)) {
            templateEngine.process("report", ctx, writer);
        }
        log.info("[Report] HTML written to {}", file);
    }

    private long countByRisk(List<Endpoint> endpoints, RiskLevel level) {
        return endpoints.stream().filter(e -> e.risk() == level).count();
    }
}
