package io.endpointhunter.core;

import io.endpointhunter.aggregator.Aggregator;
import io.endpointhunter.classifier.RiskClassifier;
import io.endpointhunter.model.Endpoint;
import io.endpointhunter.modules.FuzzerModule;
import io.endpointhunter.modules.JsAnalyzerModule;
import io.endpointhunter.modules.PassiveReconModule;
import io.endpointhunter.modules.ProtocolScannerModule;
import io.endpointhunter.modules.ReconModule;
import io.endpointhunter.modules.WebCrawlerModule;
import io.endpointhunter.report.HtmlReportGenerator;
import io.endpointhunter.report.JsonReportGenerator;
import io.endpointhunter.report.MarkdownReportGenerator;
import io.endpointhunter.report.OutputFormat;
import io.endpointhunter.report.ReportGenerator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class Orchestrator {
    private static final Logger log = LoggerFactory.getLogger(Orchestrator.class);

    private final ScanConfig config;
    private final EndpointRegistry registry;
    private final Aggregator aggregator = new Aggregator();
    private final RiskClassifier classifier = new RiskClassifier();

    public Orchestrator(ScanConfig config) {
        this(config, new EndpointRegistry());
    }

    public Orchestrator(ScanConfig config, EndpointRegistry registry) {
        this.config = config;
        this.registry = registry;
    }

    public List<Endpoint> run(Path outputPath) throws Exception {
        Instant startedAt = Instant.now();
        log.info("[Orchestrator] Starting scan of {}", config.targetUrl());

        List<ReconModule> modules = buildModules();
        ExecutorService executor = Executors.newFixedThreadPool(config.threadPoolSize());

        List<CompletableFuture<List<Endpoint>>> futures = modules.stream()
            .filter(m -> config.enabledModules().isEmpty() || config.enabledModules().contains(m.type()))
            .map(module -> CompletableFuture.supplyAsync(() -> {
                try {
                    log.info("[Orchestrator] Starting module: {}", module.type());
                    return module.run(config, registry);
                } catch (Exception e) {
                    log.error("[Orchestrator] Module {} failed: {}", module.type(), e.getMessage());
                    return List.<Endpoint>of();
                }
            }, executor))
            .toList();

        CompletableFuture.allOf(futures.toArray(new CompletableFuture[0])).join();
        executor.shutdown();

        int totalDiscovered = registry.size();
        log.info("[Orchestrator] All modules complete. Total discovered: {}", totalDiscovered);

        List<Endpoint> aggregated = aggregator.aggregate(registry);
        List<Endpoint> classified = classifier.classify(aggregated);

        Instant completedAt = Instant.now();
        ReportGenerator.ScanMeta meta = new ReportGenerator.ScanMeta(
            config.targetUrl(), startedAt, completedAt, totalDiscovered);

        if (outputPath != null) {
            generateReports(classified, meta, outputPath);
        }

        log.info("[Orchestrator] Scan complete. Unique endpoints: {}", classified.size());
        return classified;
    }

    private void generateReports(List<Endpoint> endpoints, ReportGenerator.ScanMeta meta, Path outputPath) {
        Map<OutputFormat, ReportGenerator> generators = Map.of(
            OutputFormat.JSON, new JsonReportGenerator(),
            OutputFormat.MARKDOWN, new MarkdownReportGenerator(),
            OutputFormat.HTML, new HtmlReportGenerator()
        );

        Set<OutputFormat> formats = config.outputFormat() == OutputFormat.ALL
            ? Set.of(OutputFormat.JSON, OutputFormat.MARKDOWN, OutputFormat.HTML)
            : Set.of(config.outputFormat());

        for (OutputFormat format : formats) {
            try {
                generators.get(format).generate(endpoints, meta, outputPath);
            } catch (Exception e) {
                log.error("[Orchestrator] Report generation failed for {}: {}", format, e.getMessage());
            }
        }
    }

    private List<ReconModule> buildModules() {
        return List.of(
            new PassiveReconModule(),
            new WebCrawlerModule(),
            new JsAnalyzerModule(),
            new FuzzerModule(),
            new ProtocolScannerModule()
        );
    }
}
