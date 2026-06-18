package io.endpointhunter.report;

import io.endpointhunter.model.Endpoint;
import io.endpointhunter.model.RiskLevel;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public class MarkdownReportGenerator implements ReportGenerator {
    private static final Logger log = LoggerFactory.getLogger(MarkdownReportGenerator.class);

    @Override
    public void generate(List<Endpoint> endpoints, ScanMeta meta, Path outputPath) throws IOException {
        Path file = outputPath.toString().endsWith(".md")
            ? outputPath : Path.of(outputPath + ".md");
        Files.createDirectories(file.getParent());

        try (PrintWriter pw = new PrintWriter(Files.newBufferedWriter(file))) {
            pw.println("# Endpoint Hunter Report");
            pw.println();
            pw.printf("**Target:** %s  %n", meta.target());
            pw.printf("**Started:** %s  %n", meta.startedAt());
            pw.printf("**Completed:** %s  %n", meta.completedAt());
            pw.printf("**Total Discovered:** %d | **Unique:** %d%n%n", meta.totalDiscovered(), endpoints.size());

            pw.println("## Summary");
            pw.println();
            pw.println("| Risk | Count |");
            pw.println("|------|-------|");
            Map<RiskLevel, Long> counts = endpoints.stream()
                .collect(Collectors.groupingBy(Endpoint::risk, Collectors.counting()));
            for (RiskLevel level : new RiskLevel[]{RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW}) {
                pw.printf("| %s | %d |%n", level, counts.getOrDefault(level, 0L));
            }
            pw.println();

            pw.println("## Module Breakdown");
            pw.println();
            pw.println("| Module | Count |");
            pw.println("|--------|-------|");
            endpoints.stream()
                .collect(Collectors.groupingBy(Endpoint::source, Collectors.counting()))
                .forEach((src, cnt) -> pw.printf("| %s | %d |%n", src, cnt));
            pw.println();

            Map<RiskLevel, List<Endpoint>> byRisk = endpoints.stream()
                .collect(Collectors.groupingBy(Endpoint::risk));

            for (RiskLevel level : new RiskLevel[]{RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW}) {
                List<Endpoint> group = byRisk.getOrDefault(level, List.of());
                if (group.isEmpty()) continue;
                pw.printf("## %s (%d)%n%n", level, group.size());
                pw.println("| URL | Method | Source | Status |");
                pw.println("|-----|--------|--------|--------|");
                for (Endpoint ep : group) {
                    pw.printf("| `%s` | %s | %s | %s |%n",
                        ep.url(), ep.method(), ep.source(),
                        ep.statusCode() != null ? ep.statusCode() : "-");
                }
                pw.println();
            }
        }
        log.info("[Report] Markdown written to {}", file);
    }
}
