package io.endpointhunter.report;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import io.endpointhunter.model.Endpoint;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class JsonReportGenerator implements ReportGenerator {
    private static final Logger log = LoggerFactory.getLogger(JsonReportGenerator.class);

    private final ObjectMapper mapper = new ObjectMapper()
        .registerModule(new JavaTimeModule())
        .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
        .setSerializationInclusion(JsonInclude.Include.NON_NULL);

    @Override
    public void generate(List<Endpoint> endpoints, ScanMeta meta, Path outputPath) throws IOException {
        Map<String, Object> report = new LinkedHashMap<>();

        Map<String, Object> scan = new LinkedHashMap<>();
        scan.put("target", meta.target());
        scan.put("startedAt", meta.startedAt());
        scan.put("completedAt", meta.completedAt());
        scan.put("totalDiscovered", meta.totalDiscovered());
        scan.put("uniqueEndpoints", endpoints.size());
        report.put("scan", scan);
        report.put("endpoints", endpoints);

        Path file = outputPath.toString().endsWith(".json")
            ? outputPath : Path.of(outputPath + ".json");
        Files.createDirectories(file.getParent());
        mapper.writerWithDefaultPrettyPrinter().writeValue(file.toFile(), report);
        log.info("[Report] JSON written to {}", file);
    }
}
