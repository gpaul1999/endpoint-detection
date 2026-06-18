package io.endpointhunter.report;

import io.endpointhunter.model.Endpoint;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

public interface ReportGenerator {
    void generate(List<Endpoint> endpoints, ScanMeta meta, Path outputPath) throws IOException;

    record ScanMeta(String target, Instant startedAt, Instant completedAt, int totalDiscovered) {}
}
