package io.endpointhunter.core;

import io.endpointhunter.modules.ModuleType;
import io.endpointhunter.report.OutputFormat;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public record ScanConfig(
    String targetUrl,
    int crawlDepth,
    int threadPoolSize,
    int requestTimeoutMs,
    List<String> wordlists,
    List<String> cookies,
    Map<String, String> headers,
    boolean followRedirects,
    boolean scanSubdomains,
    Set<ModuleType> enabledModules,
    OutputFormat outputFormat
) {
    public static ScanConfig defaults(String targetUrl) {
        return new ScanConfig(
            targetUrl, 3, 20, 5000,
            List.of(), List.of(), Map.of(),
            true, false,
            new HashSet<>(Arrays.asList(ModuleType.values())),
            OutputFormat.JSON
        );
    }
}
