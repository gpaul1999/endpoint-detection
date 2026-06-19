package io.endpointhunter.api;

import io.endpointhunter.core.ScanConfig;
import io.endpointhunter.modules.ModuleType;
import io.endpointhunter.report.OutputFormat;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

public record ScanRequest(
    String target,
    Integer depth,
    Integer threads,
    Integer timeout,
    Boolean scanSubdomains,
    List<String> modules,
    List<String> wordlists,
    List<String> cookies,
    Map<String, String> headers
) {
    public ScanConfig toConfig() {
        Set<ModuleType> enabledModules = (modules == null || modules.isEmpty())
            ? new HashSet<>(Arrays.asList(ModuleType.values()))
            : modules.stream().map(this::parseModule).collect(Collectors.toSet());

        return new ScanConfig(
            target,
            depth  != null ? depth   : 3,
            threads != null ? threads : 20,
            timeout != null ? timeout : 5000,
            wordlists != null ? wordlists : List.of(),
            cookies   != null ? cookies   : List.of(),
            headers   != null ? headers   : Map.of(),
            true,
            scanSubdomains != null && scanSubdomains,
            enabledModules,
            OutputFormat.JSON
        );
    }

    private ModuleType parseModule(String name) {
        return switch (name.toLowerCase()) {
            case "passive"   -> ModuleType.PASSIVE;
            case "crawler"   -> ModuleType.CRAWLER;
            case "js"        -> ModuleType.JS_ANALYSIS;
            case "fuzzer"    -> ModuleType.FUZZER;
            case "protocol"  -> ModuleType.PROTOCOL_SCAN;
            default -> throw new IllegalArgumentException("Unknown module: " + name);
        };
    }
}
