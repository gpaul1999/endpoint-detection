package io.endpointhunter.cli;

import io.endpointhunter.core.Orchestrator;
import io.endpointhunter.core.ScanConfig;
import io.endpointhunter.modules.ModuleType;
import io.endpointhunter.report.OutputFormat;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.stream.Collectors;

@Command(
    name = "endpoint-hunter",
    description = "Modular reconnaissance tool for discovering HTTP and non-HTTP endpoints",
    mixinStandardHelpOptions = true,
    version = "1.0.0"
)
public class CliCommand implements Callable<Integer> {
    private static final Logger log = LoggerFactory.getLogger(CliCommand.class);

    @Parameters(index = "0", description = "Target base URL (e.g. https://example.com)")
    private String target;

    @Option(names = {"-d", "--depth"}, description = "Crawl depth [default: 3]", defaultValue = "3")
    private int depth;

    @Option(names = {"-t", "--threads"}, description = "Thread pool size [default: 20]", defaultValue = "20")
    private int threads;

    @Option(names = {"-w", "--wordlist"}, description = "Additional wordlist (repeatable)")
    private List<String> wordlists = new ArrayList<>();

    @Option(names = {"-c", "--cookie"}, description = "Cookie header value")
    private List<String> cookies = new ArrayList<>();

    @Option(names = {"-H", "--header"}, description = "Custom header, format: \"Name: Value\" (repeatable)")
    private List<String> headers = new ArrayList<>();

    @Option(names = {"-m", "--module"},
        description = "Enable specific module (repeatable): passive, crawler, js, fuzzer, protocol")
    private List<String> modules = new ArrayList<>();

    @Option(names = {"-o", "--output"}, description = "Output file path [default: ./report]",
        defaultValue = "./report")
    private String outputPath;

    @Option(names = {"-f", "--format"},
        description = "Output format: json|markdown|html|all [default: json]", defaultValue = "json")
    private String format;

    @Option(names = {"--timeout"}, description = "Request timeout in ms [default: 5000]",
        defaultValue = "5000")
    private int timeout;

    @Option(names = {"--no-subdomains"}, description = "Disable subdomain scanning",
        defaultValue = "false")
    private boolean noSubdomains;

    @Option(names = {"-v", "--verbose"}, description = "Verbose logging", defaultValue = "false")
    private boolean verbose;

    @Override
    public Integer call() throws Exception {
        if (verbose) {
            System.setProperty("logging.level.root", "DEBUG");
        }

        Map<String, String> headersMap = new LinkedHashMap<>();
        for (String h : headers) {
            int idx = h.indexOf(':');
            if (idx > 0) headersMap.put(h.substring(0, idx).trim(), h.substring(idx + 1).trim());
        }

        Set<ModuleType> enabledModules = modules.isEmpty()
            ? new HashSet<>(Arrays.asList(ModuleType.values()))
            : modules.stream().map(this::parseModuleType).collect(Collectors.toSet());

        ScanConfig config = new ScanConfig(
            target, depth, threads, timeout, wordlists, cookies, headersMap,
            true, !noSubdomains, enabledModules, parseOutputFormat(format)
        );

        new Orchestrator(config).run(Path.of(outputPath));
        return 0;
    }

    private ModuleType parseModuleType(String name) {
        return switch (name.toLowerCase()) {
            case "passive" -> ModuleType.PASSIVE;
            case "crawler" -> ModuleType.CRAWLER;
            case "js" -> ModuleType.JS_ANALYSIS;
            case "fuzzer" -> ModuleType.FUZZER;
            case "protocol" -> ModuleType.PROTOCOL_SCAN;
            default -> throw new IllegalArgumentException("Unknown module: " + name
                + ". Valid values: passive, crawler, js, fuzzer, protocol");
        };
    }

    private OutputFormat parseOutputFormat(String fmt) {
        return switch (fmt.toLowerCase()) {
            case "markdown", "md" -> OutputFormat.MARKDOWN;
            case "html" -> OutputFormat.HTML;
            case "all" -> OutputFormat.ALL;
            default -> OutputFormat.JSON;
        };
    }
}
