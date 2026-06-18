package io.endpointhunter;

import io.endpointhunter.cli.CliCommand;
import picocli.CommandLine;

public class Main {
    public static void main(String[] args) {
        int exitCode = new CommandLine(new CliCommand()).execute(args);
        System.exit(exitCode);
    }
}
