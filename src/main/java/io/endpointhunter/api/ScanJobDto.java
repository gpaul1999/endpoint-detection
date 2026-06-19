package io.endpointhunter.api;

import io.endpointhunter.model.Endpoint;

import java.time.Instant;
import java.util.List;

public record ScanJobDto(
    String id,
    String target,
    String status,
    Instant startedAt,
    Instant completedAt,
    int endpointCount,
    String error,
    List<Endpoint> endpoints
) {
    static ScanJobDto summary(ScanJob job) {
        return new ScanJobDto(
            job.getId(), job.getConfig().targetUrl(), job.getStatus().name(),
            job.getStartedAt(), job.getCompletedAt(),
            job.getRegistry().size(), job.getErrorMessage(), null
        );
    }

    static ScanJobDto detail(ScanJob job) {
        List<Endpoint> eps = job.getStatus() == ScanJob.Status.COMPLETE
            ? job.getFinalEndpoints()
            : List.copyOf(job.getRegistry().all());
        return new ScanJobDto(
            job.getId(), job.getConfig().targetUrl(), job.getStatus().name(),
            job.getStartedAt(), job.getCompletedAt(),
            job.getRegistry().size(), job.getErrorMessage(), eps
        );
    }
}
