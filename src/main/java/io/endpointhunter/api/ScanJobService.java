package io.endpointhunter.api;

import io.endpointhunter.core.Orchestrator;
import io.endpointhunter.core.ScanConfig;
import io.endpointhunter.model.Endpoint;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

@Service
public class ScanJobService {

    private static final Logger log = LoggerFactory.getLogger(ScanJobService.class);

    private final ConcurrentHashMap<String, ScanJob> jobs = new ConcurrentHashMap<>();
    private final ExecutorService executor = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "scan-worker");
        t.setDaemon(true);
        return t;
    });

    public String startScan(ScanConfig config) {
        String id = UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        ScanJob job = new ScanJob(id, config);
        jobs.put(id, job);
        executor.submit(() -> runJob(job));
        log.info("[ScanJobService] Started job {} for {}", id, config.targetUrl());
        return id;
    }

    public Optional<ScanJob> getJob(String id) {
        return Optional.ofNullable(jobs.get(id));
    }

    public Collection<ScanJob> allJobs() {
        return jobs.values();
    }

    private void runJob(ScanJob job) {
        try {
            job.setStatus(ScanJob.Status.RUNNING);
            job.setStartedAt(Instant.now());
            List<Endpoint> result = new Orchestrator(job.getConfig(), job.getRegistry()).run(null);
            job.setFinalEndpoints(result);
            job.setStatus(ScanJob.Status.COMPLETE);
            log.info("[ScanJobService] Job {} done — {} endpoints", job.getId(), result.size());
        } catch (Exception e) {
            log.error("[ScanJobService] Job {} failed: {}", job.getId(), e.getMessage());
            job.setStatus(ScanJob.Status.FAILED);
            job.setErrorMessage(e.getMessage());
        } finally {
            job.setCompletedAt(Instant.now());
            job.notifyCompletion();
        }
    }
}
