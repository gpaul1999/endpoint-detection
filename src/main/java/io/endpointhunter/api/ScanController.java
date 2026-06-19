package io.endpointhunter.api;

import io.endpointhunter.model.Endpoint;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/scans")
public class ScanController {

    private final ScanJobService scanJobService;

    public ScanController(ScanJobService scanJobService) {
        this.scanJobService = scanJobService;
    }

    @PostMapping
    public ResponseEntity<Map<String, String>> startScan(@RequestBody ScanRequest request) {
        if (request.target() == null || request.target().isBlank()) {
            return ResponseEntity.badRequest().body(Map.of("error", "target is required"));
        }
        String jobId = scanJobService.startScan(request.toConfig());
        return ResponseEntity.status(201).body(Map.of("jobId", jobId));
    }

    @GetMapping
    public List<ScanJobDto> listScans() {
        return scanJobService.allJobs().stream()
            .sorted(Comparator.comparing(
                j -> j.getStartedAt() != null ? j.getStartedAt() : java.time.Instant.MIN,
                Comparator.reverseOrder()))
            .map(ScanJobDto::summary)
            .collect(Collectors.toList());
    }

    @GetMapping("/{id}")
    public ResponseEntity<ScanJobDto> getScan(@PathVariable String id) {
        return scanJobService.getJob(id)
            .map(ScanJobDto::detail)
            .map(ResponseEntity::ok)
            .orElse(ResponseEntity.notFound().build());
    }

    @GetMapping(value = "/{id}/stream", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter streamScan(@PathVariable String id) {
        SseEmitter emitter = new SseEmitter(Long.MAX_VALUE);

        ScanJob job = scanJobService.getJob(id).orElse(null);
        if (job == null) {
            emitter.completeWithError(new RuntimeException("Job not found: " + id));
            return emitter;
        }

        // Send already-discovered endpoints
        for (Endpoint ep : job.getRegistry().all()) {
            try { emitter.send(SseEmitter.event().name("endpoint").data(ep)); }
            catch (Exception e) { emitter.completeWithError(e); return emitter; }
        }

        // Already finished
        if (job.getStatus() == ScanJob.Status.COMPLETE || job.getStatus() == ScanJob.Status.FAILED) {
            try { emitter.send(SseEmitter.event().name("complete")
                .data(Map.of("status", job.getStatus(), "total", job.getRegistry().size()))); }
            catch (Exception ignored) {}
            emitter.complete();
            return emitter;
        }

        // Live listeners
        Consumer<Endpoint> epListener = ep -> {
            try { emitter.send(SseEmitter.event().name("endpoint").data(ep)); }
            catch (Exception e) { emitter.completeWithError(e); }
        };
        Consumer<ScanJob.Status> doneListener = status -> {
            try { emitter.send(SseEmitter.event().name("complete")
                .data(Map.of("status", status, "total", job.getRegistry().size()))); }
            catch (Exception ignored) {}
            emitter.complete();
        };

        job.getRegistry().addListener(epListener);
        job.addCompletionListener(doneListener);

        Runnable cleanup = () -> {
            job.getRegistry().removeListener(epListener);
            job.removeCompletionListener(doneListener);
        };
        emitter.onCompletion(cleanup);
        emitter.onTimeout(cleanup);
        emitter.onError(e -> cleanup.run());

        return emitter;
    }
}
