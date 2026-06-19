package io.endpointhunter.api;

import io.endpointhunter.core.EndpointRegistry;
import io.endpointhunter.core.ScanConfig;
import io.endpointhunter.model.Endpoint;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

public class ScanJob {

    public enum Status { PENDING, RUNNING, COMPLETE, FAILED }

    private final String id;
    private final ScanConfig config;
    private final EndpointRegistry registry = new EndpointRegistry();
    private volatile Status status = Status.PENDING;
    private volatile Instant startedAt;
    private volatile Instant completedAt;
    private volatile String errorMessage;
    private volatile List<Endpoint> finalEndpoints = List.of();
    private final CopyOnWriteArrayList<Consumer<Status>> completionListeners = new CopyOnWriteArrayList<>();

    public ScanJob(String id, ScanConfig config) {
        this.id = id;
        this.config = config;
    }

    public String getId() { return id; }
    public ScanConfig getConfig() { return config; }
    public EndpointRegistry getRegistry() { return registry; }
    public Status getStatus() { return status; }
    public Instant getStartedAt() { return startedAt; }
    public Instant getCompletedAt() { return completedAt; }
    public String getErrorMessage() { return errorMessage; }
    public List<Endpoint> getFinalEndpoints() { return finalEndpoints; }

    void setStatus(Status status) { this.status = status; }
    void setStartedAt(Instant t) { this.startedAt = t; }
    void setCompletedAt(Instant t) { this.completedAt = t; }
    void setErrorMessage(String msg) { this.errorMessage = msg; }
    void setFinalEndpoints(List<Endpoint> eps) { this.finalEndpoints = eps; }

    public void addCompletionListener(Consumer<Status> listener) {
        completionListeners.add(listener);
    }

    public void removeCompletionListener(Consumer<Status> listener) {
        completionListeners.remove(listener);
    }

    void notifyCompletion() {
        completionListeners.forEach(l -> { try { l.accept(status); } catch (Exception ignored) {} });
    }
}
