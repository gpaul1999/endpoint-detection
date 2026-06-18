package io.endpointhunter.modules;

import io.endpointhunter.core.EndpointRegistry;
import io.endpointhunter.core.ScanConfig;
import io.endpointhunter.model.Endpoint;

import java.util.List;

public interface ReconModule {
    ModuleType type();
    List<Endpoint> run(ScanConfig config, EndpointRegistry registry) throws Exception;
}
