package com.traceget.demo;

import java.util.List;
import java.util.UUID;

public record DemoSetupResponse(
        String mode,
        UUID targetId,
        String targetName,
        String baseUri,
        List<String> seededIdentities,
        List<String> resourcePaths
) {
}
