package com.traceget.dto;

import java.util.UUID;

public record TestResourceResponse(
        UUID id,
        UUID targetApplicationId,
        String name,
        String resourcePath,
        UUID ownerIdentityId,
        String expectedSha256
) {
}
