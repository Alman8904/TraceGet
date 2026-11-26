package com.traceget.dto;

import java.util.List;
import java.util.UUID;

public record AssessmentIdentityResponse(
        UUID assessmentId,
        UUID targetApplicationId,
        List<TestIdentityResponse> identities
) {
}
