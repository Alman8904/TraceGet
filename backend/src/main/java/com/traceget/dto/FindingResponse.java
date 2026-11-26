package com.traceget.dto;

import com.traceget.common.FindingSeverity;
import com.traceget.common.FindingStatus;
import com.traceget.common.TestModule;

import java.time.Instant;
import java.util.UUID;

public record FindingResponse(
        UUID id,
        UUID assessmentId,
        TestModule category,
        String title,
        String affectedEndpoint,
        UUID resourceId,
        UUID identityId,
        String identityName,
        FindingSeverity severity,
        FindingStatus status,
        int confidence,
        String expectedBehavior,
        String actualBehavior,
        String explanation,
        String potentialImpact,
        String remediation,
        Instant discoveredAt
) {
}
