package com.traceget.dto;

import com.traceget.common.AssessmentStatus;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record AssessmentResponse(
        UUID id,
        UUID targetId,
        String targetName,
        AssessmentStatus status,
        List<String> modules,
        int progressCompleted,
        int progressTotal,
        String currentTest,
        long findingCount,
        String errorSummary,
        Instant createdAt,
        Instant startedAt,
        Instant completedAt
) {
}
