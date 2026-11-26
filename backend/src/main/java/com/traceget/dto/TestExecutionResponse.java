package com.traceget.dto;

import com.traceget.common.TestExecutionStatus;
import com.traceget.common.TestModule;

import java.time.Instant;
import java.util.UUID;

public record TestExecutionResponse(
        UUID id,
        TestModule module,
        TestExecutionStatus status,
        String testName,
        Instant startedAt,
        Instant completedAt,
        String errorSummary
) {
}
