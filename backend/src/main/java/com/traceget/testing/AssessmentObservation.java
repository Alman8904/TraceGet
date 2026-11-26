package com.traceget.testing;

import com.fasterxml.jackson.databind.JsonNode;
import com.traceget.common.FindingSeverity;
import com.traceget.common.FindingStatus;
import com.traceget.common.TestModule;
import com.traceget.entity.TestIdentityEntity;
import com.traceget.entity.TestResourceEntity;

public record AssessmentObservation(
        TestModule module,
        TestResourceEntity resource,
        TestIdentityEntity identity,
        FindingSeverity severity,
        FindingStatus status,
        String title,
        String expected,
        String actual,
        int confidence,
        String explanation,
        String impact,
        String remediation,
        JsonNode request,
        JsonNode response,
        String responseSha256
) {
}
