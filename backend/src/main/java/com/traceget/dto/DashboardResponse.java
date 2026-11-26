package com.traceget.dto;

import java.util.List;
import java.util.Map;

public record DashboardResponse(
        long targetCount,
        long assessmentCount,
        long runningAssessments,
        long completedAssessments,
        long totalTests,
        long confirmedFindings,
        long potentialFindings,
        Map<String, Long> findingsBySeverity,
        List<AssessmentResponse> recentAssessments
) {
}
