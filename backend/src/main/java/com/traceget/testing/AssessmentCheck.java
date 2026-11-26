package com.traceget.testing;

import com.traceget.common.TestModule;
import com.traceget.entity.AssessmentEntity;
import com.traceget.verification.ProbeService;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import com.traceget.authentication.SessionContext;

public interface AssessmentCheck {
    TestModule module();

    List<AssessmentObservation> execute(
            AssessmentEntity assessment,
            ProbeService probes,
            Map<UUID, SessionContext> sessions) throws Exception;
}
