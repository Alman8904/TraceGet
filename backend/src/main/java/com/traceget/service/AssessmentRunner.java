package com.traceget.service;

import com.traceget.authentication.SessionContext;
import com.traceget.common.AssessmentStatus;
import com.traceget.common.TestExecutionStatus;
import com.traceget.common.TestModule;
import com.traceget.entity.AssessmentEntity;
import com.traceget.testing.AssessmentCheck;
import com.traceget.testing.AssessmentObservation;
import com.traceget.verification.ProbeService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;

@Service
public class AssessmentRunner {
    private static final Logger log = LoggerFactory.getLogger(AssessmentRunner.class);

    private final Executor executor;
    private final AssessmentPersistenceService persistence;
    private final ProbeService probes;
    private final List<AssessmentCheck> checks;
    private final ConcurrentHashMap<UUID, Boolean> cancellation = new ConcurrentHashMap<>();

    public AssessmentRunner(@Qualifier("assessmentExecutor") Executor executor,
                            AssessmentPersistenceService persistence,
                            ProbeService probes,
                            List<AssessmentCheck> checks) {
        this.executor = executor;
        this.persistence = persistence;
        this.probes = probes;
        this.checks = checks;
    }

    public void submit(UUID assessmentId) {
        cancellation.put(assessmentId, false);
        try {
            executor.execute(() -> execute(assessmentId));
        } catch (RejectedExecutionException exception) {
            cancellation.remove(assessmentId);
            persistence.fail(assessmentId, "Assessment queue is full");
            log.warn("Assessment {} rejected because the bounded queue is full", assessmentId);
        }
    }

    public boolean cancel(UUID assessmentId) {
        if (!cancellation.containsKey(assessmentId)) return false;
        cancellation.put(assessmentId, true);
        return true;
    }

    private void execute(UUID assessmentId) {
        Map<UUID, SessionContext> sessions = new HashMap<>();
        try {
            AssessmentEntity assessment = persistence.getContext(assessmentId);
            if (assessment.getStatus() == AssessmentStatus.CANCELLED) return;
            List<TestModule> selected = selectedModules(assessment);
            Map<TestModule, AssessmentCheck> checkByModule = new HashMap<>();
            checks.forEach(check -> checkByModule.put(check.module(), check));
            persistence.begin(assessmentId, selected.size());
            int completed = 0;
            for (TestModule module : selected) {
                if (isCancelled(assessmentId)) {
                    persistence.cancel(assessmentId);
                    return;
                }
                persistence.updateProgress(assessmentId, module.name(), completed);
                AssessmentCheck check = checkByModule.get(module);
                UUID executionId = persistence.beginExecution(assessmentId, module);
                if (check == null) {
                    persistence.finishExecution(executionId,
                            TestExecutionStatus.FAILED,
                            "No supported assessment input is configured for this module");
                    completed++;
                    persistence.updateProgress(assessmentId, module.name(), completed);
                    continue;
                }
                try {
                    List<AssessmentObservation> observations = check.execute(
                            assessment, probes, sessions);
                    for (AssessmentObservation observation : observations) {
                        persistence.recordFinding(assessmentId, observation);
                    }
                    persistence.finishExecution(executionId,
                            TestExecutionStatus.COMPLETED, null);
                } catch (Exception exception) {
                    log.warn("Assessment {} module {} failed ({})", assessmentId,
                            module, exception.getClass().getSimpleName());
                    persistence.finishExecution(executionId,
                            TestExecutionStatus.FAILED,
                            exception instanceof UnsupportedOperationException
                                    ? "Unsupported: no compatible input is configured"
                                    : "Module failed; see server logs");
                }
                completed++;
                persistence.updateProgress(assessmentId, module.name(), completed);
            }
            if (isCancelled(assessmentId)) persistence.cancel(assessmentId);
            else persistence.complete(assessmentId);
        } catch (Exception exception) {
            log.error("Assessment {} could not be completed ({})", assessmentId,
                    exception.getClass().getSimpleName());
            persistence.fail(assessmentId, "Assessment execution failed");
        } finally {
            sessions.clear();
            cancellation.remove(assessmentId);
        }
    }

    private boolean isCancelled(UUID id) {
        return Boolean.TRUE.equals(cancellation.get(id));
    }

    private static List<TestModule> selectedModules(AssessmentEntity assessment) {
        if (!assessment.getSelectedModules().isArray()) return List.of();
        List<TestModule> modules = new ArrayList<>();
        for (var selected : assessment.getSelectedModules()) {
            if (selected.isTextual()) {
                try {
                    modules.add(TestModule.valueOf(selected.asText()));
                } catch (IllegalArgumentException ignored) {
                    // Invalid modules are rejected by request validation.
                }
            }
        }
        return modules;
    }
}
