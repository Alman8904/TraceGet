package com.traceget.dto;

import com.traceget.common.FindingStatus;
import jakarta.validation.constraints.NotNull;

public record FindingStatusRequest(@NotNull FindingStatus status) {
}
