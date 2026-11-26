package com.traceget.dto;

import jakarta.validation.constraints.NotBlank;

public record SignatureVerificationRequest(@NotBlank String signature) {
}
