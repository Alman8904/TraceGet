package com.traceget.controller;

import com.traceget.dto.SignatureResponse;
import com.traceget.dto.SignatureVerificationRequest;
import com.traceget.service.AssessmentReportService;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/assessments/{assessmentId}/reports")
public class ReportController {
    private final AssessmentReportService reports;

    public ReportController(AssessmentReportService reports) {
        this.reports = reports;
    }

    @GetMapping("/json")
    public ResponseEntity<byte[]> json(@PathVariable UUID assessmentId) {
        return download(assessmentId + ".json", MediaType.APPLICATION_JSON,
                reports.json(assessmentId));
    }

    @GetMapping(value = "/html", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<byte[]> html(@PathVariable UUID assessmentId) {
        return download(assessmentId + ".html", MediaType.TEXT_HTML,
                reports.html(assessmentId));
    }

    @GetMapping(value = "/pdf", produces = MediaType.APPLICATION_PDF_VALUE)
    public ResponseEntity<byte[]> pdf(@PathVariable UUID assessmentId) {
        return download(assessmentId + ".pdf", MediaType.APPLICATION_PDF,
                reports.pdf(assessmentId));
    }

    @PostMapping("/sign")
    public SignatureResponse sign(@PathVariable UUID assessmentId) {
        return new SignatureResponse(reports.sign(assessmentId), true);
    }

    @PostMapping("/verify")
    public SignatureResponse verify(@PathVariable UUID assessmentId,
                                    @Valid @RequestBody SignatureVerificationRequest request) {
        return new SignatureResponse(null,
                reports.verify(assessmentId, request.signature()));
    }

    private static ResponseEntity<byte[]> download(
            String filename, MediaType type, byte[] content) {
        return ResponseEntity.ok()
                .contentType(type)
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + filename + "\"")
                .body(content);
    }
}
