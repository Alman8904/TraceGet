package com.traceget.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.traceget.common.AssessmentStatus;
import com.traceget.dto.EvidenceResponse;
import com.traceget.dto.FindingResponse;
import com.traceget.entity.AssessmentEntity;
import com.traceget.entity.AssessmentReportEntity;
import com.traceget.repository.AssessmentReportRepository;
import com.traceget.repository.AssessmentRepository;
import com.traceget.repository.EvidenceRepository;
import com.traceget.repository.FindingRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
public class AssessmentReportService {
    private final AssessmentRepository assessments;
    private final FindingRepository findings;
    private final EvidenceRepository evidence;
    private final AssessmentReportRepository reports;
    private final AssessmentService assessmentService;
    private final ObjectMapper objectMapper;
    private final byte[] signingKey;

    public AssessmentReportService(AssessmentRepository assessments,
                                   FindingRepository findings,
                                   EvidenceRepository evidence,
                                   AssessmentReportRepository reports,
                                   AssessmentService assessmentService,
                                   ObjectMapper objectMapper,
                                   @Value("${app.encryption.key}") String base64Key) {
        this.assessments = assessments;
        this.findings = findings;
        this.evidence = evidence;
        this.reports = reports;
        this.assessmentService = assessmentService;
        this.objectMapper = objectMapper;
        this.signingKey = Base64.getDecoder().decode(base64Key);
    }

    @Transactional
    public String sign(UUID assessmentId) {
        AssessmentEntity assessment = assessments.findWithConfigurationById(assessmentId)
                .orElseThrow(() -> new IllegalArgumentException("Assessment not found"));
        if (assessment.getStatus() != AssessmentStatus.COMPLETED
                && assessment.getStatus() != AssessmentStatus.FAILED) {
            throw new IllegalArgumentException(
                    "Only finished assessments can be signed");
        }
        String signature = hmac(jsonBytes(reportData(assessmentId)));
        AssessmentReportEntity report = reports.findByAssessment_Id(assessmentId)
                .orElseGet(() -> new AssessmentReportEntity(assessment, signature));
        report.updateSignatureHmac(signature);
        reports.save(report);
        return signature;
    }

    @Transactional(readOnly = true)
    public boolean verify(UUID assessmentId, String providedSignature) {
        String stored = reports.findByAssessment_Id(assessmentId)
                .map(AssessmentReportEntity::getSignatureHmac)
                .orElseThrow(() -> new IllegalArgumentException("Report has not been signed"));
        String current = hmac(jsonBytes(reportData(assessmentId)));
        return constantTimeEquals(stored, current)
                && constantTimeEquals(stored, providedSignature);
    }

    @Transactional(readOnly = true)
    public byte[] json(UUID assessmentId) {
        return jsonBytes(reportData(assessmentId));
    }

    @Transactional(readOnly = true)
    public byte[] html(UUID assessmentId) {
        String json = new String(json(assessmentId), StandardCharsets.UTF_8);
        return ("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">"
                + "<title>TraceGet Assessment Report</title>"
                + "<style>body{font:14px system-ui;background:#0b1220;color:#e5e7eb;"
                + "margin:3rem}pre{white-space:pre-wrap;overflow-wrap:anywhere;"
                + "background:#111c30;padding:1.5rem;border-radius:12px}</style>"
                + "<h1>TraceGet Assessment Report</h1><pre>"
                + escapeHtml(json) + "</pre></html>").getBytes(StandardCharsets.UTF_8);
    }

    @Transactional(readOnly = true)
    public byte[] pdf(UUID assessmentId) {
        assessmentService.get(assessmentId);
        StringBuilder text = new StringBuilder("TraceGet Assessment Report\nAssessment: ")
                .append(assessmentId)
                .append("\nFinding count: ")
                .append(findings.countByAssessment_Id(assessmentId));
        for (FindingResponse finding : assessmentService.findings(assessmentId).stream()
                .limit(18).toList()) {
            text.append("\n").append(finding.severity()).append(" | ")
                    .append(finding.title());
        }
        text.append("\n\nUse the JSON or HTML export for complete evidence details.");
        return onePagePdf(text.toString());
    }

    private Map<String, Object> reportData(UUID assessmentId) {
        AssessmentEntity assessment = assessments.findWithConfigurationById(assessmentId)
                .orElseThrow(() -> new IllegalArgumentException("Assessment not found"));
        Map<String, Object> report = new LinkedHashMap<>();
        report.put("assessment", assessmentService.get(assessmentId));
        List<Map<String, Object>> findingRows = new ArrayList<>();
        for (FindingResponse finding : assessmentService.findings(assessmentId)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("finding", finding);
            List<EvidenceResponse> evidenceRows = evidence
                    .findAllByFinding_IdOrderByCapturedAt(finding.id()).stream()
                    .map(item -> new EvidenceResponse(item.getId(), finding.id(),
                            item.getSanitizedRequest(), item.getSanitizedResponse(),
                            item.getResponseSha256(), item.getCapturedAt()))
                    .toList();
            row.put("evidence", evidenceRows);
            findingRows.add(row);
        }
        report.put("findings", findingRows);
        return report;
    }

    private byte[] jsonBytes(Object value) {
        try {
            return objectMapper.writeValueAsBytes(value);
        } catch (JsonProcessingException exception) {
            throw new IllegalStateException("Could not serialize assessment report");
        }
    }

    private String hmac(byte[] content) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(signingKey, "HmacSHA256"));
            return java.util.HexFormat.of().formatHex(mac.doFinal(content));
        } catch (java.security.GeneralSecurityException exception) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable");
        }
    }

    private static boolean constantTimeEquals(String left, String right) {
        if (left == null || right == null) return false;
        return java.security.MessageDigest.isEqual(
                left.getBytes(StandardCharsets.US_ASCII),
                right.getBytes(StandardCharsets.US_ASCII));
    }

    private static String escapeHtml(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    private static byte[] onePagePdf(String content) {
        String safe = content.replace("\\", "\\\\").replace("(", "\\(")
                .replace(")", "\\)").replaceAll("[^\\x20-\\x7E\\n]", "?");
        String stream = "BT /F1 14 Tf 50 780 Td (TraceGet Assessment Report) Tj "
                + "/F1 10 Tf 0 -24 Td (" + safe.replace("\n", ") Tj 0 -16 Td (")
                + ") Tj ET";
        List<String> objects = List.of(
                "<< /Type /Catalog /Pages 2 0 R >>",
                "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                        + "/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
                "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                "<< /Length " + stream.getBytes(StandardCharsets.US_ASCII).length
                        + " >>\nstream\n" + stream + "\nendstream");
        StringBuilder pdf = new StringBuilder("%PDF-1.4\n");
        List<Integer> offsets = new ArrayList<>();
        for (int i = 0; i < objects.size(); i++) {
            offsets.add(pdf.toString().getBytes(StandardCharsets.US_ASCII).length);
            pdf.append(i + 1).append(" 0 obj\n").append(objects.get(i))
                    .append("\nendobj\n");
        }
        int xref = pdf.toString().getBytes(StandardCharsets.US_ASCII).length;
        pdf.append("xref\n0 ").append(objects.size() + 1)
                .append("\n0000000000 65535 f \n");
        for (int offset : offsets) {
            pdf.append(String.format("%010d 00000 n \n", offset));
        }
        pdf.append("trailer\n<< /Size ").append(objects.size() + 1)
                .append(" /Root 1 0 R >>\nstartxref\n").append(xref).append("\n%%EOF");
        return pdf.toString().getBytes(StandardCharsets.US_ASCII);
    }
}
