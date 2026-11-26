package com.traceget.controller;

import com.traceget.dto.ShareLinkAnalysisRequest;
import com.traceget.dto.ShareLinkAnalysisResponse;
import com.traceget.service.AzureSasAnalyzer;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/sharing")
public class SharingAnalysisController {
    private final AzureSasAnalyzer analyzer;

    public SharingAnalysisController(AzureSasAnalyzer analyzer) {
        this.analyzer = analyzer;
    }

    @PostMapping("/analyze")
    public ShareLinkAnalysisResponse analyze(
            @Valid @RequestBody ShareLinkAnalysisRequest request) {
        return analyzer.analyze(request.url());
    }
}
