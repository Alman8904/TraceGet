CREATE TABLE test_execution (
    id UUID PRIMARY KEY,
    assessment_id UUID NOT NULL REFERENCES assessment(id) ON DELETE CASCADE,
    module VARCHAR(40) NOT NULL,
    status VARCHAR(24) NOT NULL,
    test_name VARCHAR(160) NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ,
    error_summary VARCHAR(1000)
);

CREATE INDEX test_execution_assessment_idx
    ON test_execution(assessment_id, started_at);

CREATE TABLE finding (
    id UUID PRIMARY KEY,
    assessment_id UUID NOT NULL REFERENCES assessment(id) ON DELETE CASCADE,
    resource_id UUID REFERENCES test_resource(id) ON DELETE SET NULL,
    identity_id UUID REFERENCES test_identity(id) ON DELETE SET NULL,
    category VARCHAR(40) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    status VARCHAR(24) NOT NULL,
    title VARCHAR(180) NOT NULL,
    affected_endpoint VARCHAR(2048) NOT NULL,
    expected_behavior VARCHAR(1000) NOT NULL,
    actual_behavior VARCHAR(1000) NOT NULL,
    confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    explanation VARCHAR(4000) NOT NULL,
    potential_impact VARCHAR(2000) NOT NULL,
    remediation VARCHAR(2000) NOT NULL,
    discovered_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX finding_assessment_idx ON finding(assessment_id, discovered_at DESC);
CREATE INDEX finding_severity_status_idx ON finding(severity, status);

CREATE TABLE evidence (
    id UUID PRIMARY KEY,
    finding_id UUID NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
    sanitized_request JSONB NOT NULL,
    sanitized_response JSONB NOT NULL,
    response_sha256 VARCHAR(64),
    captured_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX evidence_finding_idx ON evidence(finding_id);

CREATE TABLE assessment_report (
    id UUID PRIMARY KEY,
    assessment_id UUID NOT NULL UNIQUE REFERENCES assessment(id) ON DELETE CASCADE,
    signature_hmac VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
