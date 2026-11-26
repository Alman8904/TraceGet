ALTER TABLE assessment
    ADD COLUMN target_application_id UUID
        REFERENCES target_application(id) ON DELETE SET NULL,
    ADD COLUMN selected_modules JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN started_at TIMESTAMPTZ,
    ADD COLUMN completed_at TIMESTAMPTZ,
    ADD COLUMN current_test VARCHAR(160),
    ADD COLUMN progress_completed INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN progress_total INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN error_summary VARCHAR(1000);

CREATE INDEX assessment_target_status_idx
    ON assessment (target_application_id, status, created_at DESC);

CREATE TABLE assessment_identity (
    assessment_id UUID NOT NULL
        REFERENCES assessment(id) ON DELETE CASCADE,
    identity_id UUID NOT NULL
        REFERENCES test_identity(id) ON DELETE CASCADE,
    PRIMARY KEY (assessment_id, identity_id)
);

CREATE INDEX assessment_identity_identity_idx
    ON assessment_identity(identity_id);

CREATE TABLE assessment_resource (
    assessment_id UUID NOT NULL
        REFERENCES assessment(id) ON DELETE CASCADE,
    resource_id UUID NOT NULL
        REFERENCES test_resource(id) ON DELETE CASCADE,
    PRIMARY KEY (assessment_id, resource_id)
);

CREATE INDEX assessment_resource_resource_idx
    ON assessment_resource(resource_id);
