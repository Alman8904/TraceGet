CREATE TABLE target_application (
    id UUID PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    base_uri VARCHAR(2048) NOT NULL,
    request_timeout_ms INTEGER NOT NULL DEFAULT 5000,
    max_response_bytes BIGINT NOT NULL DEFAULT 2097152,
    created_at TIMESTAMPTZ NOT NULL,
    version BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE test_identity (
    id UUID PRIMARY KEY,
    target_application_id UUID NOT NULL
        REFERENCES target_application(id) ON DELETE CASCADE,
    name VARCHAR(120) NOT NULL,
    role VARCHAR(32) NOT NULL,
    status VARCHAR(24) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    version BIGINT NOT NULL DEFAULT 0,
    CONSTRAINT test_identity_target_name_uq
        UNIQUE (target_application_id, name),
    CONSTRAINT test_identity_role_valid
        CHECK (role IN ('ANONYMOUS', 'STUDENT', 'EMPLOYEE', 'MANAGER', 'ADMINISTRATOR')),
    CONSTRAINT test_identity_status_valid
        CHECK (status IN ('ACTIVE', 'DISABLED'))
);

CREATE INDEX test_identity_target_idx ON test_identity(target_application_id);

CREATE TABLE authentication_profile (
    identity_id UUID PRIMARY KEY
        REFERENCES test_identity(id) ON DELETE CASCADE,
    method VARCHAR(32) NOT NULL,
    header_name VARCHAR(128),
    encrypted_credentials BYTEA NOT NULL,
    version BIGINT NOT NULL DEFAULT 0,
    CONSTRAINT authentication_profile_method_valid
        CHECK (method IN ('SESSION_COOKIE', 'BEARER_TOKEN', 'CUSTOM_HEADER'))
);

CREATE TABLE test_resource (
    id UUID PRIMARY KEY,
    target_application_id UUID NOT NULL
        REFERENCES target_application(id) ON DELETE CASCADE,
    owner_identity_id UUID
        REFERENCES test_identity(id) ON DELETE SET NULL,
    name VARCHAR(120) NOT NULL,
    resource_path VARCHAR(2048) NOT NULL,
    expected_sha256 VARCHAR(64),
    version BIGINT NOT NULL DEFAULT 0
);

CREATE INDEX test_resource_target_idx ON test_resource(target_application_id);

CREATE TABLE access_policy (
    id UUID PRIMARY KEY,
    resource_id UUID NOT NULL
        REFERENCES test_resource(id) ON DELETE CASCADE,
    role VARCHAR(32) NOT NULL,
    can_read BOOLEAN NOT NULL,
    version BIGINT NOT NULL DEFAULT 0,
    CONSTRAINT access_policy_resource_role_uq UNIQUE (resource_id, role),
    CONSTRAINT access_policy_role_valid
        CHECK (role IN ('ANONYMOUS', 'STUDENT', 'EMPLOYEE', 'MANAGER', 'ADMINISTRATOR'))
);
