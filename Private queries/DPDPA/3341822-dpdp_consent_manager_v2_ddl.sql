-- ============================================================================
-- DPDP CONSENT MANAGER FRAMEWORK — BASELINE V2 POSTGRESQL 18 SCHEMA DDL
-- ============================================================================
-- Target Engine     : PostgreSQL 18 (Multi-AZ + Cross-Region Read Replica, India)
-- Extensions        : pgcrypto, pg_partman, pgaudit (log_parameter = off)
-- Application       : Standalone Consent Manager Control Plane
--                     (Java 25 LTS / Spring Boot 4.2.x / Spring Modulith / jOOQ / Flyway)
-- Identity Plane    : Physically separate Keycloak 26+ PostgreSQL 18 DB (keycloak_db)
-- Regulatory Basis  : Digital Personal Data Protection Act, 2023 & DPDP Rules, 2025
--                     BSA 2023 s.63, CERT-In Directions 2022, IT Act 2000
-- Classification    : Baseline V2 (43 Tables across 7 Logical Schemas + 3 Views + 8 Roles)
--                     Mapped 1:1 to the 8 Spring Modulith DPDP Domains & 4 Hexagonal Ports
--                     Includes multi-application source/target lineage (fiduciary_applications).
-- Operational Scope : Strictly Adult (18+) Data Principals Only (no below-18 / child
--                     accounts). Separate Lawful Guardian (Sec 9(1) Adult PwD /
--                     Court-Appointed) and Nominee (Sec 14) sections — all 18+.
-- Authoring Note    : Strictly non-destructive DDL. Identity Vault PII is cryptographically
--                     decoupled from the 7-year immutable consent_ledger via HMAC-SHA256
--                     pairwise principal_token. Ledger uses per-principal SHA-256 hash
--                     chains (ledger_chain_heads) + hourly SHA-512 Merkle checkpoints
--                     anchored to CCA RFC 3161 TSA + Compliance WORM + Daily Verifier.
-- ============================================================================

-- ============================================================================
-- SECTION 0: EXTENSIONS, ROLES, SCHEMAS & SHARED TRIGGER FUNCTIONS
-- ============================================================================

-- Install extensions safely: succeeds when executed as superuser / rds_superuser,
-- and logs a non-fatal NOTICE in restricted client/PopSQL sessions (core DDL uses
-- built-in PG 18 uuidv7() and pg_catalog.sha256() and does not depend on pgcrypto).
CREATE SCHEMA IF NOT EXISTS partman;
DO $$
BEGIN
    BEGIN
        CREATE EXTENSION IF NOT EXISTS pgcrypto;
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE NOTICE 'Skipping pgcrypto extension creation (requires superuser); built-in pg_catalog.sha256() remains available.';
    END;

    IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'pg_partman') THEN
        BEGIN
            CREATE EXTENSION IF NOT EXISTS pg_partman SCHEMA partman;
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE NOTICE 'Skipping pg_partman extension creation (requires superuser).';
        END;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'pgaudit') THEN
        BEGIN
            CREATE EXTENSION IF NOT EXISTS pgaudit;
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE NOTICE 'Skipping pgaudit extension creation (requires superuser).';
        END;
    END IF;
END
$$;

-- Baseline PostgreSQL 18 pgaudit note (apply at RDS Parameter Group / postgresql.conf):
--   pgaudit.log = 'ddl,role,write'
--   pgaudit.log_parameter = off   (mandatory: never log encrypted PII / blind-index params)
--   rds.force_ssl = 1             (enforce TLS 1.3 on all JDBC/driver connections)

-- Provision least-privilege database roles (4 core/ops + 3 zero-trust Vault roles + 1 auditor)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'flyway_migrator') THEN
        CREATE ROLE flyway_migrator NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ledger_writer') THEN
        CREATE ROLE ledger_writer NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'outbox_worker') THEN
        CREATE ROLE outbox_worker NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'partition_mgr') THEN
        CREATE ROLE partition_mgr NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vault_reader') THEN
        CREATE ROLE vault_reader NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vault_writer') THEN
        CREATE ROLE vault_writer NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'retention_sweeper') THEN
        CREATE ROLE retention_sweeper NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'readonly_auditor') THEN
        CREATE ROLE readonly_auditor NOLOGIN;
    END IF;
END
$$;

CREATE SCHEMA IF NOT EXISTS security_audit;
CREATE SCHEMA IF NOT EXISTS identity_vault;
CREATE SCHEMA IF NOT EXISTS fiduciary_registry;
CREATE SCHEMA IF NOT EXISTS notice_repo;
CREATE SCHEMA IF NOT EXISTS consent_ledger;
CREATE SCHEMA IF NOT EXISTS integration_outbox;
CREATE SCHEMA IF NOT EXISTS rights_grievance;

-- Trigger: Enforce strict append-only immutability (blocks UPDATE and DELETE)
CREATE OR REPLACE FUNCTION security_audit.prevent_row_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'Immutability violation on %.%: % operations are strictly prohibited by DPDP First Schedule Part B.3 / Rule 6.',
        TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP
        USING ERRCODE = '42501';
END;
$$;

-- Trigger: Enforce updated_at timestamp maintenance on mutable tables
CREATE OR REPLACE FUNCTION security_audit.touch_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := NOW();
    RETURN NEW;
END;
$$;

-- Trigger: Protect published consent notice versions from silent content modification
CREATE OR REPLACE FUNCTION security_audit.enforce_published_notice_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Deletion of consent_notice_versions is prohibited (7-year evidence requirement).'
            USING ERRCODE = '42501';
    END IF;

    IF OLD.version_status <> 'DRAFT' THEN
        IF NEW.notice_id <> OLD.notice_id
           OR NEW.version_label <> OLD.version_label
           OR NEW.effective_from IS DISTINCT FROM OLD.effective_from
           OR NEW.dpo_contact_snapshot <> OLD.dpo_contact_snapshot
           OR NEW.rights_exercise_url <> OLD.rights_exercise_url
           OR NEW.dpbi_complaint_url <> OLD.dpbi_complaint_url
           OR NEW.withdrawal_ease_note <> OLD.withdrawal_ease_note
           OR NEW.published_at IS DISTINCT FROM OLD.published_at THEN
            RAISE EXCEPTION 'Published notice version % cannot have immutable content altered; create a new version.', OLD.notice_version_id
                USING ERRCODE = '42501';
        END IF;

        IF NEW.version_status = 'DRAFT' THEN
            RAISE EXCEPTION 'Notice version % cannot revert from % back to DRAFT.', OLD.notice_version_id, OLD.version_status
                USING ERRCODE = '23514';
        END IF;

        IF OLD.version_status = 'RETIRED' AND NEW.version_status <> 'RETIRED' THEN
            RAISE EXCEPTION 'Retired notice version % cannot transition back to %.', OLD.notice_version_id, NEW.version_status
                USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

-- Trigger: Lock child notice purpose & category bindings once parent notice version leaves DRAFT
CREATE OR REPLACE FUNCTION security_audit.enforce_child_notice_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_parent_version_id UUID;
    v_parent_status     VARCHAR(20);
BEGIN
    IF TG_TABLE_NAME = 'notice_version_purposes' THEN
        v_parent_version_id := COALESCE(OLD.notice_version_id, NEW.notice_version_id);
    ELSE
        SELECT nvp.notice_version_id
          INTO v_parent_version_id
          FROM notice_repo.notice_version_purposes nvp
         WHERE nvp.notice_version_purpose_id = COALESCE(OLD.notice_version_purpose_id, NEW.notice_version_purpose_id);
    END IF;

    SELECT cnv.version_status
      INTO v_parent_status
      FROM notice_repo.consent_notice_versions cnv
     WHERE cnv.notice_version_id = v_parent_version_id;

    IF v_parent_status IS DISTINCT FROM 'DRAFT' THEN
        RAISE EXCEPTION 'Immutability violation on %.%: parent notice version % has status %.',
            TG_TABLE_SCHEMA, TG_TABLE_NAME, v_parent_version_id, v_parent_status
            USING ERRCODE = '42501';
    END IF;

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

-- Trigger: Lock consent_request_purposes once an explicit GRANTED or DENIED decision is recorded
CREATE OR REPLACE FUNCTION security_audit.enforce_request_purpose_immutability()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Deletion of consent_request_purposes is prohibited (Part B.3 evidence).'
            USING ERRCODE = '42501';
    END IF;

    IF OLD.decision_status IN ('GRANTED', 'DENIED') THEN
        RAISE EXCEPTION 'Decided request purpose % (%) cannot be modified.', OLD.request_purpose_id, OLD.decision_status
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

-- Trigger: Protect consent_grants provenance & enforce valid Finite State Machine transitions
CREATE OR REPLACE FUNCTION security_audit.enforce_consent_grant_invariants()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Hard deletion of consent_grants is prohibited; use WITHDRAWN/EXPIRED/SUPERSEDED transitions.'
            USING ERRCODE = '42501';
    END IF;

    -- Immutable provenance fields may never be altered post-creation
    IF NEW.consent_id <> OLD.consent_id
       OR NEW.request_id <> OLD.request_id
       OR NEW.principal_token <> OLD.principal_token
       OR NEW.granted_by_actor_type <> OLD.granted_by_actor_type
       OR NEW.acting_actor_token <> OLD.acting_actor_token
       OR NEW.representative_ref_id IS DISTINCT FROM OLD.representative_ref_id
       OR NEW.verification_ref_id IS DISTINCT FROM OLD.verification_ref_id
       OR NEW.fiduciary_id <> OLD.fiduciary_id
       OR NEW.source_app_id IS DISTINCT FROM OLD.source_app_id
       OR NEW.purpose_id <> OLD.purpose_id
       OR NEW.notice_version_id <> OLD.notice_version_id
       OR NEW.localization_id <> OLD.localization_id
       OR NEW.notice_sha256 <> OLD.notice_sha256
       OR NEW.source_channel <> OLD.source_channel
       OR NEW.affirmative_action <> OLD.affirmative_action
       OR NEW.granted_at <> OLD.granted_at
       OR NEW.valid_from <> OLD.valid_from THEN
        RAISE EXCEPTION 'Immutable provenance columns on consent_grants (%) cannot be modified.', OLD.consent_id
            USING ERRCODE = '42501';
    END IF;

    -- Terminal states cannot revert to ACTIVE or overwrite historical terminal timestamps
    IF OLD.current_status IN ('WITHDRAWN', 'EXPIRED', 'SUPERSEDED') THEN
        IF NEW.current_status <> OLD.current_status THEN
            RAISE EXCEPTION 'Invalid consent state transition from terminal state % to % for consent %.',
                OLD.current_status, NEW.current_status, OLD.consent_id
                USING ERRCODE = '23514';
        END IF;
        IF NEW.withdrawn_at IS DISTINCT FROM OLD.withdrawn_at
           OR NEW.valid_until IS DISTINCT FROM OLD.valid_until
           OR (OLD.superseded_by_consent_id IS NOT NULL AND NEW.superseded_by_consent_id IS DISTINCT FROM OLD.superseded_by_consent_id) THEN
            RAISE EXCEPTION 'Terminal grant % timestamps or supersession link cannot be altered.', OLD.consent_id
                USING ERRCODE = '42501';
        END IF;
    END IF;

    NEW.state_version := OLD.state_version + 1;
    NEW.updated_at := NOW();
    RETURN NEW;
END;
$$;

-- Trigger: Enforce Data Principal Vault FSM, deletion tenure clock & Sec 12 erasure invariants
CREATE OR REPLACE FUNCTION security_audit.enforce_data_principal_invariants()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Physical DELETE of data_principals is prohibited; execute Sec 12 crypto-shredding via fn_execute_profile_erasure().'
            USING ERRCODE = '42501';
    END IF;

    IF NEW.principal_id <> OLD.principal_id
       OR NEW.principal_token <> OLD.principal_token
       OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'Immutable Vault identity columns on data_principals (%) cannot be modified.', OLD.principal_id
            USING ERRCODE = '42501';
    END IF;

    IF OLD.account_status = 'ERASED' THEN
        RAISE EXCEPTION 'Terminal ERASED profile % cannot be reactivated or modified.', OLD.principal_id
            USING ERRCODE = '23514';
    END IF;

    IF NEW.account_status IN ('ERASURE_PENDING', 'ERASED') AND (OLD.legal_hold_active = TRUE OR NEW.legal_hold_active = TRUE) THEN
        RAISE EXCEPTION 'Profile % cannot transition to % while legal_hold_active is TRUE.', OLD.principal_id, NEW.account_status
            USING ERRCODE = '23514';
    END IF;

    IF OLD.account_status = 'ERASURE_PENDING' AND NEW.account_status = 'ACTIVE' AND NEW.legal_hold_active = FALSE THEN
        RAISE EXCEPTION 'Profile % in ERASURE_PENDING cannot return directly to ACTIVE without hold/review.', OLD.principal_id
            USING ERRCODE = '23514';
    END IF;

    IF (NEW.last_activity_at IS DISTINCT FROM OLD.last_activity_at OR NEW.retention_tenure_days IS DISTINCT FROM OLD.retention_tenure_days)
       AND NEW.deletion_clock_status = 'RUNNING' THEN
        NEW.deletion_scheduled_at := NEW.last_activity_at + make_interval(days => NEW.retention_tenure_days);
    END IF;

    IF NEW.account_status IS DISTINCT FROM OLD.account_status
       OR NEW.deletion_clock_status IS DISTINCT FROM OLD.deletion_clock_status THEN
        NEW.last_status_changed_at := NOW();
    END IF;

    NEW.updated_at := NOW();
    RETURN NEW;
END;
$$;

-- Trigger: Append immutable Vault profile lifecycle events on every INSERT or state/clock/PII change
CREATE OR REPLACE FUNCTION security_audit.log_data_principal_lifecycle()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, identity_vault, security_audit
AS $$
DECLARE
    v_event_type VARCHAR(36);
    v_actor_role VARCHAR(48);
    v_corr_id    VARCHAR(64);
    v_details    JSONB;
BEGIN
    v_actor_role := COALESCE(NULLIF(current_setting('app.actor_id', TRUE), ''), CURRENT_USER);
    v_corr_id    := COALESCE(NULLIF(current_setting('app.correlation_id', TRUE), ''), 'db-trigger-' || uuidv7()::TEXT);

    IF TG_OP = 'INSERT' THEN
        v_event_type := 'PROFILE_CREATED';
        v_details := jsonb_build_object(
            'retention_tenure_days', NEW.retention_tenure_days,
            'deletion_scheduled_at', NEW.deletion_scheduled_at
        );
        INSERT INTO identity_vault.profile_lifecycle_events (
            principal_id, principal_token, event_type, prev_account_status, new_account_status,
            prev_clock_status, new_clock_status, scheduled_deletion_at, actor_role, correlation_id, event_details_jsonb
        ) VALUES (
            NEW.principal_id, NEW.principal_token, v_event_type, NULL, NEW.account_status,
            NULL, NEW.deletion_clock_status, NEW.deletion_scheduled_at, v_actor_role, v_corr_id, v_details
        );
        RETURN NEW;
    END IF;

    IF NEW.account_status = 'ERASED' AND OLD.account_status <> 'ERASED' THEN
        v_event_type := 'PROFILE_CRYPTO_SHREDDED';
    ELSIF NEW.legal_hold_active = TRUE AND OLD.legal_hold_active = FALSE THEN
        v_event_type := 'LEGAL_HOLD_PLACED';
    ELSIF NEW.legal_hold_active = FALSE AND OLD.legal_hold_active = TRUE THEN
        v_event_type := 'LEGAL_HOLD_RELEASED';
    ELSIF NEW.account_status = 'GRACE_PERIOD_48H' AND OLD.account_status <> 'GRACE_PERIOD_48H' THEN
        v_event_type := 'PRE_ERASURE_48H_NOTICE_SENT';
    ELSIF NEW.account_status = 'DORMANT_WARNING' AND OLD.account_status <> 'DORMANT_WARNING' THEN
        v_event_type := 'DORMANT_WARNING_ISSUED';
    ELSIF NEW.account_status = 'ERASURE_PENDING' AND OLD.account_status <> 'ERASURE_PENDING' THEN
        v_event_type := 'ERASURE_QUEUED';
    ELSIF NEW.last_activity_at IS DISTINCT FROM OLD.last_activity_at THEN
        v_event_type := 'ACTIVITY_CLOCK_RESET';
    ELSIF NEW.retention_tenure_days IS DISTINCT FROM OLD.retention_tenure_days THEN
        v_event_type := 'TENURE_UPDATED';
    ELSIF NEW.encrypted_full_name IS DISTINCT FROM OLD.encrypted_full_name
       OR NEW.encrypted_email IS DISTINCT FROM OLD.encrypted_email
       OR NEW.encrypted_phone IS DISTINCT FROM OLD.encrypted_phone
       OR NEW.dek_key_ref IS DISTINCT FROM OLD.dek_key_ref
       OR NEW.preferred_lang_code IS DISTINCT FROM OLD.preferred_lang_code THEN
        v_event_type := 'PII_WRITE_UPDATED';
    ELSE
        v_event_type := 'TENURE_UPDATED';
    END IF;

    IF NEW.account_status IS DISTINCT FROM OLD.account_status
       OR NEW.deletion_clock_status IS DISTINCT FROM OLD.deletion_clock_status
       OR NEW.legal_hold_active IS DISTINCT FROM OLD.legal_hold_active
       OR NEW.last_activity_at IS DISTINCT FROM OLD.last_activity_at
       OR NEW.retention_tenure_days IS DISTINCT FROM OLD.retention_tenure_days
       OR NEW.deletion_scheduled_at IS DISTINCT FROM OLD.deletion_scheduled_at
       OR NEW.encrypted_full_name IS DISTINCT FROM OLD.encrypted_full_name
       OR NEW.encrypted_email IS DISTINCT FROM OLD.encrypted_email
       OR NEW.encrypted_phone IS DISTINCT FROM OLD.encrypted_phone THEN
        v_details := jsonb_build_object(
            'retention_tenure_days', NEW.retention_tenure_days,
            'legal_hold_active', NEW.legal_hold_active,
            'legal_hold_reason_code', NEW.legal_hold_reason_code,
            'grace_period_ends_at', NEW.grace_period_ends_at
        );
        INSERT INTO identity_vault.profile_lifecycle_events (
            principal_id, principal_token, event_type, prev_account_status, new_account_status,
            prev_clock_status, new_clock_status, scheduled_deletion_at, actor_role, correlation_id, event_details_jsonb
        ) VALUES (
            NEW.principal_id, NEW.principal_token, v_event_type, OLD.account_status, NEW.account_status,
            OLD.deletion_clock_status, NEW.deletion_clock_status, NEW.deletion_scheduled_at, v_actor_role, v_corr_id, v_details
        );
    END IF;

    RETURN NEW;
END;
$$;


-- ============================================================================
-- SECTION 1: FOUNDATIONAL SECURITY_AUDIT TABLES (KEYS, OPERATORS, RETENTION)
-- ============================================================================

-- 1.1 [V2-Essential] Asymmetric Signing Key Registry (ES256, RSA-PSS, ML-DSA-65) & 7-yr archive
-- Supports HsmSignerPort (AWS KMS, HashiCorp Vault, PKCS#11 HSM) & /.well-known/jwks.json + /v1/keys/retired
CREATE TABLE security_audit.cm_signing_keys (
    kid                 VARCHAR(64) PRIMARY KEY,
    hsm_provider        VARCHAR(32) NOT NULL DEFAULT 'AWS_KMS',
    hsm_key_ref         VARCHAR(256) NOT NULL,
    algorithm           VARCHAR(20) NOT NULL DEFAULT 'ES256',
    key_use             VARCHAR(16) NOT NULL DEFAULT 'sig',
    public_key_jwk      JSONB NOT NULL,
    key_status          VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
    activated_at        TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    retired_at          TIMESTAMP WITH TIME ZONE,
    retain_until        TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at          TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_cm_keys_provider CHECK (hsm_provider IN ('AWS_KMS', 'HASHICORP_VAULT', 'PKCS11_HSM')),
    CONSTRAINT chk_cm_keys_alg CHECK (algorithm IN ('ES256', 'ES384', 'PS256', 'PS384', 'ML-DSA-65')),
    CONSTRAINT chk_cm_keys_status CHECK (key_status IN ('ACTIVE', 'ROTATING', 'RETIRED', 'COMPROMISED')),
    CONSTRAINT chk_cm_keys_retain CHECK (retain_until >= activated_at + INTERVAL '7 years'),
    CONSTRAINT chk_cm_keys_retired_ts CHECK (
        (key_status = 'RETIRED' AND retired_at IS NOT NULL)
        OR (key_status <> 'RETIRED')
    )
);

CREATE OR REPLACE VIEW security_audit.v_active_jwks_keys
WITH (security_invoker = true) AS
SELECT kid, algorithm, key_use, public_key_jwk, key_status, activated_at
  FROM security_audit.cm_signing_keys
 WHERE key_status IN ('ACTIVE', 'ROTATING');

CREATE OR REPLACE VIEW security_audit.v_retired_keys_7yr
WITH (security_invoker = true) AS
SELECT kid, algorithm, key_use, public_key_jwk, key_status, activated_at, retired_at, retain_until
  FROM security_audit.cm_signing_keys
 WHERE key_status IN ('RETIRED', 'COMPROMISED')
   AND retain_until >= NOW();

-- 1.2 [V2-Essential] Internal Consent Manager operators (linked to Keycloak 26+ subject UUID)
CREATE TABLE security_audit.internal_operators (
    operator_id         UUID PRIMARY KEY DEFAULT uuidv7(),
    keycloak_subject_id UUID NOT NULL UNIQUE,
    operator_code       VARCHAR(32) NOT NULL UNIQUE,
    display_name        VARCHAR(120) NOT NULL,
    official_email      VARCHAR(254) NOT NULL UNIQUE,
    role_code           VARCHAR(32) NOT NULL,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    mfa_enforced        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_internal_op_role CHECK (
        role_code IN ('DPO', 'GRIEVANCE_OFFICER', 'COMPLIANCE_AUDITOR', 'OPS_ADMIN', 'SECURITY_LEAD')
    ),
    CONSTRAINT chk_internal_op_mfa CHECK (mfa_enforced = TRUE)
);

CREATE TRIGGER trg_internal_operators_updated
    BEFORE UPDATE ON security_audit.internal_operators
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();

-- 1.3 [V2-Recommended] Retention policy registry (180d CERT-In, 1yr Rule 6, 365d Vault, 7yr Ledger)
CREATE TABLE security_audit.retention_policies (
    policy_id            UUID PRIMARY KEY DEFAULT uuidv7(),
    policy_code          VARCHAR(64) NOT NULL UNIQUE,
    target_schema        VARCHAR(64) NOT NULL,
    target_table         VARCHAR(64) NOT NULL,
    regulatory_authority VARCHAR(128) NOT NULL,
    retention_days       INTEGER NOT NULL,
    archive_mode         VARCHAR(32) NOT NULL,
    erasure_action       VARCHAR(32) NOT NULL,
    is_active            BOOLEAN NOT NULL DEFAULT TRUE,
    created_at           TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_ret_days CHECK (retention_days > 0),
    CONSTRAINT chk_ret_archive CHECK (archive_mode IN ('HOT_DB', 'WORM_OBJECT_LOCK', 'PURGE_ON_EXPIRY')),
    CONSTRAINT chk_ret_action CHECK (erasure_action IN ('DROP_PARTITION', 'CRYPTO_SHRED', 'RETAIN_IMMUTABLE', 'TTL_PURGE'))
);

CREATE TRIGGER trg_retention_policies_updated
    BEFORE UPDATE ON security_audit.retention_policies
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();


-- ============================================================================
-- SECTION 2: IDENTITY_VAULT SCHEMA (ISOLATED MUTABLE PII — GUARDIANS & NOMINEES)
-- ============================================================================

-- 2.1 [V2-Essential] Data Principal PII vault decoupled from 7-yr ledger via principal_token
-- Note: keycloak_subject_id is nullable to support Guardian-managed Principals without direct logins.
CREATE TABLE identity_vault.data_principals (
    principal_id                UUID PRIMARY KEY DEFAULT uuidv7(),
    principal_token             CHAR(64) NOT NULL UNIQUE,
    keycloak_subject_id         UUID UNIQUE,
    dek_key_ref                 VARCHAR(128),
    encrypted_full_name         BYTEA,
    encrypted_email             BYTEA,
    encrypted_phone             BYTEA,
    email_blind_index           CHAR(64),
    phone_blind_index           CHAR(64),
    preferred_lang_code         VARCHAR(10) NOT NULL DEFAULT 'en-IN',
    is_adult_confirmed          BOOLEAN NOT NULL DEFAULT TRUE,
    account_status              VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    retention_tenure_days       INTEGER NOT NULL DEFAULT 365,
    last_activity_at            TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    deletion_clock_status       VARCHAR(28) NOT NULL DEFAULT 'RUNNING',
    deletion_scheduled_at       TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (NOW() + INTERVAL '365 days'),
    pre_erasure_notice_sent_at  TIMESTAMP WITH TIME ZONE,
    grace_period_ends_at        TIMESTAMP WITH TIME ZONE,
    legal_hold_active           BOOLEAN NOT NULL DEFAULT FALSE,
    legal_hold_reason_code      VARCHAR(48),
    legal_hold_set_at           TIMESTAMP WITH TIME ZONE,
    last_status_changed_at      TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    erased_at                   TIMESTAMP WITH TIME ZONE,
    created_at                  TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at                  TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_dp_token_hex CHECK (principal_token ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_dp_lang_eighth_schedule CHECK (
        preferred_lang_code IN (
            'en-IN', 'as-IN', 'bn-IN', 'brx-IN', 'doi-IN', 'gu-IN', 'hi-IN',
            'kn-IN', 'ks-IN', 'kok-IN', 'mai-IN', 'ml-IN', 'mni-IN', 'mr-IN',
            'ne-IN', 'or-IN', 'pa-IN', 'sa-IN', 'sat-IN', 'sd-IN', 'ta-IN',
            'te-IN', 'ur-IN'
        )
    ),
    CONSTRAINT chk_dp_acct_status CHECK (
        account_status IN ('ACTIVE', 'DORMANT_WARNING', 'GRACE_PERIOD_48H', 'LEGAL_HOLD', 'RESTRICTED', 'ERASURE_PENDING', 'ERASED')
    ),
    CONSTRAINT chk_dp_adult_only CHECK (is_adult_confirmed = TRUE),
    CONSTRAINT chk_dp_tenure_days CHECK (retention_tenure_days BETWEEN 30 AND 3650),
    CONSTRAINT chk_dp_clock_status CHECK (
        deletion_clock_status IN ('RUNNING', 'PAUSED_LEGAL_HOLD', 'PAUSED_ACTIVE_OBLIGATION', 'GRACE_NOTICE_48H', 'READY_FOR_ERASURE', 'STOPPED_ERASED')
    ),
    CONSTRAINT chk_dp_grace_48h CHECK (
        grace_period_ends_at IS NULL
        OR (pre_erasure_notice_sent_at IS NOT NULL AND grace_period_ends_at >= pre_erasure_notice_sent_at + INTERVAL '48 hours')
    ),
    CONSTRAINT chk_dp_hold_consistency CHECK (
        (legal_hold_active = TRUE
         AND deletion_clock_status IN ('PAUSED_LEGAL_HOLD', 'PAUSED_ACTIVE_OBLIGATION')
         AND legal_hold_reason_code IS NOT NULL
         AND legal_hold_set_at IS NOT NULL)
        OR (legal_hold_active = FALSE)
    ),
    CONSTRAINT chk_dp_erased_consistency CHECK (
        (account_status = 'ERASED'
         AND deletion_clock_status = 'STOPPED_ERASED'
         AND dek_key_ref IS NULL
         AND encrypted_full_name IS NULL
         AND encrypted_email IS NULL
         AND encrypted_phone IS NULL
         AND email_blind_index IS NULL
         AND phone_blind_index IS NULL
         AND keycloak_subject_id IS NULL
         AND legal_hold_active = FALSE
         AND erased_at IS NOT NULL)
        OR (account_status <> 'ERASED' AND deletion_clock_status <> 'STOPPED_ERASED')
    )
);

CREATE TRIGGER trg_data_principals_invariants
    BEFORE UPDATE OR DELETE ON identity_vault.data_principals
    FOR EACH ROW EXECUTE FUNCTION security_audit.enforce_data_principal_invariants();

CREATE TRIGGER trg_data_principals_lifecycle_audit
    AFTER INSERT OR UPDATE ON identity_vault.data_principals
    FOR EACH ROW EXECUTE FUNCTION security_audit.log_data_principal_lifecycle();

-- 2.2 [V2-Essential] Verifiable 18+ eligibility, identity, Guardian & Nominee assurances (Pluggable SPI)
-- Note: Below-18 child screening/onboarding is excluded; every Principal, Guardian & Nominee is 18+.
CREATE TABLE identity_vault.principal_verifications (
    verification_id           UUID PRIMARY KEY DEFAULT uuidv7(),
    principal_id              UUID NOT NULL REFERENCES identity_vault.data_principals(principal_id) ON DELETE RESTRICT,
    verification_purpose      VARCHAR(32) NOT NULL,
    provider_code             VARCHAR(40) NOT NULL,
    assurance_level           VARCHAR(24) NOT NULL,
    assurance_token_hash      CHAR(64) NOT NULL,
    age_eligibility_confirmed BOOLEAN NOT NULL DEFAULT TRUE,
    verification_status       VARCHAR(24) NOT NULL DEFAULT 'VERIFIED',
    verified_at               TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    expires_at                TIMESTAMP WITH TIME ZONE,
    created_at                TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_pv_purpose CHECK (
        verification_purpose IN ('IDENTITY_VERIFICATION', 'ADULT_AGE_CHECK', 'GUARDIAN_IDENTITY', 'GUARDIANSHIP_AUTHORITY', 'NOMINEE_IDENTITY', 'INCAPACITY_CLAIM')
    ),
    CONSTRAINT chk_pv_provider CHECK (
        provider_code IN ('DIGILOCKER', 'AADHAAR_VID_EKYC', 'VIRTUAL_TOKEN_SPI', 'MICRO_TXN_ESIGN', 'STATUTORY_GUARDIAN_CERT')
    ),
    CONSTRAINT chk_pv_status CHECK (verification_status IN ('PENDING', 'VERIFIED', 'FAILED', 'EXPIRED', 'REVOKED')),
    CONSTRAINT chk_pv_adult_only CHECK (verification_status <> 'VERIFIED' OR age_eligibility_confirmed = TRUE),
    CONSTRAINT chk_pv_token_hash CHECK (assurance_token_hash ~ '^[0-9a-f]{64}$')
);

-- 2.3 [V2-Essential] Separate Adult Lawful Guardian section (DPDP Act Sec 9(1) PwD / Court-Appointed)
-- Distinct from Sec 14 Nominees and excludes <18 child accounts; both Ward and Guardian are 18+.
CREATE TABLE identity_vault.principal_guardians (
    guardian_id                UUID PRIMARY KEY DEFAULT uuidv7(),
    principal_id               UUID NOT NULL REFERENCES identity_vault.data_principals(principal_id) ON DELETE RESTRICT,
    guardian_principal_id      UUID REFERENCES identity_vault.data_principals(principal_id) ON DELETE SET NULL,
    guardian_actor_token       CHAR(64) NOT NULL,
    relationship_type          VARCHAR(32) NOT NULL,
    guardian_adult_confirmed   BOOLEAN NOT NULL DEFAULT TRUE,
    dek_key_ref                VARCHAR(128),
    encrypted_guardian_name    BYTEA,
    encrypted_guardian_contact BYTEA,
    authority_proof_hash       CHAR(64) NOT NULL,
    verification_id            UUID REFERENCES identity_vault.principal_verifications(verification_id) ON DELETE RESTRICT,
    delegated_rights_scope     JSONB NOT NULL,
    guardian_status            VARCHAR(24) NOT NULL DEFAULT 'PENDING_VERIFICATION',
    verified_at                TIMESTAMP WITH TIME ZONE,
    valid_until                TIMESTAMP WITH TIME ZONE,
    revoked_at                 TIMESTAMP WITH TIME ZONE,
    erased_at                  TIMESTAMP WITH TIME ZONE,
    created_at                 TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at                 TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_pg_not_self CHECK (guardian_principal_id IS DISTINCT FROM principal_id),
    CONSTRAINT chk_pg_actor_token CHECK (guardian_actor_token ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_pg_proof_hash CHECK (authority_proof_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_pg_rel_type CHECK (relationship_type IN ('LAWFUL_GUARDIAN_PWD', 'PARENT_OF_ADULT_PWD', 'COURT_APPOINTED_GUARDIAN', 'STATUTORY_GUARDIAN')),
    CONSTRAINT chk_pg_adult_only CHECK (guardian_adult_confirmed = TRUE),
    CONSTRAINT chk_pg_status CHECK (
        guardian_status IN ('PENDING_VERIFICATION', 'ACTIVE', 'SUSPENDED', 'REVOKED', 'EXPIRED', 'ERASED')
    ),
    CONSTRAINT chk_pg_erased_consistency CHECK (
        (guardian_status = 'ERASED'
         AND dek_key_ref IS NULL
         AND encrypted_guardian_name IS NULL
         AND encrypted_guardian_contact IS NULL
         AND erased_at IS NOT NULL)
        OR (guardian_status <> 'ERASED')
    )
);

CREATE TRIGGER trg_principal_guardians_updated
    BEFORE UPDATE ON identity_vault.principal_guardians
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();

-- 2.4 [V2-Essential] Right to Nominate for death or incapacity (DPDPA Section 14)
-- Fixed in V2: encrypted_nominee_name/contact nullable on ERASED for clean Sec 12 crypto-shredding.
CREATE TABLE identity_vault.principal_nominations (
    nomination_id              UUID PRIMARY KEY DEFAULT uuidv7(),
    principal_id               UUID NOT NULL REFERENCES identity_vault.data_principals(principal_id) ON DELETE RESTRICT,
    nominee_principal_id       UUID REFERENCES identity_vault.data_principals(principal_id) ON DELETE SET NULL,
    nominee_actor_token        CHAR(64) NOT NULL,
    nominee_adult_confirmed    BOOLEAN NOT NULL DEFAULT TRUE,
    dek_key_ref                VARCHAR(128),
    encrypted_nominee_name     BYTEA,
    encrypted_nominee_contact  BYTEA,
    delegated_rights_scope     JSONB NOT NULL,
    nomination_status          VARCHAR(28) NOT NULL DEFAULT 'PENDING_ACCEPTANCE',
    accepted_at                TIMESTAMP WITH TIME ZONE,
    activation_trigger         VARCHAR(24),
    activation_proof_hash      CHAR(64),
    activation_verification_id UUID REFERENCES identity_vault.principal_verifications(verification_id) ON DELETE SET NULL,
    activated_at               TIMESTAMP WITH TIME ZONE,
    revoked_at                 TIMESTAMP WITH TIME ZONE,
    erased_at                  TIMESTAMP WITH TIME ZONE,
    created_at                 TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at                 TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_pn_not_self CHECK (nominee_principal_id IS DISTINCT FROM principal_id),
    CONSTRAINT chk_pn_actor_token CHECK (nominee_actor_token ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_pn_status CHECK (
        nomination_status IN ('PENDING_ACCEPTANCE', 'ACTIVE_DORMANT', 'ACTIVATION_REQUESTED', 'ACTIVATED', 'REVOKED', 'ERASED')
    ),
    CONSTRAINT chk_pn_adult_only CHECK (
        nomination_status NOT IN ('ACTIVE_DORMANT', 'ACTIVATED') OR nominee_adult_confirmed = TRUE
    ),
    CONSTRAINT chk_pn_trigger CHECK (
        activation_trigger IS NULL OR activation_trigger IN ('DEATH', 'MENTAL_INCAPACITY', 'BODILY_INFIRMITY')
    ),
    CONSTRAINT chk_pn_erased_consistency CHECK (
        (nomination_status = 'ERASED'
         AND dek_key_ref IS NULL
         AND encrypted_nominee_name IS NULL
         AND encrypted_nominee_contact IS NULL
         AND erased_at IS NOT NULL)
        OR (nomination_status <> 'ERASED')
    )
);

CREATE TRIGGER trg_principal_nominations_updated
    BEFORE UPDATE ON identity_vault.principal_nominations
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();

-- 2.5 [V2-Essential] Append-only audit log of Data Principal deletion clock, status & Vault access events
CREATE TABLE identity_vault.profile_lifecycle_events (
    lifecycle_event_id    UUID PRIMARY KEY DEFAULT uuidv7(),
    principal_id          UUID NOT NULL REFERENCES identity_vault.data_principals(principal_id) ON DELETE RESTRICT,
    principal_token       CHAR(64) NOT NULL,
    event_type            VARCHAR(36) NOT NULL,
    prev_account_status   VARCHAR(24),
    new_account_status    VARCHAR(24) NOT NULL,
    prev_clock_status     VARCHAR(28),
    new_clock_status      VARCHAR(28) NOT NULL,
    scheduled_deletion_at TIMESTAMP WITH TIME ZONE,
    actor_role            VARCHAR(48) NOT NULL,
    correlation_id        VARCHAR(64) NOT NULL,
    event_details_jsonb   JSONB NOT NULL DEFAULT '{}'::JSONB,
    occurred_at           TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_ple_token_hex CHECK (principal_token ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_ple_event_type CHECK (
        event_type IN (
            'PROFILE_CREATED', 'ACTIVITY_CLOCK_RESET', 'TENURE_UPDATED',
            'DORMANT_WARNING_ISSUED', 'PRE_ERASURE_48H_NOTICE_SENT',
            'LEGAL_HOLD_PLACED', 'LEGAL_HOLD_RELEASED', 'ERASURE_QUEUED',
            'PROFILE_CRYPTO_SHREDDED', 'PII_READ_ACCESSED', 'PII_WRITE_UPDATED',
            'GUARDIAN_LINKED', 'GUARDIAN_REVOKED', 'NOMINATION_REGISTERED', 'NOMINATION_ACTIVATED'
        )
    )
);

CREATE TRIGGER trg_profile_lifecycle_events_immutable
    BEFORE UPDATE OR DELETE ON identity_vault.profile_lifecycle_events
    FOR EACH ROW EXECUTE FUNCTION security_audit.prevent_row_mutation();

-- Non-PII operational view for deletion tenure countdown monitoring (zero ciphertext or blind indexes)
CREATE OR REPLACE VIEW identity_vault.v_profile_tenure_status
WITH (security_invoker = true) AS
SELECT
    principal_id,
    principal_token,
    preferred_lang_code,
    is_adult_confirmed,
    account_status,
    deletion_clock_status,
    retention_tenure_days,
    last_activity_at,
    deletion_scheduled_at,
    pre_erasure_notice_sent_at,
    grace_period_ends_at,
    legal_hold_active,
    legal_hold_reason_code,
    legal_hold_set_at,
    last_status_changed_at,
    erased_at,
    GREATEST(0, EXTRACT(EPOCH FROM (deletion_scheduled_at - NOW()))::BIGINT) AS seconds_until_deletion,
    created_at,
    updated_at
FROM identity_vault.data_principals;


-- ============================================================================
-- SECTION 3: FIDUCIARY_REGISTRY SCHEMA (ONBOARDED FIDUCIARIES, PROCESSORS & PURPOSES)
-- ============================================================================

-- 3.1 [V2-Essential] Registered / Onboarded Data Fiduciaries
CREATE TABLE fiduciary_registry.data_fiduciaries (
    fiduciary_id            UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_code          VARCHAR(48) NOT NULL UNIQUE,
    legal_name              VARCHAR(200) NOT NULL,
    registration_number     VARCHAR(64) NOT NULL,
    is_significant_df       BOOLEAN NOT NULL DEFAULT FALSE,
    dpo_contact_name        VARCHAR(120) NOT NULL,
    dpo_contact_email       VARCHAR(254) NOT NULL,
    dpo_contact_phone       VARCHAR(32),
    grievance_portal_url    VARCHAR(512) NOT NULL,
    hpke_public_key_jwk     JSONB,
    conflict_check_status   VARCHAR(24) NOT NULL DEFAULT 'PENDING',
    onboarding_status       VARCHAR(24) NOT NULL DEFAULT 'PENDING_REVIEW',
    approved_by_operator_id UUID REFERENCES security_audit.internal_operators(operator_id) ON DELETE SET NULL,
    onboarded_at            TIMESTAMP WITH TIME ZONE,
    created_at              TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_df_conflict CHECK (conflict_check_status IN ('PENDING', 'CLEARED', 'FLAGGED_BLOCKED')),
    CONSTRAINT chk_df_status CHECK (onboarding_status IN ('PENDING_REVIEW', 'ACTIVE', 'SUSPENDED', 'OFFBOARDED'))
);

CREATE TRIGGER trg_data_fiduciaries_updated
    BEFORE UPDATE ON fiduciary_registry.data_fiduciaries
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();

-- 3.2 [V2-Essential] Per-Fiduciary mTLS / OAuth2 private_key_jwt credentials
CREATE TABLE fiduciary_registry.fiduciary_credentials (
    credential_id         UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_id          UUID NOT NULL REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    oauth_client_id       VARCHAR(128) NOT NULL UNIQUE,
    mtls_cert_thumbprint  CHAR(64) NOT NULL,
    jwks_uri              VARCHAR(512),
    public_key_jwk        JSONB,
    allowed_scopes        TEXT[] NOT NULL,
    credential_status     VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
    valid_from            TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    valid_until           TIMESTAMP WITH TIME ZONE NOT NULL,
    revoked_at            TIMESTAMP WITH TIME ZONE,
    created_at            TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_fc_thumbprint CHECK (mtls_cert_thumbprint ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_fc_status CHECK (credential_status IN ('ACTIVE', 'ROTATING', 'EXPIRED', 'REVOKED')),
    CONSTRAINT chk_fc_validity CHECK (valid_until > valid_from)
);

-- 3.3 [V2-Essential] Fiduciary webhook & callback endpoints
CREATE TABLE fiduciary_registry.fiduciary_endpoints (
    endpoint_id            UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_id           UUID NOT NULL REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    endpoint_type          VARCHAR(32) NOT NULL,
    callback_url           VARCHAR(512) NOT NULL,
    subscribed_event_types TEXT[] NOT NULL,
    timeout_ms             INTEGER NOT NULL DEFAULT 5000,
    is_active              BOOLEAN NOT NULL DEFAULT TRUE,
    created_at             TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_fe_type CHECK (endpoint_type IN ('CONSENT_WEBHOOK', 'WITHDRAWAL_WEBHOOK', 'SHARING_WEBHOOK')),
    CONSTRAINT chk_fe_https CHECK (callback_url ~ '^https://'),
    CONSTRAINT chk_fe_timeout CHECK (timeout_ms BETWEEN 1000 AND 30000)
);

CREATE TRIGGER trg_fiduciary_endpoints_updated
    BEFORE UPDATE ON fiduciary_registry.fiduciary_endpoints
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();

-- 3.4 [V2-Essential] Connected Client Applications per Data Fiduciary (Multi-Application Lineage)
-- Identifies which specific application in the series (e.g., HIRE, IntelliHire, CRM, Web, LOS)
-- originated a notice, consent request, sharing instruction, webhook, or grievance.
CREATE TABLE fiduciary_registry.fiduciary_applications (
    app_id              UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_id        UUID NOT NULL REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    credential_id       UUID REFERENCES fiduciary_registry.fiduciary_credentials(credential_id) ON DELETE SET NULL,
    default_endpoint_id UUID REFERENCES fiduciary_registry.fiduciary_endpoints(endpoint_id) ON DELETE SET NULL,
    app_code            VARCHAR(48) NOT NULL,
    app_name            VARCHAR(160) NOT NULL,
    app_category        VARCHAR(32) NOT NULL,
    app_direction       VARCHAR(20) NOT NULL DEFAULT 'BIDIRECTIONAL',
    environment_tier    VARCHAR(16) NOT NULL DEFAULT 'PROD',
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_fa_fiduciary_app_code UNIQUE (fiduciary_id, app_code),
    CONSTRAINT chk_fa_category CHECK (
        app_category IN ('ATS_RECRUITMENT', 'AI_INTERVIEW', 'CRM_SALES', 'WEB_PORTAL', 'MOBILE_APP', 'LOS_FINTECH', 'EHR_HEALTH', 'INTERNAL_SERVICE')
    ),
    CONSTRAINT chk_fa_direction CHECK (app_direction IN ('INGRESS_ONLY', 'EGRESS_ONLY', 'BIDIRECTIONAL')),
    CONSTRAINT chk_fa_env CHECK (environment_tier IN ('PROD', 'SANDBOX', 'STAGING'))
);

CREATE TRIGGER trg_fiduciary_applications_updated
    BEFORE UPDATE ON fiduciary_registry.fiduciary_applications
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();

-- 3.5 [V2-Recommended] Fiduciary-declared Downstream Data Processors (Sec 6(6) cessation inventory)
-- Note: CM does not subcontract (Part B.6); tracks Fiduciary's own declared processors for cessation audit.
CREATE TABLE fiduciary_registry.fiduciary_processors (
    processor_id            UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_id            UUID NOT NULL REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    processor_code          VARCHAR(64) NOT NULL,
    legal_name              VARCHAR(200) NOT NULL,
    dpa_reference_code      VARCHAR(80) NOT NULL,
    dpa_effective_until     TIMESTAMP WITH TIME ZONE,
    processing_scope_summary VARCHAR(400) NOT NULL,
    cessation_sla_hours     INTEGER NOT NULL DEFAULT 24,
    is_active               BOOLEAN NOT NULL DEFAULT TRUE,
    created_at              TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_fp_fiduciary_code UNIQUE (fiduciary_id, processor_code),
    CONSTRAINT chk_fp_sla CHECK (cessation_sla_hours BETWEEN 1 AND 720)
);

CREATE TRIGGER trg_fiduciary_processors_updated
    BEFORE UPDATE ON fiduciary_registry.fiduciary_processors
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();

-- 3.6 [V2-Essential] Personal data category taxonomy (metadata only — ZERO actual PII values)
CREATE TABLE fiduciary_registry.personal_data_categories (
    category_id      UUID PRIMARY KEY DEFAULT uuidv7(),
    category_code    VARCHAR(48) NOT NULL UNIQUE,
    display_name     VARCHAR(120) NOT NULL,
    sensitivity_tier VARCHAR(24) NOT NULL,
    description      TEXT NOT NULL,
    is_active        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at       TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_pdc_tier CHECK (sensitivity_tier IN ('STANDARD', 'FINANCIAL', 'GOVERNMENT_ID', 'HEALTH_BIOMETRIC', 'DEVICE_CONTEXT'))
);

-- 3.7 [V2-Essential] Fiduciary-registered processing purposes (strictly Consent basis inside CM)
CREATE TABLE fiduciary_registry.processing_purposes (
    purpose_id            UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_id          UUID NOT NULL REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    purpose_code          VARCHAR(64) NOT NULL,
    purpose_title         VARCHAR(160) NOT NULL,
    plain_description     TEXT NOT NULL,
    lawful_basis          VARCHAR(24) NOT NULL DEFAULT 'CONSENT',
    default_validity_days INTEGER,
    is_active             BOOLEAN NOT NULL DEFAULT TRUE,
    created_at            TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_fiduciary_purpose_code UNIQUE (fiduciary_id, purpose_code),
    CONSTRAINT chk_pp_lawful_basis CHECK (lawful_basis = 'CONSENT'),
    CONSTRAINT chk_pp_validity CHECK (default_validity_days IS NULL OR default_validity_days > 0)
);

CREATE TRIGGER trg_processing_purposes_updated
    BEFORE UPDATE ON fiduciary_registry.processing_purposes
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();


-- ============================================================================
-- SECTION 4: NOTICE_REPO SCHEMA (VERSIONED 22-LANGUAGE NOTICES — SEC 5 & RULE 3)
-- ============================================================================

-- 4.1 [V2-Essential] Logical consent notice family per Data Fiduciary (optionally scoped to an Application)
CREATE TABLE notice_repo.consent_notices (
    notice_id    UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_id UUID NOT NULL REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    app_id       UUID REFERENCES fiduciary_registry.fiduciary_applications(app_id) ON DELETE RESTRICT,
    notice_code  VARCHAR(64) NOT NULL,
    service_name VARCHAR(200) NOT NULL,
    created_at   TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_fiduciary_notice_code UNIQUE (fiduciary_id, notice_code)
);

-- 4.2 [V2-Essential] Immutable published versions of a consent notice
CREATE TABLE notice_repo.consent_notice_versions (
    notice_version_id    UUID PRIMARY KEY DEFAULT uuidv7(),
    notice_id            UUID NOT NULL REFERENCES notice_repo.consent_notices(notice_id) ON DELETE RESTRICT,
    version_label        VARCHAR(24) NOT NULL,
    version_status       VARCHAR(20) NOT NULL DEFAULT 'DRAFT',
    dpo_contact_snapshot JSONB NOT NULL,
    rights_exercise_url  VARCHAR(512) NOT NULL,
    dpbi_complaint_url   VARCHAR(512) NOT NULL,
    withdrawal_ease_note TEXT NOT NULL,
    effective_from       TIMESTAMP WITH TIME ZONE,
    effective_to         TIMESTAMP WITH TIME ZONE,
    published_at         TIMESTAMP WITH TIME ZONE,
    created_at           TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_notice_version_label UNIQUE (notice_id, version_label),
    CONSTRAINT chk_cnv_status CHECK (version_status IN ('DRAFT', 'PUBLISHED', 'SUPERSEDED', 'RETIRED')),
    CONSTRAINT chk_cnv_effective CHECK (effective_to IS NULL OR effective_from IS NULL OR effective_to > effective_from)
);

CREATE TRIGGER trg_notice_versions_immutable
    BEFORE UPDATE OR DELETE ON notice_repo.consent_notice_versions
    FOR EACH ROW EXECUTE FUNCTION security_audit.enforce_published_notice_immutability();

-- 4.3 [V2-Essential] Multilingual localized notice snapshots (English + 22 Eighth Schedule languages)
CREATE TABLE notice_repo.consent_notice_localizations (
    localization_id       UUID PRIMARY KEY DEFAULT uuidv7(),
    notice_version_id     UUID NOT NULL REFERENCES notice_repo.consent_notice_versions(notice_version_id) ON DELETE RESTRICT,
    lang_code             VARCHAR(10) NOT NULL,
    is_rtl                BOOLEAN NOT NULL DEFAULT FALSE,
    localized_title       VARCHAR(250) NOT NULL,
    localized_body        TEXT NOT NULL,
    itemized_summary_json JSONB NOT NULL,
    notice_sha256         CHAR(64) NOT NULL,
    created_at            TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_notice_ver_lang UNIQUE (notice_version_id, lang_code),
    CONSTRAINT chk_cnl_sha256 CHECK (notice_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_cnl_eighth_schedule CHECK (
        lang_code IN (
            'en-IN', 'as-IN', 'bn-IN', 'brx-IN', 'doi-IN', 'gu-IN', 'hi-IN',
            'kn-IN', 'ks-IN', 'kok-IN', 'mai-IN', 'ml-IN', 'mni-IN', 'mr-IN',
            'ne-IN', 'or-IN', 'pa-IN', 'sa-IN', 'sat-IN', 'sd-IN', 'ta-IN',
            'te-IN', 'ur-IN'
        )
    )
);

CREATE TRIGGER trg_notice_localizations_immutable
    BEFORE UPDATE OR DELETE ON notice_repo.consent_notice_localizations
    FOR EACH ROW EXECUTE FUNCTION security_audit.prevent_row_mutation();

-- 4.4 [V2-Essential] Purposes bound into a specific notice version
CREATE TABLE notice_repo.notice_version_purposes (
    notice_version_purpose_id UUID PRIMARY KEY DEFAULT uuidv7(),
    notice_version_id         UUID NOT NULL REFERENCES notice_repo.consent_notice_versions(notice_version_id) ON DELETE RESTRICT,
    purpose_id                UUID NOT NULL REFERENCES fiduciary_registry.processing_purposes(purpose_id) ON DELETE RESTRICT,
    is_service_essential      BOOLEAN NOT NULL DEFAULT FALSE,
    retention_period_summary  VARCHAR(200) NOT NULL,
    goods_services_enabled    VARCHAR(250) NOT NULL,
    CONSTRAINT uq_nvp_version_purpose UNIQUE (notice_version_id, purpose_id)
);

CREATE TRIGGER trg_notice_version_purposes_immutable
    BEFORE UPDATE OR DELETE ON notice_repo.notice_version_purposes
    FOR EACH ROW EXECUTE FUNCTION security_audit.enforce_child_notice_immutability();

-- 4.5 [V2-Essential] Itemized personal data categories bound to each notice purpose (Sec 5(1)(i) & Sec 6(1))
CREATE TABLE notice_repo.notice_purpose_data_categories (
    notice_purpose_cat_id     UUID PRIMARY KEY DEFAULT uuidv7(),
    notice_version_purpose_id UUID NOT NULL REFERENCES notice_repo.notice_version_purposes(notice_version_purpose_id) ON DELETE RESTRICT,
    category_id               UUID NOT NULL REFERENCES fiduciary_registry.personal_data_categories(category_id) ON DELETE RESTRICT,
    itemized_field_labels     TEXT[] NOT NULL,
    is_strictly_necessary     BOOLEAN NOT NULL DEFAULT TRUE,
    CONSTRAINT uq_npdc_purpose_cat UNIQUE (notice_version_purpose_id, category_id)
);

CREATE TRIGGER trg_notice_purpose_data_categories_immutable
    BEFORE UPDATE OR DELETE ON notice_repo.notice_purpose_data_categories
    FOR EACH ROW EXECUTE FUNCTION security_audit.enforce_child_notice_immutability();


-- ============================================================================
-- SECTION 5: CONSENT_LEDGER SCHEMA (ZERO RAW PII — 7-YEAR IMMUTABLE CORE)
-- ============================================================================

-- 5.1 [V2-Essential] Consent initiation & notice presentation tracking
CREATE TABLE consent_ledger.consent_requests (
    request_id               UUID PRIMARY KEY DEFAULT uuidv7(),
    idempotency_key          VARCHAR(128) NOT NULL,
    principal_token          CHAR(64) NOT NULL,
    requested_by_actor_type  VARCHAR(24) NOT NULL DEFAULT 'DATA_PRINCIPAL',
    acting_actor_token       CHAR(64) NOT NULL,
    representative_ref_id    UUID,
    fiduciary_id             UUID NOT NULL REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    source_app_id            UUID REFERENCES fiduciary_registry.fiduciary_applications(app_id) ON DELETE RESTRICT,
    notice_version_id        UUID NOT NULL REFERENCES notice_repo.consent_notice_versions(notice_version_id) ON DELETE RESTRICT,
    localization_id          UUID NOT NULL REFERENCES notice_repo.consent_notice_localizations(localization_id) ON DELETE RESTRICT,
    notice_sha256            CHAR(64) NOT NULL,
    collection_channel       VARCHAR(24) NOT NULL,
    request_status           VARCHAR(24) NOT NULL DEFAULT 'INITIATED',
    presented_at             TIMESTAMP WITH TIME ZONE,
    decided_at               TIMESTAMP WITH TIME ZONE,
    expires_at               TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at               TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at               TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_cr_fiduciary_idem UNIQUE (fiduciary_id, idempotency_key),
    CONSTRAINT chk_cr_token CHECK (principal_token ~ '^[0-9a-f]{64}$' AND acting_actor_token ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_cr_actor_type CHECK (requested_by_actor_type IN ('DATA_PRINCIPAL', 'GUARDIAN', 'NOMINEE')),
    CONSTRAINT chk_cr_channel CHECK (collection_channel IN ('WEB_PORTAL', 'MOBILE_PWA', 'OIDC_REDIRECT', 'FIDUCIARY_API')),
    CONSTRAINT chk_cr_status CHECK (request_status IN ('INITIATED', 'PRESENTED', 'APPROVED', 'PARTIALLY_APPROVED', 'DENIED', 'EXPIRED', 'CANCELLED'))
);

CREATE TRIGGER trg_consent_requests_updated
    BEFORE UPDATE ON consent_ledger.consent_requests
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();

-- 5.2 [V2-Essential] Granular per-purpose decision inside a consent request (captures denials!)
CREATE TABLE consent_ledger.consent_request_purposes (
    request_purpose_id UUID PRIMARY KEY DEFAULT uuidv7(),
    request_id         UUID NOT NULL REFERENCES consent_ledger.consent_requests(request_id) ON DELETE RESTRICT,
    purpose_id         UUID NOT NULL REFERENCES fiduciary_registry.processing_purposes(purpose_id) ON DELETE RESTRICT,
    decision_status    VARCHAR(16) NOT NULL DEFAULT 'PENDING',
    affirmative_action BOOLEAN NOT NULL DEFAULT FALSE,
    decided_at         TIMESTAMP WITH TIME ZONE,
    CONSTRAINT uq_crp_req_purpose UNIQUE (request_id, purpose_id),
    CONSTRAINT chk_crp_decision CHECK (decision_status IN ('PENDING', 'GRANTED', 'DENIED')),
    CONSTRAINT chk_crp_affirmative CHECK (
        (decision_status = 'GRANTED' AND affirmative_action = TRUE)
        OR (decision_status IN ('PENDING', 'DENIED') AND affirmative_action = FALSE)
    )
);

CREATE TRIGGER trg_consent_request_purposes_immutable
    BEFORE UPDATE OR DELETE ON consent_ledger.consent_request_purposes
    FOR EACH ROW EXECUTE FUNCTION security_audit.enforce_request_purpose_immutability();

-- 5.3 [V2-Essential] Current operational consent state projection (one receipt per granted purpose)
CREATE TABLE consent_ledger.consent_grants (
    consent_id               UUID PRIMARY KEY DEFAULT uuidv7(),
    request_id               UUID NOT NULL REFERENCES consent_ledger.consent_requests(request_id) ON DELETE RESTRICT,
    principal_token          CHAR(64) NOT NULL,
    granted_by_actor_type    VARCHAR(24) NOT NULL DEFAULT 'DATA_PRINCIPAL',
    acting_actor_token       CHAR(64) NOT NULL,
    representative_ref_id    UUID,
    verification_ref_id      UUID,
    fiduciary_id             UUID NOT NULL REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    source_app_id            UUID REFERENCES fiduciary_registry.fiduciary_applications(app_id) ON DELETE RESTRICT,
    purpose_id               UUID NOT NULL REFERENCES fiduciary_registry.processing_purposes(purpose_id) ON DELETE RESTRICT,
    notice_version_id        UUID NOT NULL REFERENCES notice_repo.consent_notice_versions(notice_version_id) ON DELETE RESTRICT,
    localization_id          UUID NOT NULL REFERENCES notice_repo.consent_notice_localizations(localization_id) ON DELETE RESTRICT,
    notice_sha256            CHAR(64) NOT NULL,
    source_channel           VARCHAR(24) NOT NULL,
    current_status           VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
    affirmative_action       BOOLEAN NOT NULL DEFAULT TRUE,
    granted_at               TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    valid_from               TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    valid_until              TIMESTAMP WITH TIME ZONE,
    withdrawn_at             TIMESTAMP WITH TIME ZONE,
    superseded_by_consent_id UUID REFERENCES consent_ledger.consent_grants(consent_id) ON DELETE RESTRICT,
    state_version            INTEGER NOT NULL DEFAULT 1,
    updated_at               TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_cg_token CHECK (principal_token ~ '^[0-9a-f]{64}$' AND acting_actor_token ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_cg_actor_type CHECK (granted_by_actor_type IN ('DATA_PRINCIPAL', 'GUARDIAN', 'NOMINEE')),
    CONSTRAINT chk_cg_status CHECK (current_status IN ('ACTIVE', 'WITHDRAWN', 'EXPIRED', 'SUPERSEDED')),
    CONSTRAINT chk_cg_affirmative CHECK (affirmative_action = TRUE),
    CONSTRAINT chk_cg_validity CHECK (valid_until IS NULL OR valid_until > valid_from),
    CONSTRAINT chk_cg_not_self_superseded CHECK (superseded_by_consent_id IS DISTINCT FROM consent_id),
    CONSTRAINT chk_cg_withdrawn_ts CHECK (
        (current_status = 'WITHDRAWN' AND withdrawn_at IS NOT NULL)
        OR (current_status <> 'WITHDRAWN')
    )
);

CREATE TRIGGER trg_consent_grants_invariants
    BEFORE UPDATE OR DELETE ON consent_ledger.consent_grants
    FOR EACH ROW EXECUTE FUNCTION security_audit.enforce_consent_grant_invariants();

-- 5.4 [V2-Essential] Cryptographically signed JWS (ES256/RSA-PSS/ML-DSA-65) Consent & Withdrawal Artefacts
CREATE TABLE consent_ledger.consent_artefacts (
    artefact_id        UUID PRIMARY KEY DEFAULT uuidv7(),
    consent_id         UUID REFERENCES consent_ledger.consent_grants(consent_id) ON DELETE RESTRICT,
    request_id         UUID NOT NULL REFERENCES consent_ledger.consent_requests(request_id) ON DELETE RESTRICT,
    principal_token    CHAR(64) NOT NULL,
    acting_actor_type  VARCHAR(24) NOT NULL DEFAULT 'DATA_PRINCIPAL',
    acting_actor_token CHAR(64) NOT NULL,
    fiduciary_id       UUID NOT NULL REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    source_app_id      UUID REFERENCES fiduciary_registry.fiduciary_applications(app_id) ON DELETE RESTRICT,
    artefact_type      VARCHAR(24) NOT NULL,
    schema_version     VARCHAR(24) NOT NULL DEFAULT 'DPDP-CM-V2.0',
    signing_kid        VARCHAR(64) NOT NULL REFERENCES security_audit.cm_signing_keys(kid) ON DELETE RESTRICT,
    pqc_signing_kid    VARCHAR(64) REFERENCES security_audit.cm_signing_keys(kid) ON DELETE RESTRICT,
    payload_jsonb      JSONB NOT NULL,
    jws_compact        TEXT NOT NULL,
    pqc_signature_b64  TEXT,
    payload_sha256     CHAR(64) NOT NULL,
    issued_at          TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    expires_at         TIMESTAMP WITH TIME ZONE,
    CONSTRAINT chk_ca_token CHECK (principal_token ~ '^[0-9a-f]{64}$' AND acting_actor_token ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_ca_actor_type CHECK (acting_actor_type IN ('DATA_PRINCIPAL', 'GUARDIAN', 'NOMINEE', 'CM_SYSTEM')),
    CONSTRAINT chk_ca_type CHECK (artefact_type IN ('GRANT', 'DENIAL', 'WITHDRAWAL', 'RENEWAL', 'SHARING_INSTRUCTION')),
    CONSTRAINT chk_ca_sha256 CHECK (payload_sha256 ~ '^[0-9a-f]{64}$')
);

CREATE TRIGGER trg_consent_artefacts_immutable
    BEFORE UPDATE OR DELETE ON consent_ledger.consent_artefacts
    FOR EACH ROW EXECUTE FUNCTION security_audit.prevent_row_mutation();

-- 5.5 [V2-Essential] Consent withdrawals & Sec 6(6) Fiduciary + downstream processor cessation tracking
CREATE TABLE consent_ledger.consent_withdrawals (
    withdrawal_id                UUID PRIMARY KEY DEFAULT uuidv7(),
    consent_id                   UUID NOT NULL UNIQUE REFERENCES consent_ledger.consent_grants(consent_id) ON DELETE RESTRICT,
    withdrawal_artefact_id       UUID NOT NULL REFERENCES consent_ledger.consent_artefacts(artefact_id) ON DELETE RESTRICT,
    principal_token              CHAR(64) NOT NULL,
    acting_actor_type            VARCHAR(24) NOT NULL DEFAULT 'DATA_PRINCIPAL',
    acting_actor_token           CHAR(64) NOT NULL,
    representative_ref_id        UUID,
    fiduciary_id                 UUID NOT NULL REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    withdrawal_channel           VARCHAR(24) NOT NULL,
    withdrawal_reason_code       VARCHAR(40),
    requested_at                 TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    cessation_ack_status         VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    ack_due_at                   TIMESTAMP WITH TIME ZONE NOT NULL,
    ack_received_at              TIMESTAMP WITH TIME ZONE,
    ack_jws_signature            TEXT,
    ack_payload_sha256           CHAR(64),
    processor_cessation_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    processors_notified_count    INTEGER NOT NULL DEFAULT 0,
    dlq_escalated_at             TIMESTAMP WITH TIME ZONE,
    reconciled_at                TIMESTAMP WITH TIME ZONE,
    updated_at                   TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_cw_tokens CHECK (principal_token ~ '^[0-9a-f]{64}$' AND acting_actor_token ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_cw_actor_type CHECK (acting_actor_type IN ('DATA_PRINCIPAL', 'GUARDIAN', 'NOMINEE', 'CM_SYSTEM')),
    CONSTRAINT chk_cw_channel CHECK (withdrawal_channel IN ('WEB_PORTAL', 'MOBILE_PWA', 'FIDUCIARY_API', 'GRIEVANCE_ORDER')),
    CONSTRAINT chk_cw_ack_status CHECK (cessation_ack_status IN ('PENDING', 'NOTIFIED', 'ACKNOWLEDGED', 'OVERDUE', 'FAILED'))
);

CREATE TRIGGER trg_consent_withdrawals_updated
    BEFORE UPDATE ON consent_ledger.consent_withdrawals
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();

-- 5.6 [V2-Essential] Cross-Fiduciary data sharing instruction & HPKE blind-relay log (Part B.1 & B.3)
CREATE TABLE consent_ledger.data_sharing_events (
    sharing_event_id       UUID PRIMARY KEY DEFAULT uuidv7(),
    consent_id             UUID NOT NULL REFERENCES consent_ledger.consent_grants(consent_id) ON DELETE RESTRICT,
    artefact_id            UUID NOT NULL REFERENCES consent_ledger.consent_artefacts(artefact_id) ON DELETE RESTRICT,
    principal_token        CHAR(64) NOT NULL,
    acting_actor_type      VARCHAR(24) NOT NULL DEFAULT 'DATA_PRINCIPAL',
    acting_actor_token     CHAR(64) NOT NULL,
    source_fiduciary_id    UUID NOT NULL REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    source_app_id          UUID REFERENCES fiduciary_registry.fiduciary_applications(app_id) ON DELETE RESTRICT,
    recipient_fiduciary_id UUID NOT NULL REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    recipient_app_id       UUID REFERENCES fiduciary_registry.fiduciary_applications(app_id) ON DELETE RESTRICT,
    transfer_mode          VARCHAR(24) NOT NULL,
    ciphertext_sha256      CHAR(64),
    hpke_header_meta       JSONB,
    shared_at              TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_dse_tokens CHECK (principal_token ~ '^[0-9a-f]{64}$' AND acting_actor_token ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_dse_actor_type CHECK (acting_actor_type IN ('DATA_PRINCIPAL', 'GUARDIAN', 'NOMINEE')),
    CONSTRAINT chk_dse_distinct CHECK (source_fiduciary_id <> recipient_fiduciary_id),
    CONSTRAINT chk_dse_mode CHECK (transfer_mode IN ('CONTROL_PLANE_ONLY', 'HPKE_BLIND_RELAY')),
    CONSTRAINT chk_dse_hpke CHECK (
        (transfer_mode = 'HPKE_BLIND_RELAY' AND ciphertext_sha256 IS NOT NULL AND hpke_header_meta IS NOT NULL)
        OR (transfer_mode = 'CONTROL_PLANE_ONLY')
    )
);

CREATE TRIGGER trg_data_sharing_events_immutable
    BEFORE UPDATE OR DELETE ON consent_ledger.data_sharing_events
    FOR EACH ROW EXECUTE FUNCTION security_audit.prevent_row_mutation();

-- 5.7 [V2-Essential] Per-Principal Hash Chain Head tracker (resolves Rev 2 Gate G-03 write contention)
-- Eliminates global single-row lock contention by sharding SHA-256 chains per principal_token.
CREATE TABLE consent_ledger.ledger_chain_heads (
    principal_token CHAR(64) PRIMARY KEY,
    last_ledger_seq BIGINT NOT NULL,
    last_chain_seq  BIGINT NOT NULL,
    head_event_hash CHAR(64) NOT NULL,
    updated_at      TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_lch_token CHECK (principal_token ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_lch_hash CHECK (head_event_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_lch_seqs CHECK (last_ledger_seq >= 0 AND last_chain_seq >= 0)
);

-- 5.8 [V2-Essential] Append-only SHA-256 hash-chained 7-year consent lifecycle ledger (Partitioned)
CREATE TABLE consent_ledger.consent_ledger_events (
    ledger_seq            BIGINT GENERATED ALWAYS AS IDENTITY,
    chain_seq             BIGINT NOT NULL,
    event_id              UUID NOT NULL DEFAULT uuidv7(),
    request_id            UUID REFERENCES consent_ledger.consent_requests(request_id) ON DELETE RESTRICT,
    consent_id            UUID REFERENCES consent_ledger.consent_grants(consent_id) ON DELETE RESTRICT,
    artefact_id           UUID REFERENCES consent_ledger.consent_artefacts(artefact_id) ON DELETE RESTRICT,
    principal_token       CHAR(64) NOT NULL,
    representative_ref_id UUID,
    fiduciary_id          UUID NOT NULL REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    source_app_id         UUID REFERENCES fiduciary_registry.fiduciary_applications(app_id) ON DELETE RESTRICT,
    purpose_id            UUID REFERENCES fiduciary_registry.processing_purposes(purpose_id) ON DELETE RESTRICT,
    notice_sha256         CHAR(64) NOT NULL,
    lang_code             VARCHAR(10) NOT NULL,
    event_type            VARCHAR(32) NOT NULL,
    prev_status           VARCHAR(24),
    new_status            VARCHAR(24) NOT NULL,
    actor_type            VARCHAR(24) NOT NULL,
    actor_token           CHAR(64) NOT NULL,
    event_metadata        JSONB NOT NULL DEFAULT '{}'::JSONB,
    prev_event_hash       CHAR(64) NOT NULL,
    event_hash            CHAR(64) NOT NULL,
    occurred_at           TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    PRIMARY KEY (event_id, occurred_at),
    CONSTRAINT uq_cle_seq_time UNIQUE (ledger_seq, occurred_at),
    CONSTRAINT uq_cle_principal_chain_seq UNIQUE (principal_token, chain_seq, occurred_at),
    CONSTRAINT chk_cle_chain_seq CHECK (chain_seq > 0),
    CONSTRAINT chk_cle_event_type CHECK (
        event_type IN (
            'CONSENT_REQUESTED', 'NOTICE_PRESENTED', 'CONSENT_GRANTED', 'CONSENT_DENIED',
            'CONSENT_RENEWED', 'CONSENT_WITHDRAWN', 'CESSATION_ACKNOWLEDGED',
            'WITHDRAWAL_CESSATION_OVERDUE', 'CONSENT_EXPIRED', 'CONSENT_SUPERSEDED',
            'DATA_SHARED', 'GUARDIAN_EXERCISED', 'NOMINEE_EXERCISED'
        )
    ),
    CONSTRAINT chk_cle_actor_type CHECK (actor_type IN ('DATA_PRINCIPAL', 'GUARDIAN', 'NOMINEE', 'DATA_FIDUCIARY', 'CM_SYSTEM')),
    CONSTRAINT chk_cle_hashes CHECK (prev_event_hash ~ '^[0-9a-f]{64}$' AND event_hash ~ '^[0-9a-f]{64}$')
) PARTITION BY RANGE (occurred_at);

-- Initial quarterly range partitions + safety default partition (managed forward via pg_partman / partition_mgr)
CREATE TABLE consent_ledger.consent_ledger_events_2026_q4 PARTITION OF consent_ledger.consent_ledger_events
    FOR VALUES FROM ('2026-10-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
CREATE TABLE consent_ledger.consent_ledger_events_2027_q1 PARTITION OF consent_ledger.consent_ledger_events
    FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2027-04-01 00:00:00+00');
CREATE TABLE consent_ledger.consent_ledger_events_2027_q2 PARTITION OF consent_ledger.consent_ledger_events
    FOR VALUES FROM ('2027-04-01 00:00:00+00') TO ('2027-07-01 00:00:00+00');
CREATE TABLE consent_ledger.consent_ledger_events_default PARTITION OF consent_ledger.consent_ledger_events DEFAULT;

CREATE TRIGGER trg_consent_ledger_events_immutable
    BEFORE UPDATE OR DELETE ON consent_ledger.consent_ledger_events
    FOR EACH ROW EXECUTE FUNCTION security_audit.prevent_row_mutation();

-- 5.9 [V2-Essential] SHA-512 Merkle checkpoints anchored with Indian CCA RFC 3161 TSA & Compliance WORM
-- Strictly append-only; Hexagonal Port-neutral across AWS KMS/S3 and HashiCorp Vault/MinIO.
CREATE TABLE consent_ledger.ledger_checkpoints (
    checkpoint_id      UUID PRIMARY KEY DEFAULT uuidv7(),
    from_ledger_seq    BIGINT NOT NULL,
    to_ledger_seq      BIGINT NOT NULL,
    event_count        INTEGER NOT NULL,
    chain_head_sha256  CHAR(64) NOT NULL,
    merkle_root_sha512 CHAR(128) NOT NULL,
    signer_provider    VARCHAR(32) NOT NULL DEFAULT 'AWS_KMS',
    signing_kid        VARCHAR(64) NOT NULL REFERENCES security_audit.cm_signing_keys(kid) ON DELETE RESTRICT,
    signer_signature_b64 TEXT NOT NULL,
    pqc_signing_kid    VARCHAR(64) REFERENCES security_audit.cm_signing_keys(kid) ON DELETE RESTRICT,
    pqc_signature_b64  TEXT,
    tsa_authority_name VARCHAR(128) NOT NULL,
    tsa_token_der      BYTEA,
    tsa_timestamp_utc  TIMESTAMP WITH TIME ZONE,
    tsa_seal_mode      VARCHAR(32) NOT NULL DEFAULT 'CCA_RFC3161_SEALED',
    worm_provider      VARCHAR(32) NOT NULL DEFAULT 'AWS_S3_OBJECT_LOCK',
    worm_object_uri    VARCHAR(512) NOT NULL,
    worm_object_etag   VARCHAR(128) NOT NULL,
    created_at         TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_lc_seq_range CHECK (to_ledger_seq >= from_ledger_seq AND event_count > 0),
    CONSTRAINT chk_lc_signer_prov CHECK (signer_provider IN ('AWS_KMS', 'HASHICORP_VAULT', 'PKCS11_HSM')),
    CONSTRAINT chk_lc_worm_prov CHECK (worm_provider IN ('AWS_S3_OBJECT_LOCK', 'MINIO_WORM', 'CEPH_WORM')),
    CONSTRAINT chk_lc_tsa_mode CHECK (
        (tsa_seal_mode = 'CCA_RFC3161_SEALED' AND tsa_token_der IS NOT NULL AND tsa_timestamp_utc IS NOT NULL)
        OR (tsa_seal_mode = 'NTP_FALLBACK_LOGGED')
    )
);

CREATE TRIGGER trg_ledger_checkpoints_immutable
    BEFORE UPDATE OR DELETE ON consent_ledger.ledger_checkpoints
    FOR EACH ROW EXECUTE FUNCTION security_audit.prevent_row_mutation();

-- 5.10 [V2-Essential] Hourly Checkpoint & Daily Full Verifier Execution Log (feeds Part B.12)
CREATE TABLE consent_ledger.ledger_verification_runs (
    verification_run_id   UUID PRIMARY KEY DEFAULT uuidv7(),
    run_type              VARCHAR(24) NOT NULL,
    from_ledger_seq       BIGINT NOT NULL,
    to_ledger_seq         BIGINT NOT NULL,
    checkpoints_verified  INTEGER NOT NULL DEFAULT 0,
    events_verified       BIGINT NOT NULL DEFAULT 0,
    chain_integrity_ok    BOOLEAN NOT NULL,
    merkle_integrity_ok   BOOLEAN NOT NULL,
    tsa_integrity_ok      BOOLEAN NOT NULL,
    worm_integrity_ok     BOOLEAN NOT NULL,
    discrepancy_count     INTEGER NOT NULL DEFAULT 0,
    failure_details_jsonb JSONB NOT NULL DEFAULT '{}'::JSONB,
    started_at            TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    completed_at          TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_lvr_type CHECK (run_type IN ('HOURLY_CHECKPOINT', 'DAILY_FULL_VERIFIER', 'MANUAL_AUDIT_VERIFY')),
    CONSTRAINT chk_lvr_seqs CHECK (to_ledger_seq >= from_ledger_seq AND events_verified >= 0 AND discrepancy_count >= 0)
);

CREATE TRIGGER trg_ledger_verification_runs_immutable
    BEFORE UPDATE OR DELETE ON consent_ledger.ledger_verification_runs
    FOR EACH ROW EXECUTE FUNCTION security_audit.prevent_row_mutation();


-- ============================================================================
-- SECTION 6: INTEGRATION_OUTBOX SCHEMA (OUTBOX, REPLAY CACHE, IDEMPOTENCY)
-- ============================================================================

-- 6.1 [V2-Essential] Transactional Outbox written atomically with consent state mutations
CREATE TABLE integration_outbox.outbox_events (
    outbox_id         UUID PRIMARY KEY DEFAULT uuidv7(),
    aggregate_type    VARCHAR(32) NOT NULL,
    aggregate_id      UUID NOT NULL,
    fiduciary_id      UUID REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    source_app_id     UUID REFERENCES fiduciary_registry.fiduciary_applications(app_id) ON DELETE RESTRICT,
    target_app_id     UUID REFERENCES fiduciary_registry.fiduciary_applications(app_id) ON DELETE RESTRICT,
    message_group_id  VARCHAR(96) NOT NULL,
    event_type        VARCHAR(48) NOT NULL,
    payload_jsonb     JSONB NOT NULL,
    publish_status    VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    retry_count       INTEGER NOT NULL DEFAULT 0,
    broker_provider   VARCHAR(32) NOT NULL DEFAULT 'AWS_SQS_FIFO',
    broker_message_id VARCHAR(128),
    created_at        TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    published_at      TIMESTAMP WITH TIME ZONE,
    CONSTRAINT chk_oe_status CHECK (publish_status IN ('PENDING', 'PUBLISHED_BROKER', 'FAILED')),
    CONSTRAINT chk_oe_broker CHECK (broker_provider IN ('AWS_SQS_FIFO', 'RABBITMQ', 'PG_SKIP_LOCKED'))
);

-- 6.2 [V2-Essential] Outbound signed JWS webhook delivery tracking per Fiduciary endpoint
CREATE TABLE integration_outbox.webhook_deliveries (
    delivery_id      UUID PRIMARY KEY DEFAULT uuidv7(),
    outbox_id        UUID NOT NULL REFERENCES integration_outbox.outbox_events(outbox_id) ON DELETE RESTRICT,
    fiduciary_id     UUID NOT NULL REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    endpoint_id      UUID NOT NULL REFERENCES fiduciary_registry.fiduciary_endpoints(endpoint_id) ON DELETE RESTRICT,
    jws_jti          UUID,
    jws_iat          TIMESTAMP WITH TIME ZONE,
    delivery_status  VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    attempt_count    INTEGER NOT NULL DEFAULT 0,
    last_http_status INTEGER,
    last_error_code  VARCHAR(64),
    next_retry_at    TIMESTAMP WITH TIME ZONE,
    delivered_at     TIMESTAMP WITH TIME ZONE,
    created_at       TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_wd_status CHECK (delivery_status IN ('PENDING', 'DELIVERED', 'RETRYING', 'DLQ', 'POLL_CONFIRMED'))
);

CREATE TRIGGER trg_webhook_deliveries_updated
    BEFORE UPDATE ON integration_outbox.webhook_deliveries
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();

-- 6.3 [V2-Essential] JWS / JWT Replay Protection Cache (iat ~5m window + jti deduplication, no Redis)
CREATE TABLE integration_outbox.jws_replay_cache (
    jti            UUID PRIMARY KEY,
    issuer_scope   VARCHAR(32) NOT NULL,
    fiduciary_id   UUID REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE CASCADE,
    iat_at         TIMESTAMP WITH TIME ZONE NOT NULL,
    expires_at     TIMESTAMP WITH TIME ZONE NOT NULL,
    payload_sha256 CHAR(64) NOT NULL,
    created_at     TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_jrc_scope CHECK (issuer_scope IN ('FIDUCIARY_ACK', 'FIDUCIARY_JWT', 'INTERNAL_WEBHOOK')),
    CONSTRAINT chk_jrc_sha256 CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_jrc_expiry CHECK (expires_at > iat_at)
);

-- 6.4 [V2-Recommended] API Idempotency registry for state-changing Fiduciary/BFF requests
CREATE TABLE integration_outbox.api_idempotency_keys (
    idempotency_record_id UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_id          UUID REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE CASCADE,
    idempotency_key       VARCHAR(128) NOT NULL,
    endpoint_hash         CHAR(64) NOT NULL,
    request_sha256        CHAR(64) NOT NULL,
    response_status       INTEGER NOT NULL,
    response_body_jsonb   JSONB NOT NULL,
    created_at            TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    expires_at            TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT uq_aik_scope UNIQUE (fiduciary_id, endpoint_hash, idempotency_key)
);

-- 6.5 [V2-Recommended] Notification dispatch audit (NotificationDispatchPort: EMAIL, DLT_SMS, IN_APP)
CREATE TABLE integration_outbox.notification_dispatches (
    dispatch_id            UUID PRIMARY KEY DEFAULT uuidv7(),
    principal_token        CHAR(64),
    recipient_contact_hash CHAR(64) NOT NULL,
    channel                VARCHAR(16) NOT NULL,
    provider_code          VARCHAR(32) NOT NULL DEFAULT 'AWS_SES',
    template_code          VARCHAR(48) NOT NULL,
    dlt_template_id        VARCHAR(64),
    reference_entity_type  VARCHAR(32) NOT NULL,
    reference_entity_id    UUID NOT NULL,
    provider_message_id    VARCHAR(128),
    dispatch_status        VARCHAR(20) NOT NULL DEFAULT 'QUEUED',
    sent_at                TIMESTAMP WITH TIME ZONE,
    created_at             TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_nd_channel CHECK (channel IN ('EMAIL', 'DLT_SMS', 'IN_APP')),
    CONSTRAINT chk_nd_provider CHECK (provider_code IN ('AWS_SES', 'SELF_HOSTED_POSTFIX', 'INDIAN_DLT_SMS', 'IN_APP_PORTAL')),
    CONSTRAINT chk_nd_status CHECK (dispatch_status IN ('QUEUED', 'SENT', 'DELIVERED', 'BOUNCED', 'FAILED'))
);


-- ============================================================================
-- SECTION 7: RIGHTS_GRIEVANCE SCHEMA (SEC 11-14, RULE 14 90-DAY SLA, PART B.4)
-- ============================================================================

-- 7.1 [V2-Essential] Data Principal Grievance Redressal tickets (Sec 13 + Rule 14)
CREATE TABLE rights_grievance.grievances (
    grievance_id            UUID PRIMARY KEY DEFAULT uuidv7(),
    ticket_number           VARCHAR(32) NOT NULL UNIQUE,
    principal_token         CHAR(64) NOT NULL,
    submitted_by_actor_type VARCHAR(24) NOT NULL DEFAULT 'DATA_PRINCIPAL',
    submitted_by_token      CHAR(64) NOT NULL,
    representative_ref_id   UUID,
    fiduciary_id            UUID REFERENCES fiduciary_registry.data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    source_app_id           UUID REFERENCES fiduciary_registry.fiduciary_applications(app_id) ON DELETE RESTRICT,
    consent_id              UUID REFERENCES consent_ledger.consent_grants(consent_id) ON DELETE RESTRICT,
    grievance_category      VARCHAR(40) NOT NULL,
    intake_channel          VARCHAR(24) NOT NULL,
    encrypted_details       BYTEA,
    status                  VARCHAR(24) NOT NULL DEFAULT 'SUBMITTED',
    priority                VARCHAR(16) NOT NULL DEFAULT 'NORMAL',
    assigned_operator_id    UUID REFERENCES security_audit.internal_operators(operator_id) ON DELETE SET NULL,
    submitted_at            TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    sla_due_at              TIMESTAMP WITH TIME ZONE NOT NULL,
    escalated_at            TIMESTAMP WITH TIME ZONE,
    resolved_at             TIMESTAMP WITH TIME ZONE,
    closed_at               TIMESTAMP WITH TIME ZONE,
    resolution_code         VARCHAR(40),
    updated_at              TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_grv_tokens CHECK (principal_token ~ '^[0-9a-f]{64}$' AND submitted_by_token ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_grv_actor_type CHECK (submitted_by_actor_type IN ('DATA_PRINCIPAL', 'GUARDIAN', 'NOMINEE')),
    CONSTRAINT chk_grv_category CHECK (
        grievance_category IN ('CONSENT_VALIDITY', 'WITHDRAWAL_NOT_ACTED', 'UNAUTHORIZED_SHARING', 'NOTICE_DEFICIENCY', 'RIGHTS_DELAY', 'CM_SERVICE_COMPLAINT', 'OTHER')
    ),
    CONSTRAINT chk_grv_status CHECK (
        status IN ('SUBMITTED', 'ACKNOWLEDGED', 'LINKED', 'INVESTIGATING', 'ESCALATED', 'RESPONDED', 'REOPENED', 'CLOSED')
    ),
    CONSTRAINT chk_grv_sla_cap CHECK (sla_due_at <= submitted_at + INTERVAL '90 days')
);

CREATE TRIGGER trg_grievances_updated
    BEFORE UPDATE ON rights_grievance.grievances
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();

-- 7.2 [V2-Essential] Append-only grievance investigation & escalation history
CREATE TABLE rights_grievance.grievance_audit_trail (
    trail_id             UUID PRIMARY KEY DEFAULT uuidv7(),
    grievance_id         UUID NOT NULL REFERENCES rights_grievance.grievances(grievance_id) ON DELETE RESTRICT,
    action_type          VARCHAR(32) NOT NULL,
    prev_status          VARCHAR(24),
    new_status           VARCHAR(24) NOT NULL,
    actor_type           VARCHAR(24) NOT NULL,
    actor_operator_id    UUID REFERENCES security_audit.internal_operators(operator_id) ON DELETE SET NULL,
    action_notes_summary VARCHAR(500) NOT NULL,
    occurred_at          TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_gat_actor CHECK (actor_type IN ('DATA_PRINCIPAL', 'GUARDIAN', 'NOMINEE', 'GRIEVANCE_OFFICER', 'DPO', 'SYSTEM_SLA'))
);

CREATE TRIGGER trg_grievance_audit_trail_immutable
    BEFORE UPDATE OR DELETE ON rights_grievance.grievance_audit_trail
    FOR EACH ROW EXECUTE FUNCTION security_audit.prevent_row_mutation();

-- 7.3 [V2-Essential] CM-scoped Data Principal Rights requests (Part B.4 export, Sec 12 Vault, Guardian/Nominee)
CREATE TABLE rights_grievance.principal_rights_requests (
    dsar_id                 UUID PRIMARY KEY DEFAULT uuidv7(),
    ticket_number           VARCHAR(32) NOT NULL UNIQUE,
    principal_token         CHAR(64) NOT NULL,
    submitted_by_actor_type VARCHAR(24) NOT NULL DEFAULT 'DATA_PRINCIPAL',
    submitted_by_token      CHAR(64) NOT NULL,
    representative_ref_id   UUID,
    request_type            VARCHAR(32) NOT NULL,
    export_format           VARCHAR(16),
    request_status          VARCHAR(24) NOT NULL DEFAULT 'RECEIVED',
    assigned_operator_id    UUID REFERENCES security_audit.internal_operators(operator_id) ON DELETE SET NULL,
    submitted_at            TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    sla_due_at              TIMESTAMP WITH TIME ZONE NOT NULL,
    completed_at            TIMESTAMP WITH TIME ZONE,
    export_sha256           CHAR(64),
    rejection_reason_code   VARCHAR(48),
    updated_at              TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_prr_tokens CHECK (principal_token ~ '^[0-9a-f]{64}$' AND submitted_by_token ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_prr_actor_type CHECK (submitted_by_actor_type IN ('DATA_PRINCIPAL', 'GUARDIAN', 'NOMINEE')),
    CONSTRAINT chk_prr_type CHECK (
        request_type IN ('PART_B4_CONSENT_EXPORT', 'VAULT_ACCESS', 'VAULT_CORRECTION', 'VAULT_ERASURE', 'GUARDIAN_VERIFICATION', 'NOMINATION_ACTIVATION')
    ),
    CONSTRAINT chk_prr_format CHECK (export_format IS NULL OR export_format IN ('JSON', 'CSV', 'PDF_BUNDLE')),
    CONSTRAINT chk_prr_status CHECK (request_status IN ('RECEIVED', 'IDENTITY_VERIFIED', 'IN_PROGRESS', 'COMPLETED', 'PARTIALLY_COMPLETED', 'REJECTED')),
    CONSTRAINT chk_prr_sla_cap CHECK (sla_due_at <= submitted_at + INTERVAL '90 days')
);

CREATE TRIGGER trg_principal_rights_requests_updated
    BEFORE UPDATE ON rights_grievance.principal_rights_requests
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();


-- ============================================================================
-- SECTION 8: REMAINING SECURITY_AUDIT TABLES (LOGS, ERASURE, BREACH, PART B.11/12)
-- ============================================================================

-- 8.1 [V2-Essential] Rule 6(1)(e) 1-yr security audit logs & CERT-In 180d ICT logs (Partitioned)
CREATE TABLE security_audit.security_audit_logs (
    log_id         UUID NOT NULL DEFAULT uuidv7(),
    actor_type     VARCHAR(24) NOT NULL,
    actor_id       VARCHAR(128) NOT NULL,
    fiduciary_id   UUID,
    action_code    VARCHAR(64) NOT NULL,
    target_schema  VARCHAR(48) NOT NULL,
    target_table   VARCHAR(64) NOT NULL,
    target_id      VARCHAR(128),
    outcome        VARCHAR(16) NOT NULL,
    source_ip_hash CHAR(64),
    correlation_id VARCHAR(64) NOT NULL,
    details_jsonb  JSONB NOT NULL DEFAULT '{}'::JSONB,
    occurred_at    TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    PRIMARY KEY (log_id, occurred_at),
    CONSTRAINT chk_sal_outcome CHECK (outcome IN ('SUCCESS', 'DENIED', 'FAILURE', 'ERROR'))
) PARTITION BY RANGE (occurred_at);

CREATE TABLE security_audit.security_audit_logs_2026_11 PARTITION OF security_audit.security_audit_logs
    FOR VALUES FROM ('2026-11-01 00:00:00+00') TO ('2026-12-01 00:00:00+00');
CREATE TABLE security_audit.security_audit_logs_2026_12 PARTITION OF security_audit.security_audit_logs
    FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
CREATE TABLE security_audit.security_audit_logs_2027_01 PARTITION OF security_audit.security_audit_logs
    FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2027-02-01 00:00:00+00');
CREATE TABLE security_audit.security_audit_logs_default PARTITION OF security_audit.security_audit_logs DEFAULT;

CREATE TRIGGER trg_security_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON security_audit.security_audit_logs
    FOR EACH ROW EXECUTE FUNCTION security_audit.prevent_row_mutation();

-- 8.2 [V2-Recommended] Append-only proof log of Identity Vault PII erasures & partition purges
CREATE TABLE security_audit.erasure_execution_logs (
    erasure_log_id          UUID PRIMARY KEY DEFAULT uuidv7(),
    dsar_id                 UUID REFERENCES rights_grievance.principal_rights_requests(dsar_id) ON DELETE RESTRICT,
    principal_token         CHAR(64),
    target_schema           VARCHAR(64) NOT NULL,
    target_table            VARCHAR(64) NOT NULL,
    erasure_method          VARCHAR(32) NOT NULL,
    executed_by_operator_id UUID REFERENCES security_audit.internal_operators(operator_id) ON DELETE SET NULL,
    proof_hash              CHAR(64) NOT NULL,
    executed_at             TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_eel_method CHECK (
        erasure_method IN ('CRYPTO_SHRED_AND_NULLIFY', 'PARTITION_DROP', 'OUTBOX_TTL_PURGE', 'JTI_CACHE_TTL_PURGE')
    )
);

CREATE TRIGGER trg_erasure_execution_logs_immutable
    BEFORE UPDATE OR DELETE ON security_audit.erasure_execution_logs
    FOR EACH ROW EXECUTE FUNCTION security_audit.prevent_row_mutation();

-- 8.3 [V2-Recommended] Personal Data Breach Incident & Rule 7 / CERT-In SLA Tracker
CREATE TABLE security_audit.breach_incidents (
    incident_id                UUID PRIMARY KEY DEFAULT uuidv7(),
    incident_code              VARCHAR(32) NOT NULL UNIQUE,
    severity                   VARCHAR(16) NOT NULL,
    incident_status            VARCHAR(28) NOT NULL DEFAULT 'DETECTED',
    detected_at                TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    cert_in_6h_due_at          TIMESTAMP WITH TIME ZONE NOT NULL,
    cert_in_notified_at        TIMESTAMP WITH TIME ZONE,
    dpbi_initial_notified_at   TIMESTAMP WITH TIME ZONE,
    dpbi_72h_due_at            TIMESTAMP WITH TIME ZONE NOT NULL,
    dpbi_detailed_submitted_at TIMESTAMP WITH TIME ZONE,
    principals_notified_at     TIMESTAMP WITH TIME ZONE,
    affected_principal_count   INTEGER NOT NULL DEFAULT 0,
    affected_data_categories   TEXT[] NOT NULL,
    lead_operator_id           UUID REFERENCES security_audit.internal_operators(operator_id) ON DELETE SET NULL,
    worm_provider              VARCHAR(32) NOT NULL DEFAULT 'AWS_S3_OBJECT_LOCK',
    evidence_worm_uri          VARCHAR(512),
    summary_notes              TEXT NOT NULL,
    updated_at                 TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_bi_severity CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    CONSTRAINT chk_bi_status CHECK (incident_status IN ('DETECTED', 'CONTAINING', 'NOTIFIED_INITIAL', 'REPORTED_72H', 'REMEDIATED', 'CLOSED')),
    CONSTRAINT chk_bi_worm_prov CHECK (worm_provider IN ('AWS_S3_OBJECT_LOCK', 'MINIO_WORM', 'CEPH_WORM'))
);

CREATE TRIGGER trg_breach_incidents_updated
    BEFORE UPDATE ON security_audit.breach_incidents
    FOR EACH ROW EXECUTE FUNCTION security_audit.touch_updated_at();

-- 8.4 [V2-Recommended] First Schedule Part B.11 monthly public transparency disclosure snapshot
CREATE TABLE security_audit.cm_transparency_disclosures (
    disclosure_id            UUID PRIMARY KEY DEFAULT uuidv7(),
    as_of_date               DATE NOT NULL,
    disclosure_type          VARCHAR(40) NOT NULL,
    subject_name             VARCHAR(200) NOT NULL,
    role_or_relationship     VARCHAR(120) NOT NULL,
    equity_percentage        NUMERIC(5,2),
    external_body_corporate  VARCHAR(200),
    is_published             BOOLEAN NOT NULL DEFAULT FALSE,
    published_at             TIMESTAMP WITH TIME ZONE,
    published_by_operator_id UUID REFERENCES security_audit.internal_operators(operator_id) ON DELETE SET NULL,
    created_at               TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_ctd_type CHECK (
        disclosure_type IN ('PROMOTER', 'DIRECTOR', 'KMP_SENIOR_MGMT', 'SHAREHOLDER_GT_2_PCT', 'CROSS_HOLDING_GT_2_PCT')
    ),
    CONSTRAINT chk_ctd_pct CHECK (equity_percentage IS NULL OR (equity_percentage > 0 AND equity_percentage <= 100))
);

-- 8.5 [V2-Essential] Audit Evidence Exporter Packages (DPBI Part B.12 Reporting & BSA 2023 s.63)
CREATE TABLE security_audit.audit_evidence_exports (
    export_id                UUID PRIMARY KEY DEFAULT uuidv7(),
    export_code              VARCHAR(48) NOT NULL UNIQUE,
    export_type              VARCHAR(32) NOT NULL,
    period_start             TIMESTAMP WITH TIME ZONE NOT NULL,
    period_end               TIMESTAMP WITH TIME ZONE NOT NULL,
    checkpoints_included     INTEGER NOT NULL DEFAULT 0,
    verification_run_id      UUID REFERENCES consent_ledger.ledger_verification_runs(verification_run_id) ON DELETE RESTRICT,
    bundle_sha256            CHAR(64) NOT NULL,
    signing_kid              VARCHAR(64) NOT NULL REFERENCES security_audit.cm_signing_keys(kid) ON DELETE RESTRICT,
    signer_signature_b64     TEXT NOT NULL,
    worm_provider            VARCHAR(32) NOT NULL DEFAULT 'AWS_S3_OBJECT_LOCK',
    worm_object_uri          VARCHAR(512) NOT NULL,
    worm_object_etag         VARCHAR(128) NOT NULL,
    bsa_s63_certificate_ref  VARCHAR(128),
    generated_by_operator_id UUID REFERENCES security_audit.internal_operators(operator_id) ON DELETE SET NULL,
    created_at               TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_aee_type CHECK (export_type IN ('DPBI_PART_B12_BOARD_PACKAGE', 'BSA_2023_S63_EVIDENCE_BUNDLE', 'CERT_IN_AUDIT_DOSSIER')),
    CONSTRAINT chk_aee_period CHECK (period_end > period_start),
    CONSTRAINT chk_aee_sha256 CHECK (bundle_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_aee_worm_prov CHECK (worm_provider IN ('AWS_S3_OBJECT_LOCK', 'MINIO_WORM', 'CEPH_WORM'))
);

CREATE TRIGGER trg_audit_evidence_exports_immutable
    BEFORE UPDATE OR DELETE ON security_audit.audit_evidence_exports
    FOR EACH ROW EXECUTE FUNCTION security_audit.prevent_row_mutation();


-- ============================================================================
-- SECTION 9: INDEXING STRATEGY & PG_PARTMAN REGISTRATION
-- ============================================================================

-- Identity Vault indexes
CREATE INDEX idx_dp_email_blind ON identity_vault.data_principals (email_blind_index) WHERE email_blind_index IS NOT NULL;
CREATE INDEX idx_dp_phone_blind ON identity_vault.data_principals (phone_blind_index) WHERE phone_blind_index IS NOT NULL;
CREATE INDEX idx_dp_status ON identity_vault.data_principals (account_status, deletion_clock_status);
CREATE INDEX idx_dp_deletion_clock_sweep ON identity_vault.data_principals (deletion_scheduled_at ASC)
    WHERE account_status IN ('ACTIVE', 'DORMANT_WARNING') AND legal_hold_active = FALSE;
CREATE INDEX idx_dp_grace_sweep ON identity_vault.data_principals (grace_period_ends_at ASC)
    WHERE account_status = 'GRACE_PERIOD_48H' AND legal_hold_active = FALSE;
CREATE INDEX idx_pv_principal ON identity_vault.principal_verifications (principal_id, verification_purpose, verification_status);
CREATE INDEX idx_pg_principal_active ON identity_vault.principal_guardians (principal_id, guardian_status);
CREATE INDEX idx_pg_guardian_principal ON identity_vault.principal_guardians (guardian_principal_id) WHERE guardian_principal_id IS NOT NULL;
CREATE INDEX idx_pg_actor_token ON identity_vault.principal_guardians (guardian_actor_token) WHERE guardian_status = 'ACTIVE';
CREATE INDEX idx_pn_principal ON identity_vault.principal_nominations (principal_id, nomination_status);
CREATE INDEX idx_pn_nominee_principal ON identity_vault.principal_nominations (nominee_principal_id) WHERE nominee_principal_id IS NOT NULL;
CREATE INDEX idx_pn_actor_token ON identity_vault.principal_nominations (nominee_actor_token) WHERE nomination_status = 'ACTIVATED';
CREATE INDEX idx_ple_principal_time ON identity_vault.profile_lifecycle_events (principal_id, occurred_at DESC);
CREATE INDEX idx_ple_token_type ON identity_vault.profile_lifecycle_events (principal_token, event_type, occurred_at DESC);

-- Fiduciary Registry indexes
CREATE INDEX idx_fc_fiduciary ON fiduciary_registry.fiduciary_credentials (fiduciary_id, credential_status);
CREATE INDEX idx_fe_fiduciary_active ON fiduciary_registry.fiduciary_endpoints (fiduciary_id) WHERE is_active = TRUE;
CREATE INDEX idx_fa_fiduciary_active ON fiduciary_registry.fiduciary_applications (fiduciary_id, app_category) WHERE is_active = TRUE;
CREATE INDEX idx_fp_fiduciary_active ON fiduciary_registry.fiduciary_processors (fiduciary_id) WHERE is_active = TRUE;
CREATE INDEX idx_pp_fiduciary_active ON fiduciary_registry.processing_purposes (fiduciary_id) WHERE is_active = TRUE;

-- Notice Repo indexes
CREATE INDEX idx_cnv_notice_status ON notice_repo.consent_notice_versions (notice_id, version_status, effective_from DESC);
CREATE INDEX idx_cnl_sha256 ON notice_repo.consent_notice_localizations (notice_sha256);
CREATE INDEX idx_nvp_purpose ON notice_repo.notice_version_purposes (purpose_id);

-- Consent Ledger indexes
CREATE INDEX idx_cr_principal_created ON consent_ledger.consent_requests (principal_token, created_at DESC);
CREATE INDEX idx_cr_status_expires ON consent_ledger.consent_requests (request_status, expires_at) WHERE request_status IN ('INITIATED', 'PRESENTED');
CREATE UNIQUE INDEX uq_cg_one_active_grant ON consent_ledger.consent_grants (principal_token, fiduciary_id, purpose_id) WHERE current_status = 'ACTIVE';
CREATE INDEX idx_cg_fiduciary_status ON consent_ledger.consent_grants (fiduciary_id, current_status, granted_at DESC);
CREATE INDEX idx_cg_expiry_sweep ON consent_ledger.consent_grants (valid_until) WHERE current_status = 'ACTIVE' AND valid_until IS NOT NULL;
CREATE INDEX idx_ca_consent ON consent_ledger.consent_artefacts (consent_id, issued_at DESC);
CREATE INDEX idx_ca_principal ON consent_ledger.consent_artefacts (principal_token, issued_at DESC);
CREATE INDEX idx_cw_ack_pending ON consent_ledger.consent_withdrawals (cessation_ack_status, ack_due_at) WHERE cessation_ack_status IN ('PENDING', 'NOTIFIED', 'OVERDUE');
CREATE INDEX idx_dse_principal ON consent_ledger.data_sharing_events (principal_token, shared_at DESC);
CREATE INDEX idx_dse_consent ON consent_ledger.data_sharing_events (consent_id, shared_at DESC);
CREATE INDEX idx_cle_principal_time ON consent_ledger.consent_ledger_events (principal_token, occurred_at DESC);
CREATE INDEX idx_cle_consent_time ON consent_ledger.consent_ledger_events (consent_id, occurred_at ASC);
CREATE INDEX idx_cle_fiduciary_type_time ON consent_ledger.consent_ledger_events (fiduciary_id, event_type, occurred_at DESC);
CREATE INDEX idx_cle_app_time ON consent_ledger.consent_ledger_events (source_app_id, occurred_at DESC) WHERE source_app_id IS NOT NULL;
CREATE INDEX idx_lc_seq_range ON consent_ledger.ledger_checkpoints (from_ledger_seq, to_ledger_seq);
CREATE INDEX idx_lvr_completed ON consent_ledger.ledger_verification_runs (run_type, completed_at DESC);

-- Integration Outbox indexes
CREATE INDEX idx_oe_pending_poll ON integration_outbox.outbox_events (created_at ASC) WHERE publish_status = 'PENDING';
CREATE INDEX idx_wd_retry_poll ON integration_outbox.webhook_deliveries (next_retry_at ASC) WHERE delivery_status IN ('PENDING', 'RETRYING');
CREATE INDEX idx_jrc_expiry ON integration_outbox.jws_replay_cache (expires_at);
CREATE INDEX idx_aik_expiry ON integration_outbox.api_idempotency_keys (expires_at);
CREATE INDEX idx_nd_ref ON integration_outbox.notification_dispatches (reference_entity_type, reference_entity_id);

-- Rights & Grievance indexes
CREATE INDEX idx_grv_principal ON rights_grievance.grievances (principal_token, submitted_at DESC);
CREATE INDEX idx_grv_sla_open ON rights_grievance.grievances (sla_due_at ASC) WHERE status NOT IN ('CLOSED');
CREATE INDEX idx_prr_principal ON rights_grievance.principal_rights_requests (principal_token, submitted_at DESC);
CREATE INDEX idx_prr_sla_open ON rights_grievance.principal_rights_requests (sla_due_at ASC) WHERE request_status NOT IN ('COMPLETED', 'REJECTED');

-- Security Audit indexes
CREATE INDEX idx_sal_actor_time ON security_audit.security_audit_logs (actor_id, occurred_at DESC);
CREATE INDEX idx_sal_corr ON security_audit.security_audit_logs (correlation_id);
CREATE INDEX idx_bi_open ON security_audit.breach_incidents (dpbi_72h_due_at ASC) WHERE incident_status NOT IN ('CLOSED');
CREATE INDEX idx_ctd_asof ON security_audit.cm_transparency_disclosures (as_of_date DESC, is_published);
CREATE INDEX idx_aee_period ON security_audit.audit_evidence_exports (export_type, period_end DESC);

-- Register partitioned tables with pg_partman when extension is installed
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_partman') THEN
        IF NOT EXISTS (SELECT 1 FROM partman.part_config WHERE parent_table = 'consent_ledger.consent_ledger_events') THEN
            PERFORM partman.create_parent(
                p_parent_table => 'consent_ledger.consent_ledger_events',
                p_control      => 'occurred_at',
                p_interval     => '3 months',
                p_premake      => 4
            );
            UPDATE partman.part_config
               SET retention_keep_table = TRUE,
                   infinite_time_partitions = TRUE
             WHERE parent_table = 'consent_ledger.consent_ledger_events';
        END IF;

        IF NOT EXISTS (SELECT 1 FROM partman.part_config WHERE parent_table = 'security_audit.security_audit_logs') THEN
            PERFORM partman.create_parent(
                p_parent_table => 'security_audit.security_audit_logs',
                p_control      => 'occurred_at',
                p_interval     => '1 month',
                p_premake      => 3
            );
            -- Retention drops are governed strictly via security_audit.fn_drop_expired_audit_partition()
            -- to preserve mandatory erasure_execution_logs proof hashes.
            UPDATE partman.part_config
               SET retention_keep_table = TRUE,
                   infinite_time_partitions = TRUE
             WHERE parent_table = 'security_audit.security_audit_logs';
        END IF;
    END IF;
END
$$;


-- ============================================================================
-- SECTION 10: ZERO-TRUST VAULT SECURITY, RLS, HARDENED READ/WRITE RPCs & ROLES
-- ============================================================================

-- 10.1 Identity Vault Fail-Closed Row-Level Security (FORCE RLS across all 5 Vault tables)
ALTER TABLE identity_vault.data_principals ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity_vault.data_principals FORCE ROW LEVEL SECURITY;
ALTER TABLE identity_vault.principal_verifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity_vault.principal_verifications FORCE ROW LEVEL SECURITY;
ALTER TABLE identity_vault.principal_guardians ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity_vault.principal_guardians FORCE ROW LEVEL SECURITY;
ALTER TABLE identity_vault.principal_nominations ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity_vault.principal_nominations FORCE ROW LEVEL SECURITY;
ALTER TABLE identity_vault.profile_lifecycle_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity_vault.profile_lifecycle_events FORCE ROW LEVEL SECURITY;

CREATE POLICY rls_vault_isolation_principals ON identity_vault.data_principals
    USING (
        current_setting('app.actor_scope', TRUE) = 'VAULT_SYSTEM'
        OR (
            current_setting('app.actor_scope', TRUE) = 'VAULT_PRINCIPAL'
            AND principal_token = NULLIF(current_setting('app.current_principal_token', TRUE), '')::CHAR(64)
        )
    )
    WITH CHECK (
        current_setting('app.actor_scope', TRUE) = 'VAULT_SYSTEM'
        OR (
            current_setting('app.actor_scope', TRUE) = 'VAULT_PRINCIPAL'
            AND principal_token = NULLIF(current_setting('app.current_principal_token', TRUE), '')::CHAR(64)
        )
    );

CREATE POLICY rls_vault_isolation_verifications ON identity_vault.principal_verifications
    USING (
        current_setting('app.actor_scope', TRUE) = 'VAULT_SYSTEM'
        OR (
            current_setting('app.actor_scope', TRUE) = 'VAULT_PRINCIPAL'
            AND EXISTS (
                SELECT 1 FROM identity_vault.data_principals dp
                 WHERE dp.principal_id = principal_verifications.principal_id
                   AND dp.principal_token = NULLIF(current_setting('app.current_principal_token', TRUE), '')::CHAR(64)
            )
        )
    );

CREATE POLICY rls_vault_isolation_guardians ON identity_vault.principal_guardians
    USING (
        current_setting('app.actor_scope', TRUE) = 'VAULT_SYSTEM'
        OR (
            current_setting('app.actor_scope', TRUE) = 'VAULT_PRINCIPAL'
            AND EXISTS (
                SELECT 1 FROM identity_vault.data_principals dp
                 WHERE dp.principal_id = principal_guardians.principal_id
                   AND dp.principal_token = NULLIF(current_setting('app.current_principal_token', TRUE), '')::CHAR(64)
            )
        )
    );

CREATE POLICY rls_vault_isolation_nominations ON identity_vault.principal_nominations
    USING (
        current_setting('app.actor_scope', TRUE) = 'VAULT_SYSTEM'
        OR (
            current_setting('app.actor_scope', TRUE) = 'VAULT_PRINCIPAL'
            AND EXISTS (
                SELECT 1 FROM identity_vault.data_principals dp
                 WHERE dp.principal_id = principal_nominations.principal_id
                   AND dp.principal_token = NULLIF(current_setting('app.current_principal_token', TRUE), '')::CHAR(64)
            )
        )
    );

CREATE POLICY rls_vault_isolation_lifecycle ON identity_vault.profile_lifecycle_events
    USING (
        current_setting('app.actor_scope', TRUE) IN ('VAULT_SYSTEM', 'AUDITOR_READONLY')
        OR (
            current_setting('app.actor_scope', TRUE) = 'VAULT_PRINCIPAL'
            AND principal_token = NULLIF(current_setting('app.current_principal_token', TRUE), '')::CHAR(64)
        )
    )
    WITH CHECK (
        current_setting('app.actor_scope', TRUE) = 'VAULT_SYSTEM'
        OR (
            current_setting('app.actor_scope', TRUE) = 'VAULT_PRINCIPAL'
            AND principal_token = NULLIF(current_setting('app.current_principal_token', TRUE), '')::CHAR(64)
        )
    );

-- 10.2 Fiduciary Tenant RLS Isolation (defense-in-depth across 15 Fiduciary-scoped tables)
-- Note: Includes 'AUDITOR_READONLY' for SELECT-only compliance inspection via readonly_auditor role.
ALTER TABLE fiduciary_registry.fiduciary_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE fiduciary_registry.fiduciary_endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE fiduciary_registry.fiduciary_applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE fiduciary_registry.fiduciary_processors ENABLE ROW LEVEL SECURITY;
ALTER TABLE fiduciary_registry.processing_purposes ENABLE ROW LEVEL SECURITY;
ALTER TABLE notice_repo.consent_notices ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_ledger.consent_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_ledger.consent_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_ledger.consent_artefacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_ledger.consent_withdrawals ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_ledger.data_sharing_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE consent_ledger.consent_ledger_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE integration_outbox.outbox_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE integration_outbox.webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE integration_outbox.api_idempotency_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE rights_grievance.grievances ENABLE ROW LEVEL SECURITY;

CREATE POLICY rls_fiduciary_isolation_credentials ON fiduciary_registry.fiduciary_credentials
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_endpoints ON fiduciary_registry.fiduciary_endpoints
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'OUTBOX_WORKER', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_applications ON fiduciary_registry.fiduciary_applications
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'OUTBOX_WORKER', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_processors ON fiduciary_registry.fiduciary_processors
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_purposes ON fiduciary_registry.processing_purposes
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_notices ON notice_repo.consent_notices
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_requests ON consent_ledger.consent_requests
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_grants ON consent_ledger.consent_grants
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_artefacts ON consent_ledger.consent_artefacts
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_withdrawals ON consent_ledger.consent_withdrawals
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'OUTBOX_WORKER', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_sharing ON consent_ledger.data_sharing_events
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'AUDITOR_READONLY')
        OR source_fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
        OR recipient_fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_ledger_events ON consent_ledger.consent_ledger_events
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'OUTBOX_WORKER', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_outbox ON integration_outbox.outbox_events
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'OUTBOX_WORKER', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_webhooks ON integration_outbox.webhook_deliveries
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'OUTBOX_WORKER', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_idempotency ON integration_outbox.api_idempotency_keys
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );

CREATE POLICY rls_fiduciary_isolation_grievances ON rights_grievance.grievances
    USING (
        current_setting('app.actor_scope', TRUE) IN ('CM_ENGINE', 'AUDITOR_READONLY')
        OR fiduciary_id = NULLIF(current_setting('app.current_fiduciary_id', TRUE), '')::UUID
    );


-- 10.3 Hardened SECURITY DEFINER Vault Read/Write, Guardian, Deletion Clock, Chain & Partition RPCs

CREATE OR REPLACE FUNCTION identity_vault.fn_read_principal_profile(
    p_principal_token CHAR(64)
)
RETURNS TABLE (
    principal_id                UUID,
    principal_token             CHAR(64),
    dek_key_ref                 VARCHAR(128),
    encrypted_full_name         BYTEA,
    encrypted_email             BYTEA,
    encrypted_phone             BYTEA,
    preferred_lang_code         VARCHAR(10),
    account_status              VARCHAR(24),
    deletion_clock_status       VARCHAR(28),
    retention_tenure_days       INTEGER,
    last_activity_at            TIMESTAMP WITH TIME ZONE,
    deletion_scheduled_at       TIMESTAMP WITH TIME ZONE,
    pre_erasure_notice_sent_at  TIMESTAMP WITH TIME ZONE,
    grace_period_ends_at        TIMESTAMP WITH TIME ZONE,
    legal_hold_active           BOOLEAN,
    legal_hold_reason_code      VARCHAR(48)
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, identity_vault, security_audit
AS $$
DECLARE
    v_actor_id       VARCHAR(128);
    v_corr_id        VARCHAR(64);
    v_ip_hash        CHAR(64);
    v_scope          TEXT;
    v_rep_token      CHAR(64);
    v_is_authorized  BOOLEAN := FALSE;
    v_row            identity_vault.data_principals%ROWTYPE;
BEGIN
    v_actor_id  := NULLIF(current_setting('app.actor_id', TRUE), '');
    v_corr_id   := NULLIF(current_setting('app.correlation_id', TRUE), '');
    v_ip_hash   := NULLIF(current_setting('app.source_ip_hash', TRUE), '');
    v_scope     := current_setting('app.actor_scope', TRUE);
    v_rep_token := NULLIF(current_setting('app.current_representative_token', TRUE), '');

    IF v_actor_id IS NULL OR v_corr_id IS NULL THEN
        RAISE EXCEPTION 'Vault read denied: app.actor_id and app.correlation_id must be set.'
            USING ERRCODE = '42501';
    END IF;

    IF v_scope NOT IN ('VAULT_SYSTEM', 'VAULT_PRINCIPAL', 'VAULT_REPRESENTATIVE') THEN
        RAISE EXCEPTION 'Vault read denied: invalid app.actor_scope (%).', COALESCE(v_scope, 'NULL')
            USING ERRCODE = '42501';
    END IF;

    IF v_scope = 'VAULT_PRINCIPAL' AND NULLIF(current_setting('app.current_principal_token', TRUE), '') IS DISTINCT FROM p_principal_token THEN
        RAISE EXCEPTION 'Vault read denied: principal token mismatch under VAULT_PRINCIPAL scope.'
            USING ERRCODE = '42501';
    END IF;

    IF v_scope = 'VAULT_REPRESENTATIVE' THEN
        IF v_rep_token IS NULL THEN
            RAISE EXCEPTION 'Vault read denied: app.current_representative_token required under VAULT_REPRESENTATIVE.'
                USING ERRCODE = '42501';
        END IF;
        -- Elevate to VAULT_SYSTEM strictly inside this validated SECURITY DEFINER check
        -- because FORCE RLS on data_principals only permits VAULT_SYSTEM or VAULT_PRINCIPAL.
        PERFORM set_config('app.actor_scope', 'VAULT_SYSTEM', TRUE);
    END IF;

    SELECT * INTO v_row
      FROM identity_vault.data_principals dp
     WHERE dp.principal_token = p_principal_token;

    IF NOT FOUND THEN
        INSERT INTO security_audit.security_audit_logs (
            actor_type, actor_id, action_code, target_schema, target_table, target_id,
            outcome, source_ip_hash, correlation_id, details_jsonb
        ) VALUES (
            'OPERATOR', v_actor_id, 'VAULT_PII_READ', 'identity_vault', 'data_principals', p_principal_token,
            'DENIED', v_ip_hash, v_corr_id, jsonb_build_object('reason', 'NOT_FOUND_OR_RLS_HIDDEN')
        );
        PERFORM set_config('app.actor_scope', COALESCE(v_scope, ''), TRUE);
        RETURN;
    END IF;

    IF v_scope = 'VAULT_REPRESENTATIVE' THEN
        SELECT (
            EXISTS (
                SELECT 1 FROM identity_vault.principal_guardians pg
                 WHERE pg.principal_id = v_row.principal_id
                   AND pg.guardian_actor_token = v_rep_token
                   AND pg.guardian_status = 'ACTIVE'
                   AND (pg.valid_until IS NULL OR pg.valid_until > NOW())
            )
            OR EXISTS (
                SELECT 1 FROM identity_vault.principal_nominations pn
                 WHERE pn.principal_id = v_row.principal_id
                   AND pn.nominee_actor_token = v_rep_token
                   AND pn.nomination_status = 'ACTIVATED'
            )
        ) INTO v_is_authorized;

        IF NOT v_is_authorized THEN
            INSERT INTO security_audit.security_audit_logs (
                actor_type, actor_id, action_code, target_schema, target_table, target_id,
                outcome, source_ip_hash, correlation_id, details_jsonb
            ) VALUES (
                'REPRESENTATIVE', v_actor_id, 'VAULT_PII_READ', 'identity_vault', 'data_principals', v_row.principal_id::TEXT,
                'DENIED', v_ip_hash, v_corr_id, jsonb_build_object('reason', 'UNVERIFIED_OR_INACTIVE_REPRESENTATIVE')
            );
            PERFORM set_config('app.actor_scope', COALESCE(v_scope, ''), TRUE);
            RAISE EXCEPTION 'Vault read denied: representative is not active for principal %.', p_principal_token
                USING ERRCODE = '42501';
        END IF;
    END IF;

    IF v_row.account_status = 'ERASED' THEN
        INSERT INTO security_audit.security_audit_logs (
            actor_type, actor_id, action_code, target_schema, target_table, target_id,
            outcome, source_ip_hash, correlation_id, details_jsonb
        ) VALUES (
            'OPERATOR', v_actor_id, 'VAULT_PII_READ', 'identity_vault', 'data_principals', v_row.principal_id::TEXT,
            'DENIED', v_ip_hash, v_corr_id, jsonb_build_object('reason', 'PROFILE_ERASED')
        );
        PERFORM set_config('app.actor_scope', COALESCE(v_scope, ''), TRUE);
        RETURN;
    END IF;

    INSERT INTO security_audit.security_audit_logs (
        actor_type, actor_id, action_code, target_schema, target_table, target_id,
        outcome, source_ip_hash, correlation_id, details_jsonb
    ) VALUES (
        CASE
            WHEN v_scope = 'VAULT_PRINCIPAL' THEN 'PRINCIPAL'
            WHEN v_scope = 'VAULT_REPRESENTATIVE' THEN 'REPRESENTATIVE'
            ELSE 'OPERATOR'
        END,
        v_actor_id, 'VAULT_PII_READ', 'identity_vault', 'data_principals', v_row.principal_id::TEXT,
        'SUCCESS', v_ip_hash, v_corr_id, jsonb_build_object('account_status', v_row.account_status, 'scope', v_scope)
    );

    INSERT INTO identity_vault.profile_lifecycle_events (
        principal_id, principal_token, event_type, prev_account_status, new_account_status,
        prev_clock_status, new_clock_status, scheduled_deletion_at, actor_role, correlation_id, event_details_jsonb
    ) VALUES (
        v_row.principal_id, v_row.principal_token, 'PII_READ_ACCESSED', v_row.account_status, v_row.account_status,
        v_row.deletion_clock_status, v_row.deletion_clock_status, v_row.deletion_scheduled_at,
        v_actor_id, v_corr_id, jsonb_build_object('scope', v_scope)
    );

    PERFORM set_config('app.actor_scope', COALESCE(v_scope, ''), TRUE);

    principal_id               := v_row.principal_id;
    principal_token            := v_row.principal_token;
    dek_key_ref                := v_row.dek_key_ref;
    encrypted_full_name        := v_row.encrypted_full_name;
    encrypted_email            := v_row.encrypted_email;
    encrypted_phone            := v_row.encrypted_phone;
    preferred_lang_code        := v_row.preferred_lang_code;
    account_status             := v_row.account_status;
    deletion_clock_status      := v_row.deletion_clock_status;
    retention_tenure_days      := v_row.retention_tenure_days;
    last_activity_at           := v_row.last_activity_at;
    deletion_scheduled_at      := v_row.deletion_scheduled_at;
    pre_erasure_notice_sent_at := v_row.pre_erasure_notice_sent_at;
    grace_period_ends_at       := v_row.grace_period_ends_at;
    legal_hold_active          := v_row.legal_hold_active;
    legal_hold_reason_code     := v_row.legal_hold_reason_code;
    RETURN NEXT;
END;
$$;

CREATE OR REPLACE FUNCTION identity_vault.fn_lookup_principal_by_blind_index(
    p_index_type  VARCHAR(16),
    p_blind_index CHAR(64)
)
RETURNS TABLE (
    principal_id          UUID,
    principal_token       CHAR(64),
    account_status        VARCHAR(24),
    deletion_clock_status VARCHAR(28)
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, identity_vault, security_audit
AS $$
DECLARE
    v_actor_id VARCHAR(128);
    v_corr_id  VARCHAR(64);
    v_ip_hash  CHAR(64);
BEGIN
    v_actor_id := NULLIF(current_setting('app.actor_id', TRUE), '');
    v_corr_id  := NULLIF(current_setting('app.correlation_id', TRUE), '');
    v_ip_hash  := NULLIF(current_setting('app.source_ip_hash', TRUE), '');

    IF v_actor_id IS NULL OR v_corr_id IS NULL OR current_setting('app.actor_scope', TRUE) <> 'VAULT_SYSTEM' THEN
        RAISE EXCEPTION 'Blind-index lookup denied: requires VAULT_SYSTEM scope, app.actor_id, and app.correlation_id.'
            USING ERRCODE = '42501';
    END IF;

    IF p_index_type NOT IN ('EMAIL', 'PHONE') OR p_blind_index !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'Invalid blind index parameters.' USING ERRCODE = '22023';
    END IF;

    INSERT INTO security_audit.security_audit_logs (
        actor_type, actor_id, action_code, target_schema, target_table, target_id,
        outcome, source_ip_hash, correlation_id, details_jsonb
    ) VALUES (
        'OPERATOR', v_actor_id, 'VAULT_BLIND_INDEX_LOOKUP', 'identity_vault', 'data_principals', p_index_type,
        'SUCCESS', v_ip_hash, v_corr_id, jsonb_build_object('index_type', p_index_type)
    );

    RETURN QUERY
    SELECT dp.principal_id, dp.principal_token, dp.account_status, dp.deletion_clock_status
      FROM identity_vault.data_principals dp
     WHERE dp.account_status <> 'ERASED'
       AND (
           (p_index_type = 'EMAIL' AND dp.email_blind_index = p_blind_index)
           OR (p_index_type = 'PHONE' AND dp.phone_blind_index = p_blind_index)
       );
END;
$$;

CREATE OR REPLACE FUNCTION identity_vault.fn_create_principal_profile(
    p_principal_token       CHAR(64),
    p_keycloak_subject_id   UUID DEFAULT NULL,
    p_dek_key_ref           VARCHAR(128) DEFAULT NULL,
    p_encrypted_full_name   BYTEA DEFAULT NULL,
    p_encrypted_email       BYTEA DEFAULT NULL,
    p_encrypted_phone       BYTEA DEFAULT NULL,
    p_email_blind_index     CHAR(64) DEFAULT NULL,
    p_phone_blind_index     CHAR(64) DEFAULT NULL,
    p_preferred_lang_code   VARCHAR(10) DEFAULT 'en-IN',
    p_retention_tenure_days INTEGER DEFAULT 365,
    p_is_adult_confirmed    BOOLEAN DEFAULT TRUE
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, identity_vault, security_audit
AS $$
DECLARE
    v_actor_id     VARCHAR(128);
    v_corr_id      VARCHAR(64);
    v_ip_hash      CHAR(64);
    v_principal_id UUID;
BEGIN
    v_actor_id := NULLIF(current_setting('app.actor_id', TRUE), '');
    v_corr_id  := NULLIF(current_setting('app.correlation_id', TRUE), '');
    v_ip_hash  := NULLIF(current_setting('app.source_ip_hash', TRUE), '');

    IF v_actor_id IS NULL OR v_corr_id IS NULL OR current_setting('app.actor_scope', TRUE) <> 'VAULT_SYSTEM' THEN
        RAISE EXCEPTION 'Vault write denied: requires VAULT_SYSTEM scope, app.actor_id, and app.correlation_id.'
            USING ERRCODE = '42501';
    END IF;

    IF p_is_adult_confirmed IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'Onboarding denied: strictly 18+ Data Principals only (below-18 candidates are rejected).'
            USING ERRCODE = '23514';
    END IF;

    INSERT INTO identity_vault.data_principals (
        principal_token, keycloak_subject_id, dek_key_ref,
        encrypted_full_name, encrypted_email, encrypted_phone,
        email_blind_index, phone_blind_index, preferred_lang_code, is_adult_confirmed,
        account_status, retention_tenure_days, last_activity_at,
        deletion_clock_status, deletion_scheduled_at
    ) VALUES (
        p_principal_token, p_keycloak_subject_id, p_dek_key_ref,
        p_encrypted_full_name, p_encrypted_email, p_encrypted_phone,
        p_email_blind_index, p_phone_blind_index, p_preferred_lang_code, p_is_adult_confirmed,
        'ACTIVE', p_retention_tenure_days, NOW(),
        'RUNNING', NOW() + make_interval(days => p_retention_tenure_days)
    )
    RETURNING principal_id INTO v_principal_id;

    INSERT INTO security_audit.security_audit_logs (
        actor_type, actor_id, action_code, target_schema, target_table, target_id,
        outcome, source_ip_hash, correlation_id, details_jsonb
    ) VALUES (
        'OPERATOR', v_actor_id, 'VAULT_PROFILE_CREATED', 'identity_vault', 'data_principals', v_principal_id::TEXT,
        'SUCCESS', v_ip_hash, v_corr_id, jsonb_build_object('tenure_days', p_retention_tenure_days, 'has_keycloak_id', p_keycloak_subject_id IS NOT NULL)
    );

    RETURN v_principal_id;
END;
$$;

CREATE OR REPLACE FUNCTION identity_vault.fn_update_principal_pii(
    p_principal_token     CHAR(64),
    p_dek_key_ref         VARCHAR(128),
    p_encrypted_full_name BYTEA,
    p_encrypted_email     BYTEA,
    p_encrypted_phone     BYTEA,
    p_email_blind_index   CHAR(64),
    p_phone_blind_index   CHAR(64),
    p_preferred_lang_code VARCHAR(10) DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, identity_vault, security_audit
AS $$
DECLARE
    v_actor_id     VARCHAR(128);
    v_corr_id      VARCHAR(64);
    v_ip_hash      CHAR(64);
    v_scope        TEXT;
    v_principal_id UUID;
BEGIN
    v_actor_id := NULLIF(current_setting('app.actor_id', TRUE), '');
    v_corr_id  := NULLIF(current_setting('app.correlation_id', TRUE), '');
    v_ip_hash  := NULLIF(current_setting('app.source_ip_hash', TRUE), '');
    v_scope    := current_setting('app.actor_scope', TRUE);

    IF v_actor_id IS NULL OR v_corr_id IS NULL OR v_scope NOT IN ('VAULT_SYSTEM', 'VAULT_PRINCIPAL') THEN
        RAISE EXCEPTION 'Vault PII update denied: invalid actor context.'
            USING ERRCODE = '42501';
    END IF;

    IF v_scope = 'VAULT_PRINCIPAL' AND NULLIF(current_setting('app.current_principal_token', TRUE), '') IS DISTINCT FROM p_principal_token THEN
        RAISE EXCEPTION 'Vault PII update denied: principal token mismatch.'
            USING ERRCODE = '42501';
    END IF;

    UPDATE identity_vault.data_principals
       SET dek_key_ref                = COALESCE(p_dek_key_ref, dek_key_ref),
           encrypted_full_name        = COALESCE(p_encrypted_full_name, encrypted_full_name),
           encrypted_email            = COALESCE(p_encrypted_email, encrypted_email),
           encrypted_phone            = COALESCE(p_encrypted_phone, encrypted_phone),
           email_blind_index          = COALESCE(p_email_blind_index, email_blind_index),
           phone_blind_index          = COALESCE(p_phone_blind_index, phone_blind_index),
           preferred_lang_code        = COALESCE(p_preferred_lang_code, preferred_lang_code),
           last_activity_at           = NOW(),
           account_status             = CASE
               WHEN account_status IN ('DORMANT_WARNING', 'GRACE_PERIOD_48H') AND legal_hold_active = FALSE THEN 'ACTIVE'
               ELSE account_status
           END,
           deletion_clock_status      = CASE
               WHEN deletion_clock_status = 'GRACE_NOTICE_48H' AND legal_hold_active = FALSE THEN 'RUNNING'
               ELSE deletion_clock_status
           END,
           pre_erasure_notice_sent_at = CASE
               WHEN account_status IN ('DORMANT_WARNING', 'GRACE_PERIOD_48H') AND legal_hold_active = FALSE THEN NULL
               ELSE pre_erasure_notice_sent_at
           END,
           grace_period_ends_at       = CASE
               WHEN account_status IN ('DORMANT_WARNING', 'GRACE_PERIOD_48H') AND legal_hold_active = FALSE THEN NULL
               ELSE grace_period_ends_at
           END,
           deletion_scheduled_at      = CASE
               WHEN legal_hold_active = FALSE THEN NOW() + make_interval(days => retention_tenure_days)
               ELSE deletion_scheduled_at
           END
     WHERE principal_token = p_principal_token
       AND account_status <> 'ERASED'
     RETURNING principal_id INTO v_principal_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Vault PII update failed: profile not found or already ERASED.'
            USING ERRCODE = '23514';
    END IF;

    INSERT INTO security_audit.security_audit_logs (
        actor_type, actor_id, action_code, target_schema, target_table, target_id,
        outcome, source_ip_hash, correlation_id, details_jsonb
    ) VALUES (
        CASE WHEN v_scope = 'VAULT_PRINCIPAL' THEN 'PRINCIPAL' ELSE 'OPERATOR' END,
        v_actor_id, 'VAULT_PII_WRITE', 'identity_vault', 'data_principals', v_principal_id::TEXT,
        'SUCCESS', v_ip_hash, v_corr_id, jsonb_build_object('scope', v_scope)
    );
END;
$$;

CREATE OR REPLACE FUNCTION identity_vault.fn_register_guardian(
    p_principal_token            CHAR(64),
    p_guardian_principal_id      UUID,
    p_guardian_actor_token       CHAR(64),
    p_relationship_type          VARCHAR(32),
    p_dek_key_ref                VARCHAR(128),
    p_encrypted_guardian_name    BYTEA,
    p_encrypted_guardian_contact BYTEA,
    p_authority_proof_hash       CHAR(64),
    p_verification_id            UUID,
    p_delegated_rights_scope     JSONB,
    p_valid_until                TIMESTAMP WITH TIME ZONE DEFAULT NULL,
    p_guardian_adult_confirmed   BOOLEAN DEFAULT TRUE
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, identity_vault, security_audit
AS $$
DECLARE
    v_actor_id     VARCHAR(128);
    v_corr_id      VARCHAR(64);
    v_ip_hash      CHAR(64);
    v_principal_id UUID;
    v_acct_status  VARCHAR(24);
    v_clock_status VARCHAR(28);
    v_guardian_id  UUID;
BEGIN
    v_actor_id := NULLIF(current_setting('app.actor_id', TRUE), '');
    v_corr_id  := NULLIF(current_setting('app.correlation_id', TRUE), '');
    v_ip_hash  := NULLIF(current_setting('app.source_ip_hash', TRUE), '');

    IF v_actor_id IS NULL OR v_corr_id IS NULL OR current_setting('app.actor_scope', TRUE) <> 'VAULT_SYSTEM' THEN
        RAISE EXCEPTION 'Guardian registration denied: requires VAULT_SYSTEM scope, app.actor_id, and app.correlation_id.'
            USING ERRCODE = '42501';
    END IF;

    IF p_guardian_adult_confirmed IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'Guardian registration denied: Guardian must be confirmed 18+.'
            USING ERRCODE = '23514';
    END IF;

    SELECT dp.principal_id, dp.account_status, dp.deletion_clock_status
      INTO v_principal_id, v_acct_status, v_clock_status
      FROM identity_vault.data_principals dp
     WHERE dp.principal_token = p_principal_token
       AND dp.account_status <> 'ERASED';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Guardian registration failed: principal % not found or ERASED.', p_principal_token
            USING ERRCODE = '23514';
    END IF;

    INSERT INTO identity_vault.principal_guardians (
        principal_id, guardian_principal_id, guardian_actor_token, relationship_type, guardian_adult_confirmed,
        dek_key_ref, encrypted_guardian_name, encrypted_guardian_contact,
        authority_proof_hash, verification_id, delegated_rights_scope,
        guardian_status, verified_at, valid_until
    ) VALUES (
        v_principal_id, p_guardian_principal_id, p_guardian_actor_token, p_relationship_type, p_guardian_adult_confirmed,
        p_dek_key_ref, p_encrypted_guardian_name, p_encrypted_guardian_contact,
        p_authority_proof_hash, p_verification_id, p_delegated_rights_scope,
        CASE WHEN p_verification_id IS NOT NULL THEN 'ACTIVE' ELSE 'PENDING_VERIFICATION' END,
        CASE WHEN p_verification_id IS NOT NULL THEN NOW() ELSE NULL END,
        p_valid_until
    )
    RETURNING guardian_id INTO v_guardian_id;

    INSERT INTO identity_vault.profile_lifecycle_events (
        principal_id, principal_token, event_type, prev_account_status, new_account_status,
        prev_clock_status, new_clock_status, actor_role, correlation_id, event_details_jsonb
    ) VALUES (
        v_principal_id, p_principal_token, 'GUARDIAN_LINKED', v_acct_status, v_acct_status,
        v_clock_status, v_clock_status, v_actor_id, v_corr_id,
        jsonb_build_object('guardian_id', v_guardian_id, 'relationship_type', p_relationship_type)
    );

    INSERT INTO security_audit.security_audit_logs (
        actor_type, actor_id, action_code, target_schema, target_table, target_id,
        outcome, source_ip_hash, correlation_id, details_jsonb
    ) VALUES (
        'OPERATOR', v_actor_id, 'VAULT_GUARDIAN_LINKED', 'identity_vault', 'principal_guardians', v_guardian_id::TEXT,
        'SUCCESS', v_ip_hash, v_corr_id, jsonb_build_object('relationship_type', p_relationship_type)
    );

    RETURN v_guardian_id;
END;
$$;

CREATE OR REPLACE FUNCTION identity_vault.fn_touch_principal_activity(
    p_principal_token CHAR(64),
    p_activity_source VARCHAR(48) DEFAULT 'USER_SESSION'
)
RETURNS TIMESTAMP WITH TIME ZONE
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, identity_vault, security_audit
AS $$
DECLARE
    v_prev_scope   TEXT;
    v_actor_id     VARCHAR(128);
    v_corr_id      VARCHAR(64);
    v_ip_hash      CHAR(64);
    v_principal_id UUID;
    v_new_sched_at TIMESTAMP WITH TIME ZONE;
BEGIN
    v_prev_scope := current_setting('app.actor_scope', TRUE);
    v_actor_id   := NULLIF(current_setting('app.actor_id', TRUE), '');
    v_corr_id    := NULLIF(current_setting('app.correlation_id', TRUE), '');
    v_ip_hash    := NULLIF(current_setting('app.source_ip_hash', TRUE), '');

    IF v_actor_id IS NULL OR v_corr_id IS NULL OR v_prev_scope NOT IN ('VAULT_SYSTEM', 'CM_ENGINE', 'VAULT_PRINCIPAL', 'VAULT_REPRESENTATIVE') THEN
        RAISE EXCEPTION 'Activity clock touch denied: valid actor context required.'
            USING ERRCODE = '42501';
    END IF;

    IF v_prev_scope = 'VAULT_PRINCIPAL' AND NULLIF(current_setting('app.current_principal_token', TRUE), '') IS DISTINCT FROM p_principal_token THEN
        RAISE EXCEPTION 'Activity clock touch denied: principal token mismatch.'
            USING ERRCODE = '42501';
    END IF;

    PERFORM set_config('app.actor_scope', 'VAULT_SYSTEM', TRUE);

    UPDATE identity_vault.data_principals
       SET last_activity_at           = NOW(),
           account_status             = CASE
               WHEN account_status IN ('DORMANT_WARNING', 'GRACE_PERIOD_48H') AND legal_hold_active = FALSE THEN 'ACTIVE'
               ELSE account_status
           END,
           deletion_clock_status      = CASE
               WHEN deletion_clock_status = 'GRACE_NOTICE_48H' AND legal_hold_active = FALSE THEN 'RUNNING'
               ELSE deletion_clock_status
           END,
           pre_erasure_notice_sent_at = CASE
               WHEN account_status IN ('DORMANT_WARNING', 'GRACE_PERIOD_48H') AND legal_hold_active = FALSE THEN NULL
               ELSE pre_erasure_notice_sent_at
           END,
           grace_period_ends_at       = CASE
               WHEN account_status IN ('DORMANT_WARNING', 'GRACE_PERIOD_48H') AND legal_hold_active = FALSE THEN NULL
               ELSE grace_period_ends_at
           END,
           deletion_scheduled_at      = CASE
               WHEN legal_hold_active = FALSE THEN NOW() + make_interval(days => retention_tenure_days)
               ELSE deletion_scheduled_at
           END
     WHERE principal_token = p_principal_token
       AND account_status <> 'ERASED'
     RETURNING principal_id, deletion_scheduled_at INTO v_principal_id, v_new_sched_at;

    IF NOT FOUND THEN
        INSERT INTO security_audit.security_audit_logs (
            actor_type, actor_id, action_code, target_schema, target_table, target_id,
            outcome, source_ip_hash, correlation_id, details_jsonb
        ) VALUES (
            CASE WHEN v_prev_scope = 'VAULT_PRINCIPAL' THEN 'PRINCIPAL' ELSE 'OPERATOR' END,
            v_actor_id, 'VAULT_CLOCK_TOUCH', 'identity_vault', 'data_principals', p_principal_token,
            'DENIED', v_ip_hash, v_corr_id, jsonb_build_object('activity_source', p_activity_source, 'reason', 'NOT_FOUND_OR_ERASED')
        );
        PERFORM set_config('app.actor_scope', COALESCE(v_prev_scope, ''), TRUE);
        RETURN NULL;
    END IF;

    INSERT INTO security_audit.security_audit_logs (
        actor_type, actor_id, action_code, target_schema, target_table, target_id,
        outcome, source_ip_hash, correlation_id, details_jsonb
    ) VALUES (
        CASE WHEN v_prev_scope = 'VAULT_PRINCIPAL' THEN 'PRINCIPAL' ELSE 'OPERATOR' END,
        v_actor_id, 'VAULT_CLOCK_TOUCH', 'identity_vault', 'data_principals', v_principal_id::TEXT,
        'SUCCESS', v_ip_hash, v_corr_id,
        jsonb_build_object('activity_source', p_activity_source, 'new_scheduled_at', v_new_sched_at)
    );

    PERFORM set_config('app.actor_scope', COALESCE(v_prev_scope, ''), TRUE);
    RETURN v_new_sched_at;
END;
$$;

CREATE OR REPLACE FUNCTION identity_vault.fn_set_profile_legal_hold(
    p_principal_token CHAR(64),
    p_hold_active     BOOLEAN,
    p_reason_code     VARCHAR(48) DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, identity_vault, consent_ledger, rights_grievance, security_audit
AS $$
DECLARE
    v_prev_scope      TEXT;
    v_actor_id        VARCHAR(128);
    v_corr_id         VARCHAR(64);
    v_ip_hash         CHAR(64);
    v_principal_id    UUID;
    v_has_obligations BOOLEAN := FALSE;
BEGIN
    v_prev_scope := current_setting('app.actor_scope', TRUE);
    v_actor_id   := NULLIF(current_setting('app.actor_id', TRUE), '');
    v_corr_id    := NULLIF(current_setting('app.correlation_id', TRUE), '');
    v_ip_hash    := NULLIF(current_setting('app.source_ip_hash', TRUE), '');

    IF v_actor_id IS NULL OR v_corr_id IS NULL OR v_prev_scope <> 'VAULT_SYSTEM' THEN
        RAISE EXCEPTION 'Legal hold change denied: requires VAULT_SYSTEM scope, app.actor_id, and app.correlation_id.'
            USING ERRCODE = '42501';
    END IF;

    IF p_hold_active = TRUE AND (p_reason_code IS NULL OR length(trim(p_reason_code)) = 0) THEN
        RAISE EXCEPTION 'Legal hold reason_code is mandatory when placing a hold.' USING ERRCODE = '22023';
    END IF;

    IF p_hold_active = TRUE THEN
        UPDATE identity_vault.data_principals
           SET legal_hold_active      = TRUE,
               legal_hold_reason_code = p_reason_code,
               legal_hold_set_at      = NOW(),
               account_status         = 'LEGAL_HOLD',
               deletion_clock_status  = CASE
                   WHEN p_reason_code IN ('ACTIVE_CONSENT', 'OPEN_GRIEVANCE', 'OPEN_DSAR', 'ACTIVE_GUARDIANSHIP', 'ACTIVE_NOMINATION') THEN 'PAUSED_ACTIVE_OBLIGATION'
                   ELSE 'PAUSED_LEGAL_HOLD'
               END
         WHERE principal_token = p_principal_token
           AND account_status <> 'ERASED'
         RETURNING principal_id INTO v_principal_id;
    ELSE
        SELECT dp.principal_id INTO v_principal_id
          FROM identity_vault.data_principals dp
         WHERE dp.principal_token = p_principal_token
           AND dp.account_status <> 'ERASED';

        -- Check Vault representative obligations while still under VAULT_SYSTEM (FORCE RLS)
        SELECT (
            EXISTS (SELECT 1 FROM identity_vault.principal_guardians pg WHERE pg.guardian_principal_id = v_principal_id AND pg.guardian_status = 'ACTIVE')
            OR EXISTS (SELECT 1 FROM identity_vault.principal_nominations pn WHERE pn.nominee_principal_id = v_principal_id AND pn.nomination_status = 'ACTIVATED')
        ) INTO v_has_obligations;

        IF NOT v_has_obligations THEN
            PERFORM set_config('app.actor_scope', 'CM_ENGINE', TRUE);
            SELECT (
                EXISTS (SELECT 1 FROM consent_ledger.consent_grants cg WHERE cg.principal_token = p_principal_token AND cg.current_status = 'ACTIVE')
                OR EXISTS (SELECT 1 FROM rights_grievance.grievances gr WHERE gr.principal_token = p_principal_token AND gr.status <> 'CLOSED')
                OR EXISTS (SELECT 1 FROM rights_grievance.principal_rights_requests pr WHERE pr.principal_token = p_principal_token AND pr.request_status NOT IN ('COMPLETED', 'REJECTED'))
            ) INTO v_has_obligations;
            PERFORM set_config('app.actor_scope', 'VAULT_SYSTEM', TRUE);
        END IF;

        IF v_has_obligations THEN
            RAISE EXCEPTION 'Cannot clear legal hold on profile % while active consents, open grievances, open DSARs, or active representative links remain.', p_principal_token
                USING ERRCODE = '23514';
        END IF;

        UPDATE identity_vault.data_principals
           SET legal_hold_active          = FALSE,
               legal_hold_reason_code     = NULL,
               legal_hold_set_at          = NULL,
               pre_erasure_notice_sent_at = NULL,
               grace_period_ends_at       = NULL,
               account_status             = 'ACTIVE',
               deletion_clock_status      = 'RUNNING',
               deletion_scheduled_at      = GREATEST(NOW() + INTERVAL '48 hours', last_activity_at + make_interval(days => retention_tenure_days))
         WHERE principal_token = p_principal_token
           AND account_status <> 'ERASED'
         RETURNING principal_id INTO v_principal_id;
    END IF;

    IF NOT FOUND THEN
        PERFORM set_config('app.actor_scope', COALESCE(v_prev_scope, ''), TRUE);
        RAISE EXCEPTION 'Legal hold update failed: profile % not found or already ERASED.', p_principal_token
            USING ERRCODE = '23514';
    END IF;

    INSERT INTO security_audit.security_audit_logs (
        actor_type, actor_id, action_code, target_schema, target_table, target_id,
        outcome, source_ip_hash, correlation_id, details_jsonb
    ) VALUES (
        'OPERATOR', v_actor_id, 'VAULT_LEGAL_HOLD_CHANGE', 'identity_vault', 'data_principals', v_principal_id::TEXT,
        'SUCCESS', v_ip_hash, v_corr_id,
        jsonb_build_object('hold_active', p_hold_active, 'reason_code', p_reason_code)
    );

    PERFORM set_config('app.actor_scope', COALESCE(v_prev_scope, ''), TRUE);
END;
$$;

CREATE OR REPLACE FUNCTION identity_vault.fn_advance_deletion_clocks(
    p_warning_lead_days INTEGER DEFAULT 7,
    p_batch_limit       INTEGER DEFAULT 500
)
RETURNS TABLE (
    held_count          INTEGER,
    warned_count        INTEGER,
    grace_48h_count     INTEGER,
    ready_erasure_count INTEGER
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, identity_vault, consent_ledger, rights_grievance, security_audit
AS $$
DECLARE
    v_prev_scope       TEXT;
    v_actor_id         VARCHAR(128);
    v_corr_id          VARCHAR(64);
    v_ip_hash          CHAR(64);
    v_candidate_tokens CHAR(64)[];
    v_obligated_tokens CHAR(64)[];
BEGIN
    v_prev_scope := current_setting('app.actor_scope', TRUE);
    v_actor_id   := COALESCE(NULLIF(current_setting('app.actor_id', TRUE), ''), 'retention_sweeper');
    v_corr_id    := COALESCE(NULLIF(current_setting('app.correlation_id', TRUE), ''), 'clock-sweep-' || to_char(NOW(), 'YYYYMMDDHH24MISS'));
    v_ip_hash    := NULLIF(current_setting('app.source_ip_hash', TRUE), '');

    PERFORM set_config('app.actor_id', v_actor_id, TRUE);
    PERFORM set_config('app.correlation_id', v_corr_id, TRUE);

    -- Step 1a: Collect bounded candidates from each transition bucket under VAULT_SYSTEM
    PERFORM set_config('app.actor_scope', 'VAULT_SYSTEM', TRUE);
    SELECT COALESCE(ARRAY(
        SELECT DISTINCT q.principal_token
          FROM (
              (
                  SELECT dp.principal_token
                    FROM identity_vault.data_principals dp
                   WHERE dp.account_status = 'GRACE_PERIOD_48H'
                     AND dp.legal_hold_active = FALSE
                     AND dp.grace_period_ends_at <= NOW()
                   ORDER BY dp.grace_period_ends_at ASC
                   LIMIT p_batch_limit
              )
              UNION ALL
              (
                  SELECT dp.principal_token
                    FROM identity_vault.data_principals dp
                   WHERE dp.account_status IN ('ACTIVE', 'DORMANT_WARNING')
                     AND dp.legal_hold_active = FALSE
                     AND dp.deletion_clock_status = 'RUNNING'
                     AND dp.deletion_scheduled_at <= NOW()
                   ORDER BY dp.deletion_scheduled_at ASC
                   LIMIT p_batch_limit
              )
              UNION ALL
              (
                  SELECT dp.principal_token
                    FROM identity_vault.data_principals dp
                   WHERE dp.account_status = 'ACTIVE'
                     AND dp.legal_hold_active = FALSE
                     AND dp.deletion_clock_status = 'RUNNING'
                     AND dp.deletion_scheduled_at > NOW()
                     AND dp.deletion_scheduled_at <= NOW() + make_interval(days => p_warning_lead_days)
                   ORDER BY dp.deletion_scheduled_at ASC
                   LIMIT p_batch_limit
              )
          ) q
    ), ARRAY[]::CHAR(64)[]) INTO v_candidate_tokens;

    -- Step 1b: Identify candidates with active Guardian/Nominee duties (under VAULT_SYSTEM)
    -- and active consents, open grievances, or open DSARs (under CM_ENGINE RLS)
    IF cardinality(v_candidate_tokens) > 0 THEN
        SELECT COALESCE(ARRAY(
            SELECT DISTINCT dp_cand.principal_token
              FROM identity_vault.data_principals dp_cand
             WHERE dp_cand.principal_token = ANY(v_candidate_tokens)
               AND (
                   EXISTS (
                       SELECT 1 FROM identity_vault.principal_guardians pg
                        WHERE pg.guardian_principal_id = dp_cand.principal_id AND pg.guardian_status = 'ACTIVE'
                   )
                   OR EXISTS (
                       SELECT 1 FROM identity_vault.principal_nominations pn
                        WHERE pn.nominee_principal_id = dp_cand.principal_id AND pn.nomination_status = 'ACTIVATED'
                   )
               )
        ), ARRAY[]::CHAR(64)[]) INTO v_obligated_tokens;

        PERFORM set_config('app.actor_scope', 'CM_ENGINE', TRUE);
        v_obligated_tokens := v_obligated_tokens || COALESCE(ARRAY(
            SELECT DISTINCT t.principal_token
              FROM unnest(v_candidate_tokens) AS t(principal_token)
             WHERE EXISTS (
                       SELECT 1 FROM consent_ledger.consent_grants cg
                        WHERE cg.principal_token = t.principal_token AND cg.current_status = 'ACTIVE'
                   )
                OR EXISTS (
                       SELECT 1 FROM rights_grievance.grievances gr
                        WHERE gr.principal_token = t.principal_token AND gr.status <> 'CLOSED'
                   )
                OR EXISTS (
                       SELECT 1 FROM rights_grievance.principal_rights_requests pr
                        WHERE pr.principal_token = t.principal_token AND pr.request_status NOT IN ('COMPLETED', 'REJECTED')
                   )
        ), ARRAY[]::CHAR(64)[]);
    ELSE
        v_obligated_tokens := ARRAY[]::CHAR(64)[];
    END IF;

    -- Step 1c: Auto-pause obligated candidates into LEGAL_HOLD under VAULT_SYSTEM
    PERFORM set_config('app.actor_scope', 'VAULT_SYSTEM', TRUE);
    IF cardinality(v_obligated_tokens) > 0 THEN
        WITH upd_hold AS (
            UPDATE identity_vault.data_principals dp
               SET legal_hold_active      = TRUE,
                   legal_hold_reason_code = 'ACTIVE_OBLIGATION',
                   legal_hold_set_at      = NOW(),
                   account_status         = 'LEGAL_HOLD',
                   deletion_clock_status  = 'PAUSED_ACTIVE_OBLIGATION'
             WHERE dp.principal_token = ANY(v_obligated_tokens)
               AND dp.account_status IN ('ACTIVE', 'DORMANT_WARNING', 'GRACE_PERIOD_48H')
               AND dp.legal_hold_active = FALSE
             RETURNING dp.principal_id
        )
        SELECT count(*)::INTEGER INTO held_count FROM upd_hold;
    ELSE
        held_count := 0;
    END IF;

    -- Step 2: Warn checked profiles entering warning lead window
    WITH upd_warn AS (
        UPDATE identity_vault.data_principals dp
           SET account_status = 'DORMANT_WARNING'
          FROM (
              SELECT dp2.principal_id
                FROM identity_vault.data_principals dp2
               WHERE dp2.principal_token = ANY(v_candidate_tokens)
                 AND (cardinality(v_obligated_tokens) = 0 OR NOT (dp2.principal_token = ANY(v_obligated_tokens)))
                 AND dp2.account_status = 'ACTIVE'
                 AND dp2.legal_hold_active = FALSE
                 AND dp2.deletion_clock_status = 'RUNNING'
                 AND dp2.deletion_scheduled_at > NOW()
                 AND dp2.deletion_scheduled_at <= NOW() + make_interval(days => p_warning_lead_days)
               ORDER BY dp2.deletion_scheduled_at ASC
               LIMIT p_batch_limit
               FOR UPDATE SKIP LOCKED
          ) sub
         WHERE dp.principal_id = sub.principal_id
         RETURNING dp.principal_id
    )
    SELECT count(*)::INTEGER INTO warned_count FROM upd_warn;

    -- Step 3: Trigger mandatory Rule 8(2) 48-hour pre-erasure grace window upon tenure expiration
    WITH upd_grace AS (
        UPDATE identity_vault.data_principals dp
           SET account_status             = 'GRACE_PERIOD_48H',
               deletion_clock_status      = 'GRACE_NOTICE_48H',
               pre_erasure_notice_sent_at = NOW(),
               grace_period_ends_at       = NOW() + INTERVAL '48 hours'
          FROM (
              SELECT dp2.principal_id
                FROM identity_vault.data_principals dp2
               WHERE dp2.principal_token = ANY(v_candidate_tokens)
                 AND (cardinality(v_obligated_tokens) = 0 OR NOT (dp2.principal_token = ANY(v_obligated_tokens)))
                 AND dp2.account_status IN ('ACTIVE', 'DORMANT_WARNING')
                 AND dp2.legal_hold_active = FALSE
                 AND dp2.deletion_clock_status = 'RUNNING'
                 AND dp2.deletion_scheduled_at <= NOW()
               ORDER BY dp2.deletion_scheduled_at ASC
               LIMIT p_batch_limit
               FOR UPDATE SKIP LOCKED
          ) sub
         WHERE dp.principal_id = sub.principal_id
         RETURNING dp.principal_id
    )
    SELECT count(*)::INTEGER INTO grace_48h_count FROM upd_grace;

    -- Step 4: Queue checked profiles whose 48-hour grace period elapsed with zero re-activity
    WITH upd_ready AS (
        UPDATE identity_vault.data_principals dp
           SET account_status        = 'ERASURE_PENDING',
               deletion_clock_status = 'READY_FOR_ERASURE'
          FROM (
              SELECT dp2.principal_id
                FROM identity_vault.data_principals dp2
               WHERE dp2.principal_token = ANY(v_candidate_tokens)
                 AND (cardinality(v_obligated_tokens) = 0 OR NOT (dp2.principal_token = ANY(v_obligated_tokens)))
                 AND dp2.account_status = 'GRACE_PERIOD_48H'
                 AND dp2.legal_hold_active = FALSE
                 AND dp2.grace_period_ends_at <= NOW()
               ORDER BY dp2.grace_period_ends_at ASC
               LIMIT p_batch_limit
               FOR UPDATE SKIP LOCKED
          ) sub
         WHERE dp.principal_id = sub.principal_id
         RETURNING dp.principal_id
    )
    SELECT count(*)::INTEGER INTO ready_erasure_count FROM upd_ready;

    INSERT INTO security_audit.security_audit_logs (
        actor_type, actor_id, action_code, target_schema, target_table, target_id,
        outcome, source_ip_hash, correlation_id, details_jsonb
    ) VALUES (
        'SYSTEM_JOB', v_actor_id, 'VAULT_CLOCK_SWEEP', 'identity_vault', 'data_principals', 'BATCH',
        'SUCCESS', v_ip_hash, v_corr_id,
        jsonb_build_object(
            'held_count', held_count,
            'warned_count', warned_count,
            'grace_48h_count', grace_48h_count,
            'ready_erasure_count', ready_erasure_count
        )
    );

    PERFORM set_config('app.actor_scope', COALESCE(v_prev_scope, ''), TRUE);
    RETURN NEXT;
END;
$$;

CREATE OR REPLACE FUNCTION identity_vault.fn_execute_profile_erasure(
    p_principal_token CHAR(64),
    p_dsar_id         UUID DEFAULT NULL,
    p_operator_id     UUID DEFAULT NULL,
    p_proof_hash      CHAR(64) DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, identity_vault, consent_ledger, rights_grievance, security_audit
AS $$
DECLARE
    v_prev_scope      TEXT;
    v_actor_id        VARCHAR(128);
    v_corr_id         VARCHAR(64);
    v_ip_hash         CHAR(64);
    v_principal_id    UUID;
    v_erasure_log_id  UUID;
    v_effective_proof CHAR(64);
    v_has_obligations BOOLEAN := FALSE;
BEGIN
    v_prev_scope := current_setting('app.actor_scope', TRUE);
    v_actor_id   := NULLIF(current_setting('app.actor_id', TRUE), '');
    v_corr_id    := NULLIF(current_setting('app.correlation_id', TRUE), '');
    v_ip_hash    := NULLIF(current_setting('app.source_ip_hash', TRUE), '');

    IF v_actor_id IS NULL OR v_corr_id IS NULL OR v_prev_scope NOT IN ('VAULT_SYSTEM', 'RETENTION_SWEEPER') THEN
        RAISE EXCEPTION 'Profile erasure denied: requires VAULT_SYSTEM or RETENTION_SWEEPER scope plus audit context.'
            USING ERRCODE = '42501';
    END IF;

    PERFORM set_config('app.actor_scope', 'VAULT_SYSTEM', TRUE);
    SELECT dp.principal_id INTO v_principal_id
      FROM identity_vault.data_principals dp
     WHERE dp.principal_token = p_principal_token;

    -- Check Vault representative duties while under VAULT_SYSTEM (FORCE RLS)
    SELECT (
        EXISTS (SELECT 1 FROM identity_vault.principal_guardians pg WHERE pg.guardian_principal_id = v_principal_id AND pg.guardian_status = 'ACTIVE')
        OR EXISTS (SELECT 1 FROM identity_vault.principal_nominations pn WHERE pn.nominee_principal_id = v_principal_id AND pn.nomination_status = 'ACTIVATED')
    ) INTO v_has_obligations;

    IF NOT v_has_obligations THEN
        PERFORM set_config('app.actor_scope', 'CM_ENGINE', TRUE);
        SELECT (
            EXISTS (SELECT 1 FROM consent_ledger.consent_grants cg WHERE cg.principal_token = p_principal_token AND cg.current_status = 'ACTIVE')
            OR EXISTS (SELECT 1 FROM rights_grievance.grievances gr WHERE gr.principal_token = p_principal_token AND gr.status <> 'CLOSED')
            OR EXISTS (
                SELECT 1 FROM rights_grievance.principal_rights_requests pr
                 WHERE pr.principal_token = p_principal_token
                   AND pr.request_status NOT IN ('COMPLETED', 'REJECTED')
                   AND (p_dsar_id IS NULL OR pr.dsar_id <> p_dsar_id)
            )
        ) INTO v_has_obligations;
    END IF;

    IF v_has_obligations THEN
        PERFORM set_config('app.actor_scope', COALESCE(v_prev_scope, ''), TRUE);
        RAISE EXCEPTION 'Profile % blocked from erasure: active consents, open grievances, pending DSARs, or active representative links exist.', p_principal_token
            USING ERRCODE = '23514';
    END IF;

    PERFORM set_config('app.actor_scope', 'VAULT_SYSTEM', TRUE);

    UPDATE identity_vault.data_principals
       SET dek_key_ref            = NULL,
           encrypted_full_name    = NULL,
           encrypted_email        = NULL,
           encrypted_phone        = NULL,
           email_blind_index      = NULL,
           phone_blind_index      = NULL,
           keycloak_subject_id    = NULL,
           legal_hold_active      = FALSE,
           legal_hold_reason_code = NULL,
           account_status         = 'ERASED',
           deletion_clock_status  = 'STOPPED_ERASED',
           erased_at              = NOW()
     WHERE principal_token = p_principal_token
       AND account_status <> 'ERASED'
       AND legal_hold_active = FALSE
     RETURNING principal_id INTO v_principal_id;

    IF NOT FOUND THEN
        PERFORM set_config('app.actor_scope', COALESCE(v_prev_scope, ''), TRUE);
        RAISE EXCEPTION 'Profile erasure failed: % not found, on legal hold, or already ERASED.', p_principal_token
            USING ERRCODE = '23514';
    END IF;

    -- Cascade Sec 12 crypto-shredding to associated Guardian & Nominee PII records
    UPDATE identity_vault.principal_guardians
       SET dek_key_ref                = NULL,
           encrypted_guardian_name    = NULL,
           encrypted_guardian_contact = NULL,
           guardian_status            = 'ERASED',
           erased_at                  = NOW()
     WHERE principal_id = v_principal_id
       AND guardian_status <> 'ERASED';

    UPDATE identity_vault.principal_nominations
       SET dek_key_ref               = NULL,
           encrypted_nominee_name    = NULL,
           encrypted_nominee_contact = NULL,
           nomination_status         = 'ERASED',
           erased_at                 = NOW()
     WHERE principal_id = v_principal_id
       AND nomination_status <> 'ERASED';

    v_effective_proof := COALESCE(
        p_proof_hash,
        encode(pg_catalog.sha256(convert_to(p_principal_token || ':' || v_principal_id::TEXT || ':' || NOW()::TEXT, 'UTF8')), 'hex')
    );

    INSERT INTO security_audit.erasure_execution_logs (
        dsar_id, principal_token, target_schema, target_table,
        erasure_method, executed_by_operator_id, proof_hash
    ) VALUES (
        p_dsar_id, p_principal_token, 'identity_vault', 'data_principals',
        'CRYPTO_SHRED_AND_NULLIFY', p_operator_id, v_effective_proof
    )
    RETURNING erasure_log_id INTO v_erasure_log_id;

    INSERT INTO security_audit.security_audit_logs (
        actor_type, actor_id, action_code, target_schema, target_table, target_id,
        outcome, source_ip_hash, correlation_id, details_jsonb
    ) VALUES (
        'OPERATOR', v_actor_id, 'VAULT_PROFILE_ERASED', 'identity_vault', 'data_principals', v_principal_id::TEXT,
        'SUCCESS', v_ip_hash, v_corr_id, jsonb_build_object('erasure_log_id', v_erasure_log_id, 'proof_hash', v_effective_proof)
    );

    PERFORM set_config('app.actor_scope', COALESCE(v_prev_scope, ''), TRUE);
    RETURN v_erasure_log_id;
END;
$$;

-- Race-free per-principal ledger chain head helper (acquires row lock strictly on the principal's head row)
CREATE OR REPLACE FUNCTION consent_ledger.fn_append_ledger_event(
    p_request_id            UUID,
    p_consent_id            UUID,
    p_artefact_id           UUID,
    p_principal_token       CHAR(64),
    p_representative_ref_id UUID,
    p_fiduciary_id          UUID,
    p_purpose_id            UUID,
    p_notice_sha256         CHAR(64),
    p_lang_code             VARCHAR(10),
    p_event_type            VARCHAR(32),
    p_prev_status           VARCHAR(24),
    p_new_status            VARCHAR(24),
    p_actor_type            VARCHAR(24),
    p_actor_token           CHAR(64),
    p_event_metadata        JSONB DEFAULT '{}'::JSONB,
    p_source_app_id         UUID DEFAULT NULL
)
RETURNS TABLE (
    event_id        UUID,
    ledger_seq      BIGINT,
    chain_seq       BIGINT,
    prev_event_hash CHAR(64),
    event_hash      CHAR(64),
    occurred_at     TIMESTAMP WITH TIME ZONE
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_prev_hash       CHAR(64);
    v_next_chain_seq  BIGINT;
    v_event_id        UUID := uuidv7();
    v_occurred_at     TIMESTAMP WITH TIME ZONE := NOW();
    v_ledger_seq      BIGINT;
    v_event_hash      CHAR(64);
    v_genesis_hash    CONSTANT CHAR(64) := repeat('0', 64);
BEGIN
    INSERT INTO consent_ledger.ledger_chain_heads (
        principal_token, last_ledger_seq, last_chain_seq, head_event_hash
    ) VALUES (
        p_principal_token, 0, 0, v_genesis_hash
    )
    ON CONFLICT (principal_token) DO NOTHING;

    SELECT lch.last_chain_seq + 1,
           lch.head_event_hash
      INTO v_next_chain_seq, v_prev_hash
      FROM consent_ledger.ledger_chain_heads lch
     WHERE lch.principal_token = p_principal_token
     FOR UPDATE;

    -- Compute canonical SHA-256 chain hash over immutable event attributes + prev_event_hash
    v_event_hash := encode(
        pg_catalog.sha256(
            convert_to(
                v_event_id::TEXT || '|' ||
                v_next_chain_seq::TEXT || '|' ||
                p_principal_token || '|' ||
                p_fiduciary_id::TEXT || '|' ||
                COALESCE(p_purpose_id::TEXT, '') || '|' ||
                p_notice_sha256 || '|' ||
                p_event_type || '|' ||
                p_new_status || '|' ||
                to_char(v_occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || '|' ||
                v_prev_hash,
                'UTF8'
            )
        ),
        'hex'
    );

    INSERT INTO consent_ledger.consent_ledger_events (
        chain_seq, event_id, request_id, consent_id, artefact_id,
        principal_token, representative_ref_id, fiduciary_id, source_app_id, purpose_id,
        notice_sha256, lang_code, event_type, prev_status, new_status,
        actor_type, actor_token, event_metadata, prev_event_hash, event_hash, occurred_at
    ) VALUES (
        v_next_chain_seq, v_event_id, p_request_id, p_consent_id, p_artefact_id,
        p_principal_token, p_representative_ref_id, p_fiduciary_id, p_source_app_id, p_purpose_id,
        p_notice_sha256, p_lang_code, p_event_type, p_prev_status, p_new_status,
        p_actor_type, p_actor_token, COALESCE(p_event_metadata, '{}'::JSONB), v_prev_hash, v_event_hash, v_occurred_at
    )
    RETURNING consent_ledger_events.ledger_seq INTO v_ledger_seq;

    UPDATE consent_ledger.ledger_chain_heads
       SET last_ledger_seq = v_ledger_seq,
           last_chain_seq  = v_next_chain_seq,
           head_event_hash = v_event_hash,
           updated_at      = v_occurred_at
     WHERE principal_token = p_principal_token;

    event_id        := v_event_id;
    ledger_seq      := v_ledger_seq;
    chain_seq       := v_next_chain_seq;
    prev_event_hash := v_prev_hash;
    event_hash      := v_event_hash;
    occurred_at     := v_occurred_at;
    RETURN NEXT;
END;
$$;

-- Partition maintenance SECURITY DEFINER routines (owned by flyway_migrator, granted to partition_mgr)
CREATE OR REPLACE FUNCTION consent_ledger.fn_create_quarterly_ledger_partition(p_quarter_start DATE)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, consent_ledger
AS $$
DECLARE
    v_start DATE := date_trunc('quarter', p_quarter_start)::DATE;
    v_end   DATE := (v_start + INTERVAL '3 months')::DATE;
    v_name  TEXT := format('consent_ledger_events_%s_q%s', to_char(v_start, 'YYYY'), to_char(v_start, 'Q'));
BEGIN
    EXECUTE format(
        'CREATE TABLE IF NOT EXISTS consent_ledger.%I PARTITION OF consent_ledger.consent_ledger_events FOR VALUES FROM (%L) TO (%L)',
        v_name, v_start::TIMESTAMPTZ, v_end::TIMESTAMPTZ
    );
    RETURN 'consent_ledger.' || v_name;
END;
$$;

CREATE OR REPLACE FUNCTION security_audit.fn_create_monthly_audit_partition(p_month_start DATE)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, security_audit
AS $$
DECLARE
    v_start DATE := date_trunc('month', p_month_start)::DATE;
    v_end   DATE := (v_start + INTERVAL '1 month')::DATE;
    v_name  TEXT := format('security_audit_logs_%s', to_char(v_start, 'YYYY_MM'));
BEGIN
    EXECUTE format(
        'CREATE TABLE IF NOT EXISTS security_audit.%I PARTITION OF security_audit.security_audit_logs FOR VALUES FROM (%L) TO (%L)',
        v_name, v_start::TIMESTAMPTZ, v_end::TIMESTAMPTZ
    );
    RETURN 'security_audit.' || v_name;
END;
$$;

CREATE OR REPLACE FUNCTION security_audit.fn_drop_expired_audit_partition(p_month_start DATE)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, security_audit
AS $$
DECLARE
    v_start DATE := date_trunc('month', p_month_start)::DATE;
    v_end   DATE := (v_start + INTERVAL '1 month')::DATE;
    v_name  TEXT := format('security_audit_logs_%s', to_char(v_start, 'YYYY_MM'));
BEGIN
    IF v_end > (NOW() - INTERVAL '365 days') THEN
        RAISE EXCEPTION 'Cannot drop audit partition % prior to Rule 6(1)(e) 365-day retention floor.', v_name
            USING ERRCODE = '42501';
    END IF;

    EXECUTE format('DROP TABLE IF EXISTS security_audit.%I', v_name);

    INSERT INTO security_audit.erasure_execution_logs (
        target_schema, target_table, erasure_method, proof_hash
    ) VALUES (
        'security_audit', v_name, 'PARTITION_DROP',
        encode(pg_catalog.sha256(convert_to('DROP:' || v_name || ':' || NOW()::TEXT, 'UTF8')), 'hex')
    );

    RETURN 'DROPPED: security_audit.' || v_name;
END;
$$;

-- Lock down EXECUTE on SECURITY DEFINER functions from PUBLIC
REVOKE ALL ON FUNCTION identity_vault.fn_read_principal_profile(CHAR) FROM PUBLIC;
REVOKE ALL ON FUNCTION identity_vault.fn_lookup_principal_by_blind_index(VARCHAR, CHAR) FROM PUBLIC;
REVOKE ALL ON FUNCTION identity_vault.fn_create_principal_profile(CHAR, UUID, VARCHAR, BYTEA, BYTEA, BYTEA, CHAR, CHAR, VARCHAR, INTEGER, BOOLEAN) FROM PUBLIC;
REVOKE ALL ON FUNCTION identity_vault.fn_update_principal_pii(CHAR, VARCHAR, BYTEA, BYTEA, BYTEA, CHAR, CHAR, VARCHAR) FROM PUBLIC;
REVOKE ALL ON FUNCTION identity_vault.fn_register_guardian(CHAR, UUID, CHAR, VARCHAR, VARCHAR, BYTEA, BYTEA, CHAR, UUID, JSONB, TIMESTAMPTZ, BOOLEAN) FROM PUBLIC;
REVOKE ALL ON FUNCTION identity_vault.fn_touch_principal_activity(CHAR, VARCHAR) FROM PUBLIC;
REVOKE ALL ON FUNCTION identity_vault.fn_set_profile_legal_hold(CHAR, BOOLEAN, VARCHAR) FROM PUBLIC;
REVOKE ALL ON FUNCTION identity_vault.fn_advance_deletion_clocks(INTEGER, INTEGER) FROM PUBLIC;
REVOKE ALL ON FUNCTION identity_vault.fn_execute_profile_erasure(CHAR, UUID, UUID, CHAR) FROM PUBLIC;
REVOKE ALL ON FUNCTION consent_ledger.fn_append_ledger_event(UUID, UUID, UUID, CHAR, UUID, UUID, UUID, CHAR, VARCHAR, VARCHAR, VARCHAR, VARCHAR, VARCHAR, CHAR, JSONB, UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION consent_ledger.fn_create_quarterly_ledger_partition(DATE) FROM PUBLIC;
REVOKE ALL ON FUNCTION security_audit.fn_create_monthly_audit_partition(DATE) FROM PUBLIC;
REVOKE ALL ON FUNCTION security_audit.fn_drop_expired_audit_partition(DATE) FROM PUBLIC;


-- 10.4 Least-Privilege Role Grants (8 Segregated Roles)

-- Vault Reader (`vault_reader`): Zero direct table write/delete; reads strictly via audited RPCs
GRANT USAGE ON SCHEMA identity_vault TO vault_reader;
GRANT SELECT ON identity_vault.v_profile_tenure_status TO vault_reader;
GRANT SELECT ON identity_vault.principal_verifications, identity_vault.principal_guardians, identity_vault.principal_nominations, identity_vault.profile_lifecycle_events TO vault_reader;
GRANT EXECUTE ON FUNCTION identity_vault.fn_read_principal_profile(CHAR) TO vault_reader;
GRANT EXECUTE ON FUNCTION identity_vault.fn_lookup_principal_by_blind_index(VARCHAR, CHAR) TO vault_reader;

-- Vault Writer (`vault_writer`): Controlled onboarding/updates/guardians/legal-hold/erasure via RPCs only
GRANT USAGE ON SCHEMA identity_vault TO vault_writer;
GRANT SELECT ON identity_vault.v_profile_tenure_status TO vault_writer;
GRANT SELECT, INSERT, UPDATE ON identity_vault.principal_verifications, identity_vault.principal_guardians, identity_vault.principal_nominations TO vault_writer;
GRANT SELECT ON identity_vault.profile_lifecycle_events TO vault_writer;
GRANT EXECUTE ON FUNCTION identity_vault.fn_create_principal_profile(CHAR, UUID, VARCHAR, BYTEA, BYTEA, BYTEA, CHAR, CHAR, VARCHAR, INTEGER, BOOLEAN) TO vault_writer;
GRANT EXECUTE ON FUNCTION identity_vault.fn_update_principal_pii(CHAR, VARCHAR, BYTEA, BYTEA, BYTEA, CHAR, CHAR, VARCHAR) TO vault_writer;
GRANT EXECUTE ON FUNCTION identity_vault.fn_register_guardian(CHAR, UUID, CHAR, VARCHAR, VARCHAR, BYTEA, BYTEA, CHAR, UUID, JSONB, TIMESTAMPTZ, BOOLEAN) TO vault_writer;
GRANT EXECUTE ON FUNCTION identity_vault.fn_touch_principal_activity(CHAR, VARCHAR) TO vault_writer;
GRANT EXECUTE ON FUNCTION identity_vault.fn_set_profile_legal_hold(CHAR, BOOLEAN, VARCHAR) TO vault_writer;
GRANT EXECUTE ON FUNCTION identity_vault.fn_execute_profile_erasure(CHAR, UUID, UUID, CHAR) TO vault_writer;

-- Deletion Tenure Sweeper (`retention_sweeper`): ZERO access to raw PII ciphertext or blind indexes
GRANT USAGE ON SCHEMA identity_vault TO retention_sweeper;
GRANT SELECT ON identity_vault.v_profile_tenure_status, identity_vault.profile_lifecycle_events TO retention_sweeper;
GRANT EXECUTE ON FUNCTION identity_vault.fn_advance_deletion_clocks(INTEGER, INTEGER) TO retention_sweeper;
GRANT EXECUTE ON FUNCTION identity_vault.fn_execute_profile_erasure(CHAR, UUID, UUID, CHAR) TO retention_sweeper;

-- Zone 3 Core Engine (`ledger_writer`): Zero raw PII table grants; interacts via non-PII view & clock touch RPC
GRANT USAGE ON SCHEMA identity_vault, fiduciary_registry, notice_repo, consent_ledger, integration_outbox, rights_grievance, security_audit TO ledger_writer;
GRANT SELECT ON identity_vault.v_profile_tenure_status TO ledger_writer;
GRANT EXECUTE ON FUNCTION identity_vault.fn_touch_principal_activity(CHAR, VARCHAR) TO ledger_writer;
GRANT EXECUTE ON FUNCTION consent_ledger.fn_append_ledger_event(UUID, UUID, UUID, CHAR, UUID, UUID, UUID, CHAR, VARCHAR, VARCHAR, VARCHAR, VARCHAR, VARCHAR, CHAR, JSONB, UUID) TO ledger_writer;

-- Strict INSERT/SELECT ONLY on immutable evidentiary tables
GRANT SELECT, INSERT ON consent_ledger.consent_ledger_events TO ledger_writer;
GRANT SELECT, INSERT, UPDATE ON consent_ledger.ledger_chain_heads TO ledger_writer;
GRANT SELECT, INSERT ON consent_ledger.consent_artefacts TO ledger_writer;
GRANT SELECT, INSERT ON consent_ledger.data_sharing_events TO ledger_writer;
GRANT SELECT, INSERT ON notice_repo.consent_notice_localizations TO ledger_writer;
GRANT SELECT, INSERT ON rights_grievance.grievance_audit_trail TO ledger_writer;
GRANT SELECT, INSERT ON security_audit.security_audit_logs TO ledger_writer;
GRANT SELECT, INSERT ON security_audit.erasure_execution_logs TO ledger_writer;
GRANT SELECT, INSERT ON security_audit.audit_evidence_exports TO ledger_writer;
GRANT SELECT ON consent_ledger.ledger_checkpoints, consent_ledger.ledger_verification_runs TO ledger_writer;
GRANT SELECT ON security_audit.cm_signing_keys, security_audit.v_active_jwks_keys, security_audit.v_retired_keys_7yr, security_audit.internal_operators, security_audit.retention_policies TO ledger_writer;

-- Operational state transitions (INSERT/SELECT/UPDATE without DELETE)
GRANT SELECT, INSERT, UPDATE ON
    fiduciary_registry.data_fiduciaries,
    fiduciary_registry.fiduciary_credentials,
    fiduciary_registry.fiduciary_endpoints,
    fiduciary_registry.fiduciary_applications,
    fiduciary_registry.fiduciary_processors,
    fiduciary_registry.personal_data_categories,
    fiduciary_registry.processing_purposes,
    notice_repo.consent_notices,
    notice_repo.consent_notice_versions,
    notice_repo.notice_version_purposes,
    notice_repo.notice_purpose_data_categories,
    consent_ledger.consent_requests,
    consent_ledger.consent_request_purposes,
    consent_ledger.consent_grants,
    consent_ledger.consent_withdrawals,
    rights_grievance.grievances,
    rights_grievance.principal_rights_requests,
    security_audit.breach_incidents,
    security_audit.cm_transparency_disclosures
    TO ledger_writer;

GRANT SELECT, INSERT ON integration_outbox.outbox_events TO ledger_writer;
GRANT SELECT, INSERT, UPDATE, DELETE ON integration_outbox.api_idempotency_keys, integration_outbox.jws_replay_cache TO ledger_writer;
GRANT SELECT, INSERT ON integration_outbox.notification_dispatches TO ledger_writer;

-- Zone 4 Outbox, Verifier & Checkpoint Worker (`outbox_worker`)
GRANT USAGE ON SCHEMA integration_outbox, consent_ledger, fiduciary_registry, security_audit TO outbox_worker;
GRANT SELECT, UPDATE ON integration_outbox.outbox_events TO outbox_worker;
GRANT SELECT, INSERT, UPDATE ON integration_outbox.webhook_deliveries TO outbox_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON integration_outbox.jws_replay_cache TO outbox_worker;
GRANT SELECT, INSERT, UPDATE ON integration_outbox.notification_dispatches TO outbox_worker;
GRANT SELECT ON fiduciary_registry.fiduciary_endpoints, fiduciary_registry.fiduciary_applications, fiduciary_registry.fiduciary_processors, fiduciary_registry.data_fiduciaries TO outbox_worker;
GRANT SELECT ON consent_ledger.consent_ledger_events, consent_ledger.ledger_chain_heads, security_audit.cm_signing_keys TO outbox_worker;
GRANT SELECT, INSERT ON consent_ledger.ledger_checkpoints, consent_ledger.ledger_verification_runs TO outbox_worker;
GRANT SELECT, INSERT ON security_audit.audit_evidence_exports TO outbox_worker;
GRANT SELECT ON consent_ledger.consent_withdrawals TO outbox_worker;
GRANT UPDATE (cessation_ack_status, ack_received_at, ack_jws_signature, ack_payload_sha256, processor_cessation_confirmed, processors_notified_count, dlq_escalated_at, reconciled_at, updated_at)
    ON consent_ledger.consent_withdrawals TO outbox_worker;
GRANT INSERT ON security_audit.security_audit_logs TO outbox_worker;

-- Partition Maintenance (`partition_mgr`) & Read-Only Auditor (`readonly_auditor`)
GRANT USAGE ON SCHEMA consent_ledger, security_audit, integration_outbox, partman TO partition_mgr;
GRANT SELECT ON security_audit.retention_policies TO partition_mgr;
GRANT EXECUTE ON FUNCTION consent_ledger.fn_create_quarterly_ledger_partition(DATE) TO partition_mgr;
GRANT EXECUTE ON FUNCTION security_audit.fn_create_monthly_audit_partition(DATE) TO partition_mgr;
GRANT EXECUTE ON FUNCTION security_audit.fn_drop_expired_audit_partition(DATE) TO partition_mgr;

GRANT USAGE ON SCHEMA identity_vault, fiduciary_registry, notice_repo, consent_ledger, integration_outbox, rights_grievance, security_audit TO readonly_auditor;
GRANT SELECT ON identity_vault.v_profile_tenure_status, identity_vault.profile_lifecycle_events TO readonly_auditor;
GRANT SELECT ON ALL TABLES IN SCHEMA fiduciary_registry, notice_repo, consent_ledger, integration_outbox, rights_grievance, security_audit TO readonly_auditor;
-- Note: readonly_auditor is deliberately excluded from identity_vault raw encrypted PII tables
-- (data_principals, principal_verifications, principal_guardians, principal_nominations).


-- ============================================================================
-- SECTION 11: ILLUSTRATIVE DUMMY DATA INSERTS (NON-PII SYNTHETIC EXAMPLES)
-- ============================================================================

SELECT set_config('app.actor_scope', 'VAULT_SYSTEM', FALSE),
       set_config('app.actor_id', 'flyway_migrator', FALSE),
       set_config('app.correlation_id', 'seed-v2-baseline-0001', FALSE);

INSERT INTO security_audit.cm_signing_keys (
    kid, hsm_provider, hsm_key_ref, algorithm, key_use, public_key_jwk, key_status, activated_at, retain_until
) VALUES
(
    'cm-es256-2026-12',
    'AWS_KMS',
    'arn:aws:kms:ap-south-1:111122223333:key/mrk-8f3c9b2e4a104f6b8c1d2e3f4a5b6c7d',
    'ES256',
    'sig',
    '{"kty":"EC","crv":"P-256","kid":"cm-es256-2026-12","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}'::JSONB,
    'ACTIVE',
    '2026-12-01T00:00:00Z',
    '2033-12-01T00:00:00Z'
),
(
    'cm-mldsa65-2026-12',
    'HASHICORP_VAULT',
    'vault:transit/keys/cm-mldsa65-2026-12',
    'ML-DSA-65',
    'sig',
    '{"kty":"AKP","alg":"ML-DSA-65","kid":"cm-mldsa65-2026-12","pub":"SAMPLE_PQC_PUBLIC_KEY_B64U"}'::JSONB,
    'ACTIVE',
    '2026-12-01T00:00:00Z',
    '2033-12-01T00:00:00Z'
);

INSERT INTO security_audit.internal_operators (
    operator_id, keycloak_subject_id, operator_code, display_name, official_email, role_code
) VALUES (
    '0193b100-0001-7000-8000-000000000001',
    'a2c4e680-1111-4222-8333-444455556666',
    'OP-DPO-001',
    'Priya Nair (DPO)',
    'dpo@consenttrust-example.in',
    'DPO'
);

-- Principal 1 (Direct 18+ Principal) + Principal 2 (18+ Guardian-managed Adult PwD Principal without standalone Keycloak ID)
INSERT INTO identity_vault.data_principals (
    principal_id, principal_token, keycloak_subject_id, dek_key_ref,
    encrypted_full_name, encrypted_email, encrypted_phone,
    email_blind_index, phone_blind_index, preferred_lang_code, account_status,
    retention_tenure_days, last_activity_at, deletion_clock_status, deletion_scheduled_at
) VALUES
(
    '0193b200-0001-7000-8000-000000000001',
    '8f4e2a1c9b7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f',
    'b3d5f791-2222-4333-8444-555566667777',
    'kms-vault-dek-0001',
    decode('deadbeef0102030405060708', 'hex'),
    decode('cafebabe1112131415161718', 'hex'),
    decode('f00dbabe2122232425262728', 'hex'),
    '1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b',
    '9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e',
    'en-IN',
    'ACTIVE',
    365,
    '2026-12-10T11:24:35Z',
    'RUNNING',
    '2027-12-10T11:24:35Z'
),
(
    '0193b200-0002-7000-8000-000000000002',
    '7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b',
    NULL,
    'kms-vault-dek-0002',
    decode('deadbeef9902030405060708', 'hex'),
    NULL,
    NULL,
    NULL,
    NULL,
    'hi-IN',
    'ACTIVE',
    365,
    '2026-12-10T11:24:35Z',
    'RUNNING',
    '2027-12-10T11:24:35Z'
);

INSERT INTO identity_vault.principal_verifications (
    verification_id, principal_id, verification_purpose, provider_code, assurance_level, assurance_token_hash
) VALUES
(
    '0193b210-0001-7000-8000-000000000001',
    '0193b200-0001-7000-8000-000000000001',
    'ADULT_AGE_CHECK',
    'DIGILOCKER',
    'LOA3_EKYC',
    '1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c'
),
(
    '0193b210-0002-7000-8000-000000000002',
    '0193b200-0002-7000-8000-000000000002',
    'GUARDIANSHIP_AUTHORITY',
    'STATUTORY_GUARDIAN_CERT',
    'LOA3_EKYC',
    '4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d'
);

INSERT INTO identity_vault.principal_guardians (
    guardian_id, principal_id, guardian_principal_id, guardian_actor_token, relationship_type,
    guardian_adult_confirmed, dek_key_ref, encrypted_guardian_name, encrypted_guardian_contact,
    authority_proof_hash, verification_id, delegated_rights_scope, guardian_status, verified_at
) VALUES (
    '0193b220-0001-7000-8000-000000000001',
    '0193b200-0002-7000-8000-000000000002',
    '0193b200-0001-7000-8000-000000000001',
    '8f4e2a1c9b7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f',
    'LAWFUL_GUARDIAN_PWD',
    TRUE,
    'kms-vault-dek-0002',
    decode('cafebabe9912131415161718', 'hex'),
    decode('f00dbabe9922232425262728', 'hex'),
    '4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d',
    '0193b210-0002-7000-8000-000000000002',
    '{"grant":true,"withdraw":true,"review":true,"grievance":true,"export":true,"erasure":false}'::JSONB,
    'ACTIVE',
    '2026-12-10T11:25:00Z'
);

SELECT set_config('app.actor_scope', 'CM_ENGINE', FALSE);

INSERT INTO fiduciary_registry.data_fiduciaries (
    fiduciary_id, fiduciary_code, legal_name, registration_number, is_significant_df,
    dpo_contact_name, dpo_contact_email, grievance_portal_url, conflict_check_status,
    onboarding_status, approved_by_operator_id, onboarded_at
) VALUES (
    '0193b300-0001-7000-8000-000000000001',
    'FD-2026-000123',
    'FinServe Solutions Pvt. Ltd. (Sample)',
    'U65999MH2020PTC000001',
    TRUE,
    'Rohan Kulkarni',
    'privacy@finserve-example.in',
    'https://finserve-example.in/privacy/grievance',
    'CLEARED',
    'ACTIVE',
    '0193b100-0001-7000-8000-000000000001',
    '2026-12-01T09:00:00Z'
);

INSERT INTO fiduciary_registry.fiduciary_applications (
    app_id, fiduciary_id, app_code, app_name, app_category, app_direction, environment_tier
) VALUES
(
    '0193b303-0001-7000-8000-000000000001',
    '0193b300-0001-7000-8000-000000000001',
    'APP-HIRE-01',
    'Scaloz HIRE (ATS Recruitment)',
    'ATS_RECRUITMENT',
    'BIDIRECTIONAL',
    'PROD'
),
(
    '0193b303-0002-7000-8000-000000000002',
    '0193b300-0001-7000-8000-000000000001',
    'APP-INTELLIHIRE-01',
    'Scaloz IntelliHire (AI Interview)',
    'AI_INTERVIEW',
    'BIDIRECTIONAL',
    'PROD'
),
(
    '0193b303-0003-7000-8000-000000000003',
    '0193b300-0001-7000-8000-000000000001',
    'APP-CRM-01',
    'Scaloz CRM (Lead & Client Portal)',
    'CRM_SALES',
    'BIDIRECTIONAL',
    'PROD'
);

INSERT INTO fiduciary_registry.fiduciary_processors (
    processor_id, fiduciary_id, processor_code, legal_name, dpa_reference_code,
    processing_scope_summary, cessation_sla_hours
) VALUES (
    '0193b305-0001-7000-8000-000000000001',
    '0193b300-0001-7000-8000-000000000001',
    'PROC-FIN-KYC-01',
    'VerifyIndia Processor Pvt. Ltd. (Sample)',
    'DPA-FIN-2026-01',
    'KYC document OCR and credit scoring computation on behalf of FinServe.',
    24
);

INSERT INTO fiduciary_registry.personal_data_categories (
    category_id, category_code, display_name, sensitivity_tier, description
) VALUES (
    '0193b310-0001-7000-8000-000000000001',
    'INCOME_PROOF',
    'Income & Salary Verification',
    'FINANCIAL',
    'Salary range, bank statement summaries, and credit eligibility attributes (metadata descriptor only).'
);

INSERT INTO fiduciary_registry.processing_purposes (
    purpose_id, fiduciary_id, purpose_code, purpose_title, plain_description, lawful_basis, default_validity_days
) VALUES (
    '0193b320-0001-7000-8000-000000000001',
    '0193b300-0001-7000-8000-000000000001',
    'PUR-42',
    'Credit Eligibility Decisioning',
    'Assess creditworthiness and calculate personal loan eligibility.',
    'CONSENT',
    365
);

INSERT INTO notice_repo.consent_notices (
    notice_id, fiduciary_id, app_id, notice_code, service_name
) VALUES (
    '0193b400-0001-7000-8000-000000000001',
    '0193b300-0001-7000-8000-000000000001',
    '0193b303-0001-7000-8000-000000000001',
    'NTC-2026-001',
    'Scaloz HIRE Candidate Onboarding & Verification'
);

INSERT INTO notice_repo.consent_notice_versions (
    notice_version_id, notice_id, version_label, version_status, dpo_contact_snapshot,
    rights_exercise_url, dpbi_complaint_url, withdrawal_ease_note, effective_from, published_at
) VALUES (
    '0193b410-0001-7000-8000-000000000001',
    '0193b400-0001-7000-8000-000000000001',
    'v2.1',
    'PUBLISHED',
    '{"name":"Rohan Kulkarni","email":"privacy@finserve-example.in"}'::JSONB,
    'https://finserve-example.in/privacy/rights',
    'https://dpbi.gov.in/complaint',
    'You may withdraw consent anytime in one click via the Consent Manager portal.',
    '2026-12-01T10:00:00Z',
    '2026-12-01T10:00:00Z'
);

INSERT INTO notice_repo.consent_notice_localizations (
    localization_id, notice_version_id, lang_code, is_rtl, localized_title,
    localized_body, itemized_summary_json, notice_sha256
) VALUES (
    '0193b420-0001-7000-8000-000000000001',
    '0193b410-0001-7000-8000-000000000001',
    'en-IN',
    FALSE,
    'Digital Lending Privacy Notice (v2.1)',
    'We request your consent to evaluate credit eligibility using the itemized categories below.',
    '[{"purpose":"PUR-42","categories":["INCOME_PROOF"],"retention":"365 days"}]'::JSONB,
    '3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c'
);

INSERT INTO consent_ledger.consent_requests (
    request_id, idempotency_key, principal_token, requested_by_actor_type, acting_actor_token,
    fiduciary_id, source_app_id, notice_version_id, localization_id, notice_sha256, collection_channel,
    request_status, presented_at, decided_at, expires_at
) VALUES (
    '0193b500-0001-7000-8000-000000000001',
    'idem-req-20261210-0001',
    '8f4e2a1c9b7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f',
    'DATA_PRINCIPAL',
    '8f4e2a1c9b7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f',
    '0193b300-0001-7000-8000-000000000001',
    '0193b303-0001-7000-8000-000000000001',
    '0193b410-0001-7000-8000-000000000001',
    '0193b420-0001-7000-8000-000000000001',
    '3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c',
    'WEB_PORTAL',
    'APPROVED',
    '2026-12-10T11:24:10Z',
    '2026-12-10T11:24:35Z',
    '2026-12-10T11:54:10Z'
);

INSERT INTO consent_ledger.consent_grants (
    consent_id, request_id, principal_token, granted_by_actor_type, acting_actor_token,
    fiduciary_id, source_app_id, purpose_id, notice_version_id, localization_id, notice_sha256,
    source_channel, current_status, affirmative_action, granted_at, valid_from, valid_until
) VALUES (
    '0193b510-0001-7000-8000-000000000001',
    '0193b500-0001-7000-8000-000000000001',
    '8f4e2a1c9b7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f',
    'DATA_PRINCIPAL',
    '8f4e2a1c9b7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f',
    '0193b300-0001-7000-8000-000000000001',
    '0193b303-0001-7000-8000-000000000001',
    '0193b320-0001-7000-8000-000000000001',
    '0193b410-0001-7000-8000-000000000001',
    '0193b420-0001-7000-8000-000000000001',
    '3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c',
    'WEB_PORTAL',
    'ACTIVE',
    TRUE,
    '2026-12-10T11:24:35Z',
    '2026-12-10T11:24:35Z',
    '2027-12-10T11:24:35Z'
);

INSERT INTO consent_ledger.consent_artefacts (
    artefact_id, consent_id, request_id, principal_token, acting_actor_type, acting_actor_token,
    fiduciary_id, source_app_id, artefact_type, schema_version, signing_kid, payload_jsonb, jws_compact, payload_sha256, issued_at, expires_at
) VALUES (
    '0193b520-0001-7000-8000-000000000001',
    '0193b510-0001-7000-8000-000000000001',
    '0193b500-0001-7000-8000-000000000001',
    '8f4e2a1c9b7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f',
    'DATA_PRINCIPAL',
    '8f4e2a1c9b7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f',
    '0193b300-0001-7000-8000-000000000001',
    '0193b303-0001-7000-8000-000000000001',
    'GRANT',
    'DPDP-CM-V2.0',
    'cm-es256-2026-12',
    '{"consentId":"0193b510-0001-7000-8000-000000000001","purpose":"PUR-42","noticeSha256":"3b4c5d6e..."}'::JSONB,
    'eyJhbGciOiJFUzI1NiIsImtpZCI6ImNtLWVzMjU2LTIwMjYtMTIifQ.eyJjb25zZW50SWQiOiIwMTkzYjUxMCJ9.MEUCIGSampleSignatureBytesOnly',
    '7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d',
    '2026-12-10T11:24:35Z',
    '2027-12-10T11:24:35Z'
);

SELECT * FROM consent_ledger.fn_append_ledger_event(
    '0193b500-0001-7000-8000-000000000001'::UUID,
    '0193b510-0001-7000-8000-000000000001'::UUID,
    '0193b520-0001-7000-8000-000000000001'::UUID,
    '8f4e2a1c9b7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f',
    NULL::UUID,
    '0193b300-0001-7000-8000-000000000001'::UUID,
    '0193b320-0001-7000-8000-000000000001'::UUID,
    '3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c',
    'en-IN',
    'CONSENT_GRANTED',
    'PRESENTED',
    'ACTIVE',
    'DATA_PRINCIPAL',
    '8f4e2a1c9b7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f',
    '{"channel":"WEB_PORTAL","affirmativeAction":true,"sourceApp":"APP-HIRE-01"}'::JSONB,
    '0193b303-0001-7000-8000-000000000001'::UUID
);

INSERT INTO integration_outbox.outbox_events (
    outbox_id, aggregate_type, aggregate_id, fiduciary_id, source_app_id, target_app_id, message_group_id,
    event_type, payload_jsonb, publish_status, broker_provider
) VALUES (
    '0193b600-0001-7000-8000-000000000001',
    'CONSENT_GRANT',
    '0193b510-0001-7000-8000-000000000001',
    '0193b300-0001-7000-8000-000000000001',
    '0193b303-0001-7000-8000-000000000001',
    '0193b303-0002-7000-8000-000000000002',
    'consent-0193b510-0001-7000-8000-000000000001',
    'consent.granted.v1',
    '{"consentId":"0193b510-0001-7000-8000-000000000001","artefactId":"0193b520-0001-7000-8000-000000000001","status":"ACTIVE"}'::JSONB,
    'PENDING',
    'AWS_SQS_FIFO'
);

INSERT INTO security_audit.retention_policies (
    policy_id, policy_code, target_schema, target_table, regulatory_authority,
    retention_days, archive_mode, erasure_action
) VALUES
(
    '0193b900-0001-7000-8000-000000000001',
    'RET-CERTIN-180D',
    'security_audit',
    'security_audit_logs',
    'CERT-In Directions (28 Apr 2022) — Hot Tier',
    180,
    'HOT_DB',
    'DROP_PARTITION'
),
(
    '0193b900-0002-7000-8000-000000000001',
    'RET-DPDP-RULE6-1YR',
    'security_audit',
    'security_audit_logs',
    'DPDP Rules 2025 Rule 6(1)(e) — Security Logs',
    365,
    'WORM_OBJECT_LOCK',
    'DROP_PARTITION'
),
(
    '0193b900-0003-7000-8000-000000000001',
    'RET-DPDP-PARTB3-7YR',
    'consent_ledger',
    'consent_ledger_events',
    'DPDP Rules 2025 First Schedule Part B.3 — Consent Ledger',
    2555,
    'WORM_OBJECT_LOCK',
    'RETAIN_IMMUTABLE'
),
(
    '0193b900-0004-7000-8000-000000000001',
    'RET-DPDP-RULE8-VAULT-365D',
    'identity_vault',
    'data_principals',
    'DPDP Rules 2025 Rule 8 & Sec 8(7) — Vault Inactivity Tenure + 48h Notice',
    365,
    'PURGE_ON_EXPIRY',
    'CRYPTO_SHRED'
),
(
    '0193b900-0005-7000-8000-000000000001',
    'RET-JWS-REPLAY-TTL',
    'integration_outbox',
    'jws_replay_cache',
    'Tech Stack Rev 2 — JWS Webhook & JWT Replay Protection (iat ~5m)',
    1,
    'PURGE_ON_EXPIRY',
    'TTL_PURGE'
);

RESET app.actor_scope;
RESET app.actor_id;
RESET app.correlation_id;