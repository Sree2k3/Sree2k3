-- ============================================================================
-- DPDP CONSENT MANAGER V2 — POPSQL / SANDBOX SINGLE-SCHEMA PREVIEW DDL
-- ============================================================================
-- Purpose : Safe single-schema (public) copy of the 43 tables, 566 columns,
--           82 FKs, 52 indexes & 3 views from dpdp_consent_manager_v2_ddl.sql
--           for restricted PopSQL / shared databases (e.g., "world") where
--           CREATE SCHEMA, CREATE EXTENSION, CREATE ROLE, and RLS are blocked.
-- Note    : Production deployments MUST use dpdp_consent_manager_v2_ddl.sql on PG 18.
-- ============================================================================

DO $$
BEGIN
    IF to_regproc('pg_catalog.uuidv7') IS NULL AND to_regproc('public.uuidv7') IS NULL THEN
        CREATE FUNCTION public.uuidv7() RETURNS UUID
        LANGUAGE sql VOLATILE AS 'SELECT gen_random_uuid()';
    END IF;
END
$$;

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
CREATE OR REPLACE FUNCTION prevent_row_mutation()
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
CREATE OR REPLACE FUNCTION touch_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := NOW();
    RETURN NEW;
END;
$$;

-- Trigger: Protect published consent notice versions from silent content modification
CREATE OR REPLACE FUNCTION enforce_published_notice_immutability()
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
CREATE OR REPLACE FUNCTION enforce_child_notice_immutability()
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
          FROM notice_version_purposes nvp
         WHERE nvp.notice_version_purpose_id = COALESCE(OLD.notice_version_purpose_id, NEW.notice_version_purpose_id);
    END IF;

    SELECT cnv.version_status
      INTO v_parent_status
      FROM consent_notice_versions cnv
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
CREATE OR REPLACE FUNCTION enforce_request_purpose_immutability()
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
CREATE OR REPLACE FUNCTION enforce_consent_grant_invariants()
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
CREATE OR REPLACE FUNCTION enforce_data_principal_invariants()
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
CREATE OR REPLACE FUNCTION log_data_principal_lifecycle()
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
        INSERT INTO profile_lifecycle_events (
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
        INSERT INTO profile_lifecycle_events (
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
CREATE TABLE cm_signing_keys (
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

CREATE OR REPLACE VIEW v_active_jwks_keys
WITH (security_invoker = true) AS
SELECT kid, algorithm, key_use, public_key_jwk, key_status, activated_at
  FROM cm_signing_keys
 WHERE key_status IN ('ACTIVE', 'ROTATING');

CREATE OR REPLACE VIEW v_retired_keys_7yr
WITH (security_invoker = true) AS
SELECT kid, algorithm, key_use, public_key_jwk, key_status, activated_at, retired_at, retain_until
  FROM cm_signing_keys
 WHERE key_status IN ('RETIRED', 'COMPROMISED')
   AND retain_until >= NOW();

-- 1.2 [V2-Essential] Internal Consent Manager operators (linked to Keycloak 26+ subject UUID)
CREATE TABLE internal_operators (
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
    BEFORE UPDATE ON internal_operators
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- 1.3 [V2-Recommended] Retention policy registry (180d CERT-In, 1yr Rule 6, 365d Vault, 7yr Ledger)
CREATE TABLE retention_policies (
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
    BEFORE UPDATE ON retention_policies
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();


-- ============================================================================
-- SECTION 2: IDENTITY_VAULT SCHEMA (ISOLATED MUTABLE PII — GUARDIANS & NOMINEES)
-- ============================================================================

-- 2.1 [V2-Essential] Data Principal PII vault decoupled from 7-yr ledger via principal_token
-- Note: keycloak_subject_id is nullable to support Guardian-managed Principals without direct logins.
CREATE TABLE data_principals (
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
    BEFORE UPDATE OR DELETE ON data_principals
    FOR EACH ROW EXECUTE FUNCTION enforce_data_principal_invariants();

CREATE TRIGGER trg_data_principals_lifecycle_audit
    AFTER INSERT OR UPDATE ON data_principals
    FOR EACH ROW EXECUTE FUNCTION log_data_principal_lifecycle();

-- 2.2 [V2-Essential] Verifiable 18+ eligibility, identity, Guardian & Nominee assurances (Pluggable SPI)
-- Note: Below-18 child screening/onboarding is excluded; every Principal, Guardian & Nominee is 18+.
CREATE TABLE principal_verifications (
    verification_id           UUID PRIMARY KEY DEFAULT uuidv7(),
    principal_id              UUID NOT NULL REFERENCES data_principals(principal_id) ON DELETE RESTRICT,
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
CREATE TABLE principal_guardians (
    guardian_id                UUID PRIMARY KEY DEFAULT uuidv7(),
    principal_id               UUID NOT NULL REFERENCES data_principals(principal_id) ON DELETE RESTRICT,
    guardian_principal_id      UUID REFERENCES data_principals(principal_id) ON DELETE SET NULL,
    guardian_actor_token       CHAR(64) NOT NULL,
    relationship_type          VARCHAR(32) NOT NULL,
    guardian_adult_confirmed   BOOLEAN NOT NULL DEFAULT TRUE,
    dek_key_ref                VARCHAR(128),
    encrypted_guardian_name    BYTEA,
    encrypted_guardian_contact BYTEA,
    authority_proof_hash       CHAR(64) NOT NULL,
    verification_id            UUID REFERENCES principal_verifications(verification_id) ON DELETE RESTRICT,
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
    BEFORE UPDATE ON principal_guardians
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- 2.4 [V2-Essential] Right to Nominate for death or incapacity (DPDPA Section 14)
-- Fixed in V2: encrypted_nominee_name/contact nullable on ERASED for clean Sec 12 crypto-shredding.
CREATE TABLE principal_nominations (
    nomination_id              UUID PRIMARY KEY DEFAULT uuidv7(),
    principal_id               UUID NOT NULL REFERENCES data_principals(principal_id) ON DELETE RESTRICT,
    nominee_principal_id       UUID REFERENCES data_principals(principal_id) ON DELETE SET NULL,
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
    activation_verification_id UUID REFERENCES principal_verifications(verification_id) ON DELETE SET NULL,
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
    BEFORE UPDATE ON principal_nominations
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- 2.5 [V2-Essential] Append-only audit log of Data Principal deletion clock, status & Vault access events
CREATE TABLE profile_lifecycle_events (
    lifecycle_event_id    UUID PRIMARY KEY DEFAULT uuidv7(),
    principal_id          UUID NOT NULL REFERENCES data_principals(principal_id) ON DELETE RESTRICT,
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
    BEFORE UPDATE OR DELETE ON profile_lifecycle_events
    FOR EACH ROW EXECUTE FUNCTION prevent_row_mutation();

-- Non-PII operational view for deletion tenure countdown monitoring (zero ciphertext or blind indexes)
CREATE OR REPLACE VIEW v_profile_tenure_status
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
FROM data_principals;


-- ============================================================================
-- SECTION 3: FIDUCIARY_REGISTRY SCHEMA (ONBOARDED FIDUCIARIES, PROCESSORS & PURPOSES)
-- ============================================================================

-- 3.1 [V2-Essential] Registered / Onboarded Data Fiduciaries
CREATE TABLE data_fiduciaries (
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
    approved_by_operator_id UUID REFERENCES internal_operators(operator_id) ON DELETE SET NULL,
    onboarded_at            TIMESTAMP WITH TIME ZONE,
    created_at              TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_df_conflict CHECK (conflict_check_status IN ('PENDING', 'CLEARED', 'FLAGGED_BLOCKED')),
    CONSTRAINT chk_df_status CHECK (onboarding_status IN ('PENDING_REVIEW', 'ACTIVE', 'SUSPENDED', 'OFFBOARDED'))
);

CREATE TRIGGER trg_data_fiduciaries_updated
    BEFORE UPDATE ON data_fiduciaries
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- 3.2 [V2-Essential] Per-Fiduciary mTLS / OAuth2 private_key_jwt credentials
CREATE TABLE fiduciary_credentials (
    credential_id         UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_id          UUID NOT NULL REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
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
CREATE TABLE fiduciary_endpoints (
    endpoint_id            UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_id           UUID NOT NULL REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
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
    BEFORE UPDATE ON fiduciary_endpoints
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- 3.4 [V2-Essential] Connected Client Applications per Data Fiduciary (Multi-Application Lineage)
-- Identifies which specific application in the series (e.g., HIRE, IntelliHire, CRM, Web, LOS)
-- originated a notice, consent request, sharing instruction, webhook, or grievance.
CREATE TABLE fiduciary_applications (
    app_id              UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_id        UUID NOT NULL REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    credential_id       UUID REFERENCES fiduciary_credentials(credential_id) ON DELETE SET NULL,
    default_endpoint_id UUID REFERENCES fiduciary_endpoints(endpoint_id) ON DELETE SET NULL,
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
    BEFORE UPDATE ON fiduciary_applications
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- 3.5 [V2-Recommended] Fiduciary-declared Downstream Data Processors (Sec 6(6) cessation inventory)
-- Note: CM does not subcontract (Part B.6); tracks Fiduciary's own declared processors for cessation audit.
CREATE TABLE fiduciary_processors (
    processor_id            UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_id            UUID NOT NULL REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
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
    BEFORE UPDATE ON fiduciary_processors
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- 3.6 [V2-Essential] Personal data category taxonomy (metadata only — ZERO actual PII values)
CREATE TABLE personal_data_categories (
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
CREATE TABLE processing_purposes (
    purpose_id            UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_id          UUID NOT NULL REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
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
    BEFORE UPDATE ON processing_purposes
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();


-- ============================================================================
-- SECTION 4: NOTICE_REPO SCHEMA (VERSIONED 22-LANGUAGE NOTICES — SEC 5 & RULE 3)
-- ============================================================================

-- 4.1 [V2-Essential] Logical consent notice family per Data Fiduciary (optionally scoped to an Application)
CREATE TABLE consent_notices (
    notice_id    UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_id UUID NOT NULL REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    app_id       UUID REFERENCES fiduciary_applications(app_id) ON DELETE RESTRICT,
    notice_code  VARCHAR(64) NOT NULL,
    service_name VARCHAR(200) NOT NULL,
    created_at   TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_fiduciary_notice_code UNIQUE (fiduciary_id, notice_code)
);

-- 4.2 [V2-Essential] Immutable published versions of a consent notice
CREATE TABLE consent_notice_versions (
    notice_version_id    UUID PRIMARY KEY DEFAULT uuidv7(),
    notice_id            UUID NOT NULL REFERENCES consent_notices(notice_id) ON DELETE RESTRICT,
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
    BEFORE UPDATE OR DELETE ON consent_notice_versions
    FOR EACH ROW EXECUTE FUNCTION enforce_published_notice_immutability();

-- 4.3 [V2-Essential] Multilingual localized notice snapshots (English + 22 Eighth Schedule languages)
CREATE TABLE consent_notice_localizations (
    localization_id       UUID PRIMARY KEY DEFAULT uuidv7(),
    notice_version_id     UUID NOT NULL REFERENCES consent_notice_versions(notice_version_id) ON DELETE RESTRICT,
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
    BEFORE UPDATE OR DELETE ON consent_notice_localizations
    FOR EACH ROW EXECUTE FUNCTION prevent_row_mutation();

-- 4.4 [V2-Essential] Purposes bound into a specific notice version
CREATE TABLE notice_version_purposes (
    notice_version_purpose_id UUID PRIMARY KEY DEFAULT uuidv7(),
    notice_version_id         UUID NOT NULL REFERENCES consent_notice_versions(notice_version_id) ON DELETE RESTRICT,
    purpose_id                UUID NOT NULL REFERENCES processing_purposes(purpose_id) ON DELETE RESTRICT,
    is_service_essential      BOOLEAN NOT NULL DEFAULT FALSE,
    retention_period_summary  VARCHAR(200) NOT NULL,
    goods_services_enabled    VARCHAR(250) NOT NULL,
    CONSTRAINT uq_nvp_version_purpose UNIQUE (notice_version_id, purpose_id)
);

CREATE TRIGGER trg_notice_version_purposes_immutable
    BEFORE UPDATE OR DELETE ON notice_version_purposes
    FOR EACH ROW EXECUTE FUNCTION enforce_child_notice_immutability();

-- 4.5 [V2-Essential] Itemized personal data categories bound to each notice purpose (Sec 5(1)(i) & Sec 6(1))
CREATE TABLE notice_purpose_data_categories (
    notice_purpose_cat_id     UUID PRIMARY KEY DEFAULT uuidv7(),
    notice_version_purpose_id UUID NOT NULL REFERENCES notice_version_purposes(notice_version_purpose_id) ON DELETE RESTRICT,
    category_id               UUID NOT NULL REFERENCES personal_data_categories(category_id) ON DELETE RESTRICT,
    itemized_field_labels     TEXT[] NOT NULL,
    is_strictly_necessary     BOOLEAN NOT NULL DEFAULT TRUE,
    CONSTRAINT uq_npdc_purpose_cat UNIQUE (notice_version_purpose_id, category_id)
);

CREATE TRIGGER trg_notice_purpose_data_categories_immutable
    BEFORE UPDATE OR DELETE ON notice_purpose_data_categories
    FOR EACH ROW EXECUTE FUNCTION enforce_child_notice_immutability();


-- ============================================================================
-- SECTION 5: CONSENT_LEDGER SCHEMA (ZERO RAW PII — 7-YEAR IMMUTABLE CORE)
-- ============================================================================

-- 5.1 [V2-Essential] Consent initiation & notice presentation tracking
CREATE TABLE consent_requests (
    request_id               UUID PRIMARY KEY DEFAULT uuidv7(),
    idempotency_key          VARCHAR(128) NOT NULL,
    principal_token          CHAR(64) NOT NULL,
    requested_by_actor_type  VARCHAR(24) NOT NULL DEFAULT 'DATA_PRINCIPAL',
    acting_actor_token       CHAR(64) NOT NULL,
    representative_ref_id    UUID,
    fiduciary_id             UUID NOT NULL REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    source_app_id            UUID REFERENCES fiduciary_applications(app_id) ON DELETE RESTRICT,
    notice_version_id        UUID NOT NULL REFERENCES consent_notice_versions(notice_version_id) ON DELETE RESTRICT,
    localization_id          UUID NOT NULL REFERENCES consent_notice_localizations(localization_id) ON DELETE RESTRICT,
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
    BEFORE UPDATE ON consent_requests
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- 5.2 [V2-Essential] Granular per-purpose decision inside a consent request (captures denials!)
CREATE TABLE consent_request_purposes (
    request_purpose_id UUID PRIMARY KEY DEFAULT uuidv7(),
    request_id         UUID NOT NULL REFERENCES consent_requests(request_id) ON DELETE RESTRICT,
    purpose_id         UUID NOT NULL REFERENCES processing_purposes(purpose_id) ON DELETE RESTRICT,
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
    BEFORE UPDATE OR DELETE ON consent_request_purposes
    FOR EACH ROW EXECUTE FUNCTION enforce_request_purpose_immutability();

-- 5.3 [V2-Essential] Current operational consent state projection (one receipt per granted purpose)
CREATE TABLE consent_grants (
    consent_id               UUID PRIMARY KEY DEFAULT uuidv7(),
    request_id               UUID NOT NULL REFERENCES consent_requests(request_id) ON DELETE RESTRICT,
    principal_token          CHAR(64) NOT NULL,
    granted_by_actor_type    VARCHAR(24) NOT NULL DEFAULT 'DATA_PRINCIPAL',
    acting_actor_token       CHAR(64) NOT NULL,
    representative_ref_id    UUID,
    verification_ref_id      UUID,
    fiduciary_id             UUID NOT NULL REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    source_app_id            UUID REFERENCES fiduciary_applications(app_id) ON DELETE RESTRICT,
    purpose_id               UUID NOT NULL REFERENCES processing_purposes(purpose_id) ON DELETE RESTRICT,
    notice_version_id        UUID NOT NULL REFERENCES consent_notice_versions(notice_version_id) ON DELETE RESTRICT,
    localization_id          UUID NOT NULL REFERENCES consent_notice_localizations(localization_id) ON DELETE RESTRICT,
    notice_sha256            CHAR(64) NOT NULL,
    source_channel           VARCHAR(24) NOT NULL,
    current_status           VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
    affirmative_action       BOOLEAN NOT NULL DEFAULT TRUE,
    granted_at               TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    valid_from               TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    valid_until              TIMESTAMP WITH TIME ZONE,
    withdrawn_at             TIMESTAMP WITH TIME ZONE,
    superseded_by_consent_id UUID REFERENCES consent_grants(consent_id) ON DELETE RESTRICT,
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
    BEFORE UPDATE OR DELETE ON consent_grants
    FOR EACH ROW EXECUTE FUNCTION enforce_consent_grant_invariants();

-- 5.4 [V2-Essential] Cryptographically signed JWS (ES256/RSA-PSS/ML-DSA-65) Consent & Withdrawal Artefacts
CREATE TABLE consent_artefacts (
    artefact_id        UUID PRIMARY KEY DEFAULT uuidv7(),
    consent_id         UUID REFERENCES consent_grants(consent_id) ON DELETE RESTRICT,
    request_id         UUID NOT NULL REFERENCES consent_requests(request_id) ON DELETE RESTRICT,
    principal_token    CHAR(64) NOT NULL,
    acting_actor_type  VARCHAR(24) NOT NULL DEFAULT 'DATA_PRINCIPAL',
    acting_actor_token CHAR(64) NOT NULL,
    fiduciary_id       UUID NOT NULL REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    source_app_id      UUID REFERENCES fiduciary_applications(app_id) ON DELETE RESTRICT,
    artefact_type      VARCHAR(24) NOT NULL,
    schema_version     VARCHAR(24) NOT NULL DEFAULT 'DPDP-CM-V2.0',
    signing_kid        VARCHAR(64) NOT NULL REFERENCES cm_signing_keys(kid) ON DELETE RESTRICT,
    pqc_signing_kid    VARCHAR(64) REFERENCES cm_signing_keys(kid) ON DELETE RESTRICT,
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
    BEFORE UPDATE OR DELETE ON consent_artefacts
    FOR EACH ROW EXECUTE FUNCTION prevent_row_mutation();

-- 5.5 [V2-Essential] Consent withdrawals & Sec 6(6) Fiduciary + downstream processor cessation tracking
CREATE TABLE consent_withdrawals (
    withdrawal_id                UUID PRIMARY KEY DEFAULT uuidv7(),
    consent_id                   UUID NOT NULL UNIQUE REFERENCES consent_grants(consent_id) ON DELETE RESTRICT,
    withdrawal_artefact_id       UUID NOT NULL REFERENCES consent_artefacts(artefact_id) ON DELETE RESTRICT,
    principal_token              CHAR(64) NOT NULL,
    acting_actor_type            VARCHAR(24) NOT NULL DEFAULT 'DATA_PRINCIPAL',
    acting_actor_token           CHAR(64) NOT NULL,
    representative_ref_id        UUID,
    fiduciary_id                 UUID NOT NULL REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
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
    BEFORE UPDATE ON consent_withdrawals
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- 5.6 [V2-Essential] Cross-Fiduciary data sharing instruction & HPKE blind-relay log (Part B.1 & B.3)
CREATE TABLE data_sharing_events (
    sharing_event_id       UUID PRIMARY KEY DEFAULT uuidv7(),
    consent_id             UUID NOT NULL REFERENCES consent_grants(consent_id) ON DELETE RESTRICT,
    artefact_id            UUID NOT NULL REFERENCES consent_artefacts(artefact_id) ON DELETE RESTRICT,
    principal_token        CHAR(64) NOT NULL,
    acting_actor_type      VARCHAR(24) NOT NULL DEFAULT 'DATA_PRINCIPAL',
    acting_actor_token     CHAR(64) NOT NULL,
    source_fiduciary_id    UUID NOT NULL REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    source_app_id          UUID REFERENCES fiduciary_applications(app_id) ON DELETE RESTRICT,
    recipient_fiduciary_id UUID NOT NULL REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    recipient_app_id       UUID REFERENCES fiduciary_applications(app_id) ON DELETE RESTRICT,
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
    BEFORE UPDATE OR DELETE ON data_sharing_events
    FOR EACH ROW EXECUTE FUNCTION prevent_row_mutation();

-- 5.7 [V2-Essential] Per-Principal Hash Chain Head tracker (resolves Rev 2 Gate G-03 write contention)
-- Eliminates global single-row lock contention by sharding SHA-256 chains per principal_token.
CREATE TABLE ledger_chain_heads (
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
CREATE TABLE consent_ledger_events (
    ledger_seq            BIGINT GENERATED ALWAYS AS IDENTITY,
    chain_seq             BIGINT NOT NULL,
    event_id              UUID NOT NULL DEFAULT uuidv7(),
    request_id            UUID REFERENCES consent_requests(request_id) ON DELETE RESTRICT,
    consent_id            UUID REFERENCES consent_grants(consent_id) ON DELETE RESTRICT,
    artefact_id           UUID REFERENCES consent_artefacts(artefact_id) ON DELETE RESTRICT,
    principal_token       CHAR(64) NOT NULL,
    representative_ref_id UUID,
    fiduciary_id          UUID NOT NULL REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    source_app_id         UUID REFERENCES fiduciary_applications(app_id) ON DELETE RESTRICT,
    purpose_id            UUID REFERENCES processing_purposes(purpose_id) ON DELETE RESTRICT,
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
CREATE TABLE consent_ledger_events_2026_q4 PARTITION OF consent_ledger_events
    FOR VALUES FROM ('2026-10-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
CREATE TABLE consent_ledger_events_2027_q1 PARTITION OF consent_ledger_events
    FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2027-04-01 00:00:00+00');
CREATE TABLE consent_ledger_events_2027_q2 PARTITION OF consent_ledger_events
    FOR VALUES FROM ('2027-04-01 00:00:00+00') TO ('2027-07-01 00:00:00+00');
CREATE TABLE consent_ledger_events_default PARTITION OF consent_ledger_events DEFAULT;

CREATE TRIGGER trg_consent_ledger_events_immutable
    BEFORE UPDATE OR DELETE ON consent_ledger_events
    FOR EACH ROW EXECUTE FUNCTION prevent_row_mutation();

-- 5.9 [V2-Essential] SHA-512 Merkle checkpoints anchored with Indian CCA RFC 3161 TSA & Compliance WORM
-- Strictly append-only; Hexagonal Port-neutral across AWS KMS/S3 and HashiCorp Vault/MinIO.
CREATE TABLE ledger_checkpoints (
    checkpoint_id      UUID PRIMARY KEY DEFAULT uuidv7(),
    from_ledger_seq    BIGINT NOT NULL,
    to_ledger_seq      BIGINT NOT NULL,
    event_count        INTEGER NOT NULL,
    chain_head_sha256  CHAR(64) NOT NULL,
    merkle_root_sha512 CHAR(128) NOT NULL,
    signer_provider    VARCHAR(32) NOT NULL DEFAULT 'AWS_KMS',
    signing_kid        VARCHAR(64) NOT NULL REFERENCES cm_signing_keys(kid) ON DELETE RESTRICT,
    signer_signature_b64 TEXT NOT NULL,
    pqc_signing_kid    VARCHAR(64) REFERENCES cm_signing_keys(kid) ON DELETE RESTRICT,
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
    BEFORE UPDATE OR DELETE ON ledger_checkpoints
    FOR EACH ROW EXECUTE FUNCTION prevent_row_mutation();

-- 5.10 [V2-Essential] Hourly Checkpoint & Daily Full Verifier Execution Log (feeds Part B.12)
CREATE TABLE ledger_verification_runs (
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
    BEFORE UPDATE OR DELETE ON ledger_verification_runs
    FOR EACH ROW EXECUTE FUNCTION prevent_row_mutation();


-- ============================================================================
-- SECTION 6: INTEGRATION_OUTBOX SCHEMA (OUTBOX, REPLAY CACHE, IDEMPOTENCY)
-- ============================================================================

-- 6.1 [V2-Essential] Transactional Outbox written atomically with consent state mutations
CREATE TABLE outbox_events (
    outbox_id         UUID PRIMARY KEY DEFAULT uuidv7(),
    aggregate_type    VARCHAR(32) NOT NULL,
    aggregate_id      UUID NOT NULL,
    fiduciary_id      UUID REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    source_app_id     UUID REFERENCES fiduciary_applications(app_id) ON DELETE RESTRICT,
    target_app_id     UUID REFERENCES fiduciary_applications(app_id) ON DELETE RESTRICT,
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
CREATE TABLE webhook_deliveries (
    delivery_id      UUID PRIMARY KEY DEFAULT uuidv7(),
    outbox_id        UUID NOT NULL REFERENCES outbox_events(outbox_id) ON DELETE RESTRICT,
    fiduciary_id     UUID NOT NULL REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    endpoint_id      UUID NOT NULL REFERENCES fiduciary_endpoints(endpoint_id) ON DELETE RESTRICT,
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
    BEFORE UPDATE ON webhook_deliveries
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- 6.3 [V2-Essential] JWS / JWT Replay Protection Cache (iat ~5m window + jti deduplication, no Redis)
CREATE TABLE jws_replay_cache (
    jti            UUID PRIMARY KEY,
    issuer_scope   VARCHAR(32) NOT NULL,
    fiduciary_id   UUID REFERENCES data_fiduciaries(fiduciary_id) ON DELETE CASCADE,
    iat_at         TIMESTAMP WITH TIME ZONE NOT NULL,
    expires_at     TIMESTAMP WITH TIME ZONE NOT NULL,
    payload_sha256 CHAR(64) NOT NULL,
    created_at     TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_jrc_scope CHECK (issuer_scope IN ('FIDUCIARY_ACK', 'FIDUCIARY_JWT', 'INTERNAL_WEBHOOK')),
    CONSTRAINT chk_jrc_sha256 CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_jrc_expiry CHECK (expires_at > iat_at)
);

-- 6.4 [V2-Recommended] API Idempotency registry for state-changing Fiduciary/BFF requests
CREATE TABLE api_idempotency_keys (
    idempotency_record_id UUID PRIMARY KEY DEFAULT uuidv7(),
    fiduciary_id          UUID REFERENCES data_fiduciaries(fiduciary_id) ON DELETE CASCADE,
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
CREATE TABLE notification_dispatches (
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
CREATE TABLE grievances (
    grievance_id            UUID PRIMARY KEY DEFAULT uuidv7(),
    ticket_number           VARCHAR(32) NOT NULL UNIQUE,
    principal_token         CHAR(64) NOT NULL,
    submitted_by_actor_type VARCHAR(24) NOT NULL DEFAULT 'DATA_PRINCIPAL',
    submitted_by_token      CHAR(64) NOT NULL,
    representative_ref_id   UUID,
    fiduciary_id            UUID REFERENCES data_fiduciaries(fiduciary_id) ON DELETE RESTRICT,
    source_app_id           UUID REFERENCES fiduciary_applications(app_id) ON DELETE RESTRICT,
    consent_id              UUID REFERENCES consent_grants(consent_id) ON DELETE RESTRICT,
    grievance_category      VARCHAR(40) NOT NULL,
    intake_channel          VARCHAR(24) NOT NULL,
    encrypted_details       BYTEA,
    status                  VARCHAR(24) NOT NULL DEFAULT 'SUBMITTED',
    priority                VARCHAR(16) NOT NULL DEFAULT 'NORMAL',
    assigned_operator_id    UUID REFERENCES internal_operators(operator_id) ON DELETE SET NULL,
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
    BEFORE UPDATE ON grievances
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- 7.2 [V2-Essential] Append-only grievance investigation & escalation history
CREATE TABLE grievance_audit_trail (
    trail_id             UUID PRIMARY KEY DEFAULT uuidv7(),
    grievance_id         UUID NOT NULL REFERENCES grievances(grievance_id) ON DELETE RESTRICT,
    action_type          VARCHAR(32) NOT NULL,
    prev_status          VARCHAR(24),
    new_status           VARCHAR(24) NOT NULL,
    actor_type           VARCHAR(24) NOT NULL,
    actor_operator_id    UUID REFERENCES internal_operators(operator_id) ON DELETE SET NULL,
    action_notes_summary VARCHAR(500) NOT NULL,
    occurred_at          TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_gat_actor CHECK (actor_type IN ('DATA_PRINCIPAL', 'GUARDIAN', 'NOMINEE', 'GRIEVANCE_OFFICER', 'DPO', 'SYSTEM_SLA'))
);

CREATE TRIGGER trg_grievance_audit_trail_immutable
    BEFORE UPDATE OR DELETE ON grievance_audit_trail
    FOR EACH ROW EXECUTE FUNCTION prevent_row_mutation();

-- 7.3 [V2-Essential] CM-scoped Data Principal Rights requests (Part B.4 export, Sec 12 Vault, Guardian/Nominee)
CREATE TABLE principal_rights_requests (
    dsar_id                 UUID PRIMARY KEY DEFAULT uuidv7(),
    ticket_number           VARCHAR(32) NOT NULL UNIQUE,
    principal_token         CHAR(64) NOT NULL,
    submitted_by_actor_type VARCHAR(24) NOT NULL DEFAULT 'DATA_PRINCIPAL',
    submitted_by_token      CHAR(64) NOT NULL,
    representative_ref_id   UUID,
    request_type            VARCHAR(32) NOT NULL,
    export_format           VARCHAR(16),
    request_status          VARCHAR(24) NOT NULL DEFAULT 'RECEIVED',
    assigned_operator_id    UUID REFERENCES internal_operators(operator_id) ON DELETE SET NULL,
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
    BEFORE UPDATE ON principal_rights_requests
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();


-- ============================================================================
-- SECTION 8: REMAINING SECURITY_AUDIT TABLES (LOGS, ERASURE, BREACH, PART B.11/12)
-- ============================================================================

-- 8.1 [V2-Essential] Rule 6(1)(e) 1-yr security audit logs & CERT-In 180d ICT logs (Partitioned)
CREATE TABLE security_audit_logs (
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

CREATE TABLE security_audit_logs_2026_11 PARTITION OF security_audit_logs
    FOR VALUES FROM ('2026-11-01 00:00:00+00') TO ('2026-12-01 00:00:00+00');
CREATE TABLE security_audit_logs_2026_12 PARTITION OF security_audit_logs
    FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00');
CREATE TABLE security_audit_logs_2027_01 PARTITION OF security_audit_logs
    FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2027-02-01 00:00:00+00');
CREATE TABLE security_audit_logs_default PARTITION OF security_audit_logs DEFAULT;

CREATE TRIGGER trg_security_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON security_audit_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_row_mutation();

-- 8.2 [V2-Recommended] Append-only proof log of Identity Vault PII erasures & partition purges
CREATE TABLE erasure_execution_logs (
    erasure_log_id          UUID PRIMARY KEY DEFAULT uuidv7(),
    dsar_id                 UUID REFERENCES principal_rights_requests(dsar_id) ON DELETE RESTRICT,
    principal_token         CHAR(64),
    target_schema           VARCHAR(64) NOT NULL,
    target_table            VARCHAR(64) NOT NULL,
    erasure_method          VARCHAR(32) NOT NULL,
    executed_by_operator_id UUID REFERENCES internal_operators(operator_id) ON DELETE SET NULL,
    proof_hash              CHAR(64) NOT NULL,
    executed_at             TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_eel_method CHECK (
        erasure_method IN ('CRYPTO_SHRED_AND_NULLIFY', 'PARTITION_DROP', 'OUTBOX_TTL_PURGE', 'JTI_CACHE_TTL_PURGE')
    )
);

CREATE TRIGGER trg_erasure_execution_logs_immutable
    BEFORE UPDATE OR DELETE ON erasure_execution_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_row_mutation();

-- 8.3 [V2-Recommended] Personal Data Breach Incident & Rule 7 / CERT-In SLA Tracker
CREATE TABLE breach_incidents (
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
    lead_operator_id           UUID REFERENCES internal_operators(operator_id) ON DELETE SET NULL,
    worm_provider              VARCHAR(32) NOT NULL DEFAULT 'AWS_S3_OBJECT_LOCK',
    evidence_worm_uri          VARCHAR(512),
    summary_notes              TEXT NOT NULL,
    updated_at                 TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_bi_severity CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    CONSTRAINT chk_bi_status CHECK (incident_status IN ('DETECTED', 'CONTAINING', 'NOTIFIED_INITIAL', 'REPORTED_72H', 'REMEDIATED', 'CLOSED')),
    CONSTRAINT chk_bi_worm_prov CHECK (worm_provider IN ('AWS_S3_OBJECT_LOCK', 'MINIO_WORM', 'CEPH_WORM'))
);

CREATE TRIGGER trg_breach_incidents_updated
    BEFORE UPDATE ON breach_incidents
    FOR EACH ROW EXECUTE FUNCTION touch_updated_at();

-- 8.4 [V2-Recommended] First Schedule Part B.11 monthly public transparency disclosure snapshot
CREATE TABLE cm_transparency_disclosures (
    disclosure_id            UUID PRIMARY KEY DEFAULT uuidv7(),
    as_of_date               DATE NOT NULL,
    disclosure_type          VARCHAR(40) NOT NULL,
    subject_name             VARCHAR(200) NOT NULL,
    role_or_relationship     VARCHAR(120) NOT NULL,
    equity_percentage        NUMERIC(5,2),
    external_body_corporate  VARCHAR(200),
    is_published             BOOLEAN NOT NULL DEFAULT FALSE,
    published_at             TIMESTAMP WITH TIME ZONE,
    published_by_operator_id UUID REFERENCES internal_operators(operator_id) ON DELETE SET NULL,
    created_at               TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_ctd_type CHECK (
        disclosure_type IN ('PROMOTER', 'DIRECTOR', 'KMP_SENIOR_MGMT', 'SHAREHOLDER_GT_2_PCT', 'CROSS_HOLDING_GT_2_PCT')
    ),
    CONSTRAINT chk_ctd_pct CHECK (equity_percentage IS NULL OR (equity_percentage > 0 AND equity_percentage <= 100))
);

-- 8.5 [V2-Essential] Audit Evidence Exporter Packages (DPBI Part B.12 Reporting & BSA 2023 s.63)
CREATE TABLE audit_evidence_exports (
    export_id                UUID PRIMARY KEY DEFAULT uuidv7(),
    export_code              VARCHAR(48) NOT NULL UNIQUE,
    export_type              VARCHAR(32) NOT NULL,
    period_start             TIMESTAMP WITH TIME ZONE NOT NULL,
    period_end               TIMESTAMP WITH TIME ZONE NOT NULL,
    checkpoints_included     INTEGER NOT NULL DEFAULT 0,
    verification_run_id      UUID REFERENCES ledger_verification_runs(verification_run_id) ON DELETE RESTRICT,
    bundle_sha256            CHAR(64) NOT NULL,
    signing_kid              VARCHAR(64) NOT NULL REFERENCES cm_signing_keys(kid) ON DELETE RESTRICT,
    signer_signature_b64     TEXT NOT NULL,
    worm_provider            VARCHAR(32) NOT NULL DEFAULT 'AWS_S3_OBJECT_LOCK',
    worm_object_uri          VARCHAR(512) NOT NULL,
    worm_object_etag         VARCHAR(128) NOT NULL,
    bsa_s63_certificate_ref  VARCHAR(128),
    generated_by_operator_id UUID REFERENCES internal_operators(operator_id) ON DELETE SET NULL,
    created_at               TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_aee_type CHECK (export_type IN ('DPBI_PART_B12_BOARD_PACKAGE', 'BSA_2023_S63_EVIDENCE_BUNDLE', 'CERT_IN_AUDIT_DOSSIER')),
    CONSTRAINT chk_aee_period CHECK (period_end > period_start),
    CONSTRAINT chk_aee_sha256 CHECK (bundle_sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_aee_worm_prov CHECK (worm_provider IN ('AWS_S3_OBJECT_LOCK', 'MINIO_WORM', 'CEPH_WORM'))
);

CREATE TRIGGER trg_audit_evidence_exports_immutable
    BEFORE UPDATE OR DELETE ON audit_evidence_exports
    FOR EACH ROW EXECUTE FUNCTION prevent_row_mutation();


-- ============================================================================

-- SECTION 9: INDEXING STRATEGY & PG_PARTMAN REGISTRATION
-- ============================================================================

-- Identity Vault indexes
CREATE INDEX idx_dp_email_blind ON data_principals (email_blind_index) WHERE email_blind_index IS NOT NULL;
CREATE INDEX idx_dp_phone_blind ON data_principals (phone_blind_index) WHERE phone_blind_index IS NOT NULL;
CREATE INDEX idx_dp_status ON data_principals (account_status, deletion_clock_status);
CREATE INDEX idx_dp_deletion_clock_sweep ON data_principals (deletion_scheduled_at ASC)
    WHERE account_status IN ('ACTIVE', 'DORMANT_WARNING') AND legal_hold_active = FALSE;
CREATE INDEX idx_dp_grace_sweep ON data_principals (grace_period_ends_at ASC)
    WHERE account_status = 'GRACE_PERIOD_48H' AND legal_hold_active = FALSE;
CREATE INDEX idx_pv_principal ON principal_verifications (principal_id, verification_purpose, verification_status);
CREATE INDEX idx_pg_principal_active ON principal_guardians (principal_id, guardian_status);
CREATE INDEX idx_pg_guardian_principal ON principal_guardians (guardian_principal_id) WHERE guardian_principal_id IS NOT NULL;
CREATE INDEX idx_pg_actor_token ON principal_guardians (guardian_actor_token) WHERE guardian_status = 'ACTIVE';
CREATE INDEX idx_pn_principal ON principal_nominations (principal_id, nomination_status);
CREATE INDEX idx_pn_nominee_principal ON principal_nominations (nominee_principal_id) WHERE nominee_principal_id IS NOT NULL;
CREATE INDEX idx_pn_actor_token ON principal_nominations (nominee_actor_token) WHERE nomination_status = 'ACTIVATED';
CREATE INDEX idx_ple_principal_time ON profile_lifecycle_events (principal_id, occurred_at DESC);
CREATE INDEX idx_ple_token_type ON profile_lifecycle_events (principal_token, event_type, occurred_at DESC);

-- Fiduciary Registry indexes
CREATE INDEX idx_fc_fiduciary ON fiduciary_credentials (fiduciary_id, credential_status);
CREATE INDEX idx_fe_fiduciary_active ON fiduciary_endpoints (fiduciary_id) WHERE is_active = TRUE;
CREATE INDEX idx_fa_fiduciary_active ON fiduciary_applications (fiduciary_id, app_category) WHERE is_active = TRUE;
CREATE INDEX idx_fp_fiduciary_active ON fiduciary_processors (fiduciary_id) WHERE is_active = TRUE;
CREATE INDEX idx_pp_fiduciary_active ON processing_purposes (fiduciary_id) WHERE is_active = TRUE;

-- Notice Repo indexes
CREATE INDEX idx_cnv_notice_status ON consent_notice_versions (notice_id, version_status, effective_from DESC);
CREATE INDEX idx_cnl_sha256 ON consent_notice_localizations (notice_sha256);
CREATE INDEX idx_nvp_purpose ON notice_version_purposes (purpose_id);

-- Consent Ledger indexes
CREATE INDEX idx_cr_principal_created ON consent_requests (principal_token, created_at DESC);
CREATE INDEX idx_cr_status_expires ON consent_requests (request_status, expires_at) WHERE request_status IN ('INITIATED', 'PRESENTED');
CREATE UNIQUE INDEX uq_cg_one_active_grant ON consent_grants (principal_token, fiduciary_id, purpose_id) WHERE current_status = 'ACTIVE';
CREATE INDEX idx_cg_fiduciary_status ON consent_grants (fiduciary_id, current_status, granted_at DESC);
CREATE INDEX idx_cg_expiry_sweep ON consent_grants (valid_until) WHERE current_status = 'ACTIVE' AND valid_until IS NOT NULL;
CREATE INDEX idx_ca_consent ON consent_artefacts (consent_id, issued_at DESC);
CREATE INDEX idx_ca_principal ON consent_artefacts (principal_token, issued_at DESC);
CREATE INDEX idx_cw_ack_pending ON consent_withdrawals (cessation_ack_status, ack_due_at) WHERE cessation_ack_status IN ('PENDING', 'NOTIFIED', 'OVERDUE');
CREATE INDEX idx_dse_principal ON data_sharing_events (principal_token, shared_at DESC);
CREATE INDEX idx_dse_consent ON data_sharing_events (consent_id, shared_at DESC);
CREATE INDEX idx_cle_principal_time ON consent_ledger_events (principal_token, occurred_at DESC);
CREATE INDEX idx_cle_consent_time ON consent_ledger_events (consent_id, occurred_at ASC);
CREATE INDEX idx_cle_fiduciary_type_time ON consent_ledger_events (fiduciary_id, event_type, occurred_at DESC);
CREATE INDEX idx_cle_app_time ON consent_ledger_events (source_app_id, occurred_at DESC) WHERE source_app_id IS NOT NULL;
CREATE INDEX idx_lc_seq_range ON ledger_checkpoints (from_ledger_seq, to_ledger_seq);
CREATE INDEX idx_lvr_completed ON ledger_verification_runs (run_type, completed_at DESC);

-- Integration Outbox indexes
CREATE INDEX idx_oe_pending_poll ON outbox_events (created_at ASC) WHERE publish_status = 'PENDING';
CREATE INDEX idx_wd_retry_poll ON webhook_deliveries (next_retry_at ASC) WHERE delivery_status IN ('PENDING', 'RETRYING');
CREATE INDEX idx_jrc_expiry ON jws_replay_cache (expires_at);
CREATE INDEX idx_aik_expiry ON api_idempotency_keys (expires_at);
CREATE INDEX idx_nd_ref ON notification_dispatches (reference_entity_type, reference_entity_id);

-- Rights & Grievance indexes
CREATE INDEX idx_grv_principal ON grievances (principal_token, submitted_at DESC);
CREATE INDEX idx_grv_sla_open ON grievances (sla_due_at ASC) WHERE status NOT IN ('CLOSED');
CREATE INDEX idx_prr_principal ON principal_rights_requests (principal_token, submitted_at DESC);
CREATE INDEX idx_prr_sla_open ON principal_rights_requests (sla_due_at ASC) WHERE request_status NOT IN ('COMPLETED', 'REJECTED');

-- Security Audit indexes
CREATE INDEX idx_sal_actor_time ON security_audit_logs (actor_id, occurred_at DESC);
CREATE INDEX idx_sal_corr ON security_audit_logs (correlation_id);
CREATE INDEX idx_bi_open ON breach_incidents (dpbi_72h_due_at ASC) WHERE incident_status NOT IN ('CLOSED');
CREATE INDEX idx_ctd_asof ON cm_transparency_disclosures (as_of_date DESC, is_published);
CREATE INDEX idx_aee_period ON audit_evidence_exports (export_type, period_end DESC);

-- Register partitioned tables with pg_partman when extension is installed
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_partman') THEN
        IF NOT EXISTS (SELECT 1 FROM part_config WHERE parent_table = 'consent_ledger_events') THEN
            PERFORM create_parent(
                p_parent_table => 'consent_ledger_events',
                p_control      => 'occurred_at',
                p_interval     => '3 months',
                p_premake      => 4
            );
            UPDATE part_config
               SET retention_keep_table = TRUE,
                   infinite_time_partitions = TRUE
             WHERE parent_table = 'consent_ledger_events';
        END IF;

        IF NOT EXISTS (SELECT 1 FROM part_config WHERE parent_table = 'security_audit_logs') THEN
            PERFORM create_parent(
                p_parent_table => 'security_audit_logs',
                p_control      => 'occurred_at',
                p_interval     => '1 month',
                p_premake      => 3
            );
            -- Retention drops are governed strictly via fn_drop_expired_audit_partition()
            -- to preserve mandatory erasure_execution_logs proof hashes.
            UPDATE part_config
               SET retention_keep_table = TRUE,
                   infinite_time_partitions = TRUE
             WHERE parent_table = 'security_audit_logs';
        END IF;
    END IF;
END
$$;


-- ============================================================================

-- VIEWS (3)
CREATE OR REPLACE VIEW v_active_jwks_keys
WITH (security_invoker = true) AS
SELECT kid, algorithm, key_use, public_key_jwk, key_status, activated_at
  FROM cm_signing_keys
 WHERE key_status IN ('ACTIVE', 'ROTATING');

CREATE OR REPLACE VIEW v_retired_keys_7yr
WITH (security_invoker = true) AS
SELECT kid, algorithm, key_use, public_key_jwk, key_status, activated_at, retired_at, retain_until
  FROM cm_signing_keys
 WHERE key_status IN ('RETIRED', 'COMPROMISED')
   AND retain_until >= NOW();

CREATE OR REPLACE VIEW v_profile_tenure_status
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
FROM data_principals;