-- Phase 4: risk operations.
--
-- Three registers that share one shape: something is identified, assessed, given
-- an owner and a treatment, and then either resolved with proof or formally
-- accepted by someone with the authority to accept it.
--
-- Scores and SLA windows are never stored. Severity implies the window and
-- likelihood times impact implies the score, so both are computed on read and
-- cannot drift from their inputs.

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    identifier TEXT NOT NULL,
    title TEXT NOT NULL,
    component TEXT NOT NULL DEFAULT '',
    asset TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'in_progress', 'resolved', 'verified', 'deferred', 'false_positive')),
    owner_user_id TEXT REFERENCES users(id),
    control_id TEXT REFERENCES controls(id) ON DELETE SET NULL,
    remediation TEXT NOT NULL DEFAULT '',
    -- Deferral and false-positive both skip remediation, so both need a reason
    -- and the name of whoever accepted the risk.
    decision_reason TEXT NOT NULL DEFAULT '',
    decided_by_user_id TEXT REFERENCES users(id),
    discovered_at TEXT NOT NULL,
    resolved_at TEXT,
    verified_at TEXT,
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (identifier, asset)
);

CREATE INDEX IF NOT EXISTS idx_vulns_status ON vulnerabilities(status, severity, discovered_at);
CREATE INDEX IF NOT EXISTS idx_vulns_owner ON vulnerabilities(owner_user_id);

CREATE TABLE IF NOT EXISTS vendors (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT '',
    criticality TEXT NOT NULL DEFAULT 'medium'
        CHECK (criticality IN ('critical', 'high', 'medium', 'low')),
    status TEXT NOT NULL DEFAULT 'prospective'
        CHECK (status IN ('prospective', 'active', 'offboarding', 'terminated')),
    assessment_status TEXT NOT NULL DEFAULT 'not_started'
        CHECK (assessment_status IN ('not_started', 'in_progress', 'complete')),
    security_owner_user_id TEXT REFERENCES users(id),
    business_owner_user_id TEXT REFERENCES users(id),
    -- JSON array of data classes the vendor can reach. Display only.
    data_access TEXT NOT NULL DEFAULT '[]',
    is_subprocessor INTEGER NOT NULL DEFAULT 0 CHECK (is_subprocessor IN (0, 1)),
    assessment_note TEXT NOT NULL DEFAULT '',
    assessed_at TEXT,
    review_cadence_months INTEGER NOT NULL DEFAULT 12,
    next_review_at TEXT,
    contract_end_at TEXT,
    termination_note TEXT NOT NULL DEFAULT '',
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vendors_status ON vendors(status, criticality);

CREATE TABLE IF NOT EXISTS vendor_documents (
    vendor_id TEXT NOT NULL REFERENCES vendors(id) ON DELETE CASCADE,
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    linked_at TEXT NOT NULL,
    PRIMARY KEY (vendor_id, document_id)
);

CREATE TABLE IF NOT EXISTS vendor_findings (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    vendor_id TEXT NOT NULL REFERENCES vendors(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'medium'
        CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'remediated', 'accepted')),
    decision_reason TEXT NOT NULL DEFAULT '',
    decided_by_user_id TEXT REFERENCES users(id),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_vendor ON vendor_findings(vendor_id, status);

CREATE TABLE IF NOT EXISTS risks (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    scenario TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'Security',
    owner_user_id TEXT REFERENCES users(id),
    -- Likelihood and impact on a 1 to 5 scale. The score is their product,
    -- computed on read.
    inherent_likelihood INTEGER CHECK (inherent_likelihood BETWEEN 1 AND 5),
    inherent_impact INTEGER CHECK (inherent_impact BETWEEN 1 AND 5),
    residual_likelihood INTEGER CHECK (residual_likelihood BETWEEN 1 AND 5),
    residual_impact INTEGER CHECK (residual_impact BETWEEN 1 AND 5),
    treatment TEXT CHECK (treatment IN ('mitigate', 'avoid', 'accept', 'transfer')),
    treatment_plan TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft', 'in_review', 'approved', 'closed')),
    approved_by_user_id TEXT REFERENCES users(id),
    approved_at TEXT,
    acceptance_note TEXT NOT NULL DEFAULT '',
    identified_at TEXT NOT NULL,
    review_cadence_months INTEGER NOT NULL DEFAULT 12,
    next_review_at TEXT,
    closed_at TEXT,
    origin TEXT NOT NULL DEFAULT 'user' CHECK (origin IN ('sample', 'user')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_risks_status ON risks(status, category);

CREATE TABLE IF NOT EXISTS risk_controls (
    risk_id TEXT NOT NULL REFERENCES risks(id) ON DELETE CASCADE,
    control_id TEXT NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
    linked_at TEXT NOT NULL,
    PRIMARY KEY (risk_id, control_id)
);

CREATE TABLE IF NOT EXISTS risk_vendors (
    risk_id TEXT NOT NULL REFERENCES risks(id) ON DELETE CASCADE,
    vendor_id TEXT NOT NULL REFERENCES vendors(id) ON DELETE CASCADE,
    linked_at TEXT NOT NULL,
    PRIMARY KEY (risk_id, vendor_id)
);
