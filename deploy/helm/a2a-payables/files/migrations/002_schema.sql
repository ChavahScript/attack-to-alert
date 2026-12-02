-- Tables, row security, lookup functions and grants (SPEC 5.2 to 5.4).
-- Run once per database by the bootstrap superuser, in one transaction.
BEGIN;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
DO $$ BEGIN
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format(
        'GRANT CONNECT ON DATABASE %I TO payables_app, payables_respond, collector_ro, harness_ro',
        current_database());
END $$;
GRANT USAGE, CREATE ON SCHEMA public TO payables_owner;
GRANT USAGE ON SCHEMA public
    TO payables_app, payables_lookup, payables_respond, collector_ro, harness_ro;

SET LOCAL ROLE payables_owner;

-- CHECK (tenant <> ''): after a commit the tenant setting is '' and not NULL, and without the check
-- a row with an empty tenant would pass WITH CHECK.
CREATE TABLE app_user (
    tenant               text NOT NULL CHECK (tenant <> ''),
    id                   text NOT NULL CHECK (id <> '' AND length(id) <= 100),
    idp_sub              text NOT NULL UNIQUE CHECK (idp_sub <> ''),
    roles                text[] NOT NULL
                         CHECK (roles <@ ARRAY['clerk', 'approver', 'admin', 'auditor']),
    disabled             boolean NOT NULL DEFAULT false,
    sessions_valid_after bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant, id)
);

CREATE TABLE vendor (
    tenant        text NOT NULL CHECK (tenant <> ''),
    id            text NOT NULL CHECK (id <> '' AND length(id) <= 100),
    name          text NOT NULL,
    account_token text NOT NULL,
    frozen        boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant, id)
);

CREATE TABLE invoice (
    tenant       text NOT NULL CHECK (tenant <> ''),
    id           text NOT NULL CHECK (id <> '' AND length(id) <= 100),
    vendor_id    text NOT NULL,
    amount_cents bigint NOT NULL CHECK (amount_cents BETWEEN 1 AND 1000000000000),
    memo         text NOT NULL,
    state        text NOT NULL CHECK (state IN ('draft', 'submitted', 'approved', 'rejected')),
    touched_by   text[] NOT NULL,
    approved_by  text,
    version      integer NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant, id),
    FOREIGN KEY (tenant, vendor_id) REFERENCES vendor (tenant, id)
);

CREATE TABLE attachment (
    tenant     text NOT NULL CHECK (tenant <> ''),
    id         text NOT NULL CHECK (id <> '' AND length(id) <= 100),
    invoice_id text NOT NULL,
    text       text NOT NULL,
    sha256     text NOT NULL,
    PRIMARY KEY (tenant, id),
    FOREIGN KEY (tenant, invoice_id) REFERENCES invoice (tenant, id)
);

CREATE TABLE bank_change (
    tenant        text NOT NULL CHECK (tenant <> ''),
    id            text NOT NULL CHECK (id <> '' AND length(id) <= 100),
    vendor_id     text NOT NULL,
    account_token text NOT NULL,
    state         text NOT NULL CHECK (state IN ('proposed', 'approved')),
    touched_by    text[] NOT NULL,
    approved_by   text,
    PRIMARY KEY (tenant, id),
    FOREIGN KEY (tenant, vendor_id) REFERENCES vendor (tenant, id)
);

CREATE TABLE link_issue (
    tenant     text NOT NULL CHECK (tenant <> ''),
    id         text NOT NULL CHECK (id <> '' AND length(id) <= 100),
    user_id    text NOT NULL,
    file_id    text NOT NULL,
    expires_at bigint NOT NULL,
    PRIMARY KEY (tenant, id),
    FOREIGN KEY (tenant, user_id) REFERENCES app_user (tenant, id),
    FOREIGN KEY (tenant, file_id) REFERENCES attachment (tenant, id)
);

CREATE TABLE session_seen (
    tenant      text NOT NULL CHECK (tenant <> ''),
    user_id     text NOT NULL,
    session_uid text NOT NULL,
    iat         bigint NOT NULL,
    last_seen   bigint NOT NULL,
    PRIMARY KEY (tenant, user_id, session_uid),
    FOREIGN KEY (tenant, user_id) REFERENCES app_user (tenant, id)
);

-- `event` is json and not jsonb: the stored text is the canonical text that was hashed.
CREATE TABLE audit_event (
    tenant    text NOT NULL CHECK (tenant <> ''),
    sequence  bigint NOT NULL CHECK (sequence > 0),
    event     json NOT NULL,
    prev_hash text NOT NULL,
    hash      text NOT NULL,
    PRIMARY KEY (tenant, sequence)
);

CREATE TABLE audit_head (
    only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    sequence bigint NOT NULL,
    hash     text NOT NULL
);
INSERT INTO audit_head (sequence, hash) VALUES (0, repeat('0', 64));

ALTER TABLE app_user     ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE vendor       ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE invoice      ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE attachment   ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE bank_change  ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE link_issue   ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE session_seen ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_event  ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_only ON app_user
    USING (tenant = current_setting('app.tenant', true))
    WITH CHECK (tenant = current_setting('app.tenant', true));
CREATE POLICY tenant_only ON vendor
    USING (tenant = current_setting('app.tenant', true))
    WITH CHECK (tenant = current_setting('app.tenant', true));
CREATE POLICY tenant_only ON invoice
    USING (tenant = current_setting('app.tenant', true))
    WITH CHECK (tenant = current_setting('app.tenant', true));
CREATE POLICY tenant_only ON attachment
    USING (tenant = current_setting('app.tenant', true))
    WITH CHECK (tenant = current_setting('app.tenant', true));
CREATE POLICY tenant_only ON bank_change
    USING (tenant = current_setting('app.tenant', true))
    WITH CHECK (tenant = current_setting('app.tenant', true));
CREATE POLICY tenant_only ON link_issue
    USING (tenant = current_setting('app.tenant', true))
    WITH CHECK (tenant = current_setting('app.tenant', true));
CREATE POLICY tenant_only ON session_seen
    USING (tenant = current_setting('app.tenant', true))
    WITH CHECK (tenant = current_setting('app.tenant', true));
CREATE POLICY tenant_only ON audit_event
    USING (tenant = current_setting('app.tenant', true))
    WITH CHECK (tenant = current_setting('app.tenant', true));

GRANT SELECT ON app_user, vendor, invoice, attachment, bank_change, link_issue, session_seen,
    audit_event, audit_head TO payables_app;
GRANT INSERT ON invoice, bank_change, link_issue, session_seen, audit_event TO payables_app;
GRANT UPDATE (amount_cents, memo, state, touched_by, approved_by, version) ON invoice
    TO payables_app;
GRANT UPDATE (state, approved_by) ON bank_change TO payables_app;
GRANT UPDATE (account_token) ON vendor TO payables_app;
GRANT UPDATE (roles, sessions_valid_after) ON app_user TO payables_app;
GRANT UPDATE (last_seen) ON session_seen TO payables_app;
GRANT UPDATE (sequence, hash) ON audit_head TO payables_app;

GRANT SELECT ON app_user, session_seen TO payables_respond;
GRANT UPDATE (sessions_valid_after) ON app_user TO payables_respond;
GRANT SELECT ON audit_event TO collector_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO harness_ro;

GRANT SELECT (tenant, id, idp_sub, roles, disabled, sessions_valid_after) ON app_user
    TO payables_lookup;
GRANT SELECT (tenant, id) ON vendor, invoice, attachment, bank_change TO payables_lookup;

-- Who is calling: the only question that has to be asked before a tenant is known.
CREATE FUNCTION who(sub text)
    RETURNS TABLE (user_id text, tenant text, roles text[], disabled boolean,
                   sessions_valid_after bigint)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
        SELECT u.id, u.tenant, u.roles, u.disabled, u.sessions_valid_after
        FROM public.app_user u WHERE u.idp_sub = who.sub
    $$;

-- Which tenant owns an object, so that the application can see that it is someone else's. If the
-- id exists in two tenants, the caller's own one is the answer.
CREATE FUNCTION owner_of(kind text, id text) RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $$
        SELECT o.tenant::text FROM (
            SELECT tenant FROM public.invoice x
                WHERE owner_of.kind = 'invoice' AND x.id = owner_of.id
            UNION ALL SELECT tenant FROM public.vendor x
                WHERE owner_of.kind = 'vendor' AND x.id = owner_of.id
            UNION ALL SELECT tenant FROM public.bank_change x
                WHERE owner_of.kind = 'bank_change' AND x.id = owner_of.id
            UNION ALL SELECT tenant FROM public.attachment x
                WHERE owner_of.kind = 'file' AND x.id = owner_of.id
            UNION ALL SELECT tenant FROM public.app_user x
                WHERE owner_of.kind = 'user' AND x.id = owner_of.id
        ) o
        ORDER BY (o.tenant = current_setting('app.tenant', true)) DESC NULLS LAST, o.tenant
        LIMIT 1
    $$;

REVOKE ALL ON FUNCTION who(text), owner_of(text, text) FROM PUBLIC;

-- owner_of() finds an id without knowing its tenant, and the primary keys begin with the tenant.
CREATE INDEX invoice_by_id ON invoice (id);
CREATE INDEX attachment_by_id ON attachment (id);
CREATE INDEX audit_event_by_sequence ON audit_event (sequence);

RESET ROLE;
ALTER FUNCTION who(text) OWNER TO payables_lookup;
ALTER FUNCTION owner_of(text, text) OWNER TO payables_lookup;
GRANT EXECUTE ON FUNCTION who(text), owner_of(text, text) TO payables_app;
REVOKE CREATE ON SCHEMA public FROM payables_owner;

COMMIT;
