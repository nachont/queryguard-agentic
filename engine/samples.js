/**
 * Realistic one-click sample SQL scenarios for immediate zero-key exploration.
 * Note: All credentials, tokens, and emails below are synthetic demo placeholders.
 */
export const SQL_SAMPLES = [
  {
    id: 'fintech-migration',
    label: 'Fintech Ledger Migration (High Risk)',
    dialect: 'postgresql',
    description: 'Real-world production outage recipe: table-rewriting locks, float money, unindexed FKs, CASCADE deletes, SECURITY DEFINER hijack, and embedded DSN/secret.',
    sql: `-- Production billing migration (SYNTHETIC DEMO — contains fake secrets for redaction test)
-- Connection: postgres://billing_admin:s3cr3tPass99@10.24.18.42:5432/prod_ledger

CREATE TABLE tenants (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL,
  owner_email TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL
);

CREATE TABLE invoices (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  amount FLOAT NOT NULL,
  status TEXT NOT NULL,
  issued_at TIMESTAMP NOT NULL
);

CREATE TABLE ledger_entries (
  invoice_id UUID NOT NULL REFERENCES invoices(id) ON DELETE CASCADE,
  tenant_id UUID NOT NULL REFERENCES tenants(id),
  delta DOUBLE PRECISION NOT NULL,
  note TEXT
);

-- Unsafe DDL locks on large production tables
CREATE INDEX idx_invoices_status ON invoices (status);
ALTER TABLE invoices ADD COLUMN idempotency_key UUID DEFAULT gen_random_uuid();
ALTER TABLE invoices ALTER COLUMN amount TYPE NUMERIC(18,4);
ALTER TABLE invoices ADD CONSTRAINT chk_positive_amount CHECK (amount > 0);
ALTER TABLE ledger_entries ADD CONSTRAINT fk_ledger_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id);
ALTER TABLE invoices ALTER COLUMN status SET NOT NULL;

-- Privilege escalation risk (missing pinned search_path)
CREATE OR REPLACE FUNCTION get_tenant_balance(p_tenant UUID)
RETURNS NUMERIC
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  RETURN COALESCE((SELECT SUM(delta) FROM ledger_entries WHERE tenant_id = p_tenant), 0);
END;
$$;

-- Hardcoded synthetic key for redaction firewall demonstration
-- api_key = 'sk_live_DEMOFAKEKEY000000000000'
-- contact: 'finance-ops@example-fintech.test'
`
  },
  {
    id: 'ecommerce-queries',
    label: 'E-Commerce Slow Checkout Queries',
    dialect: 'postgresql',
    description: 'Classic query-level bugs: NOT IN NULL trap, leading wildcard ILIKE, SELECT *, deep OFFSET pagination, and unscoped UPDATE.',
    sql: `-- Checkout service queries & hotfix script
CREATE TABLE customers (
  id BIGINT PRIMARY KEY,
  email TEXT NOT NULL,
  country_code TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE orders (
  id BIGINT PRIMARY KEY,
  customer_id BIGINT NOT NULL REFERENCES customers(id),
  total_price REAL NOT NULL,
  tracking_code TEXT,
  status TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 1. Silent zero-row bug if subquery contains ANY NULL
SELECT *
FROM customers
WHERE id NOT IN (SELECT customer_id FROM orders WHERE status = 'refunded');

-- 2. Non-sargable substring search + deep OFFSET scan
SELECT *
FROM orders
WHERE tracking_code ILIKE '%99482'
ORDER BY created_at DESC
LIMIT 50 OFFSET 50000;

-- 3. Unscoped mutation hazard!
UPDATE orders SET status = 'archived';
DELETE FROM orders;
`
  },
  {
    id: 'saas-clean',
    label: 'Multi-Tenant SaaS Auth (Mostly Clean)',
    dialect: 'postgresql',
    description: 'Well-engineered baseline schema using TIMESTAMPTZ, explicit PKs, online CONCURRENTLY indexes, and pinned SECURITY DEFINER search_path.',
    sql: `-- Well-engineered baseline migration
SET lock_timeout = '3s';
SET statement_timeout = '30s';

CREATE TABLE organizations (
  id UUID PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE memberships (
  id UUID PRIMARY KEY,
  org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  user_id UUID NOT NULL,
  role TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX CONCURRENTLY idx_memberships_org_id ON memberships (org_id);
CREATE INDEX CONCURRENTLY idx_memberships_user_id ON memberships (user_id);

-- Safe two-step check constraint
ALTER TABLE memberships
  ADD CONSTRAINT chk_membership_role CHECK (role IN ('owner', 'admin', 'member')) NOT VALID;
ALTER TABLE memberships VALIDATE CONSTRAINT chk_membership_role;

-- Safe pinned SECURITY DEFINER function
CREATE OR REPLACE FUNCTION current_org_role(p_org UUID, p_user UUID)
RETURNS TEXT
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT role FROM memberships WHERE org_id = p_org AND user_id = p_user;
$$;
`
  },
  {
    id: 'maintenance-joins',
    label: 'Legacy Schema & Blocking Maintenance',
    dialect: 'postgresql',
    description: 'Triggers QG021–QG028: RENAME COLUMN, missing lock_timeout, SERIAL, JSON vs JSONB, VACUUM FULL, Cartesian comma-join, nullable UNIQUE, and ORDER BY RANDOM().',
    sql: `-- Legacy maintenance & reporting script
CREATE TABLE events (
  id SERIAL PRIMARY KEY,
  external_ref TEXT UNIQUE,
  payload JSON,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Blocking maintenance halts all reads & writes
VACUUM FULL events;
REINDEX TABLE events;

-- Breaks active app replicas during rolling deploy
ALTER TABLE events RENAME COLUMN external_ref TO source_id;

-- Cartesian product & full random sort
SELECT a.id, b.id FROM events a, events b;
SELECT id FROM events ORDER BY RANDOM() LIMIT 5;
`
  }
];
