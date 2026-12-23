# QueryGuard — Open Agentic SQL Audit & Zero-Downtime Migration Studio

> Privacy-first, zero-backend **Open Agentic Web (MVP Profile 0.3)** studio for auditing SQL schemas, PostgreSQL migration lock hazards, missing foreign-key indexes, SQL injection sinks, and PII/DSN redaction directly in the browser.

Built for the **[Open Agentic Web Challenge](https://cognizant-agenticweb.devpost.com/)** (Cognizant AI Lab).

---

## Why QueryGuard?

Teams cannot paste production database schemas, DSNs, API keys, or tenant data into hosted cloud AI tools. QueryGuard flips the model:

1. **Deterministic code decides; the model explains.** Pure JavaScript static analysis runs **28 production-grade rules (`QG001`–`QG028`)** inside the browser tab with zero server calls and zero AI key required.
2. **Deny-by-default `sly_data` privacy quarantine.** Connection strings (`postgres://...`), JWTs, API keys, emails, IPv4 addresses, SSNs, card numbers, and hardcoded secrets are scrubbed *before* any optional BYOK LLM call or peer interaction.
3. **Interactive Schema ER Graph & Lock Matrix.** Pure-SVG ER dependency diagram flags missing foreign-key indexes (`dashed amber`) and `ON DELETE CASCADE` blast radius (`crimson`), paired with a chronological PostgreSQL lock conflict matrix (`ACCESS EXCLUSIVE`, `SHARE ROW EXCLUSIVE`, `SHARE`, `SHARE UPDATE EXCLUSIVE`).
4. **Tamper-evident Web Crypto Receipts.** Seals canonical, secret-free JSON audit receipts signed with **SHA-256 + ECDSA P-256** behind a runtime-owned write confirmation dialog—including a live 1-byte tamper detector.
5. **Reusable Ecosystem Component & Action Bridge.** Ships a zero-dependency `<queryguard-badge>` Web Component, a ready-to-copy GitHub Actions CI gate, and a read-only `MessageChannel` Action Bridge (`./bridge/action-bridge.html`) callable by any Open Agentic Website.

---

## Open Agentic Web (MVP Profile 0.3) Architecture

| Artifact | Purpose |
|---|---|
| `agent-manifest.json` | Public manifest declaring the `queryguard` network, `queryguard_architect` front agent, closed `peer_policy`, `llm_router` (Otari default + BYOK), and `actions` bridge. |
| `queryguard.network.json` | Resolved, data-only **4-agent Neuro SAN network** (`queryguard_architect`, `migration_lock_auditor`, `index_perf_optimizer`, `sql_security_reviewer`) with deny-by-default `private_context`. |
| `queryguard.hocon` | Canonical HOCON authoring source matching the resolved JSON graph. |
| `links.json` | Peer-network link map (`version: 1`). |
| `.well-known/agent-card.json` | A2A discovery Agent Card. |
| `.well-known/nsdeploy/site.json` | Optional nsDeploy site discovery metadata. |
| `bridge/action-bridge.html` | Sandboxed `MessageChannel` cross-origin Action Bridge exposing 3 read-only actions (`audit_sql_schema`, `analyze_migration_locks`, `redact_sql_payload`); writes fail closed. |
| `runtime/queryguard-runtime.js` | Standards-conforming browser runtime enforcing graph validation, cycle/budget checks, consent gates, user-owned write confirmations, `sly_data` isolation, and BYOK router-only key handling. |
| `_headers` | Static hosting CORS (`Access-Control-Allow-Origin: *`) & security headers for Cloudflare Pages / Netlify. |

---

## 28 Deterministic Rules (`QG001`–`QG028`)

- **Data Safety & Destructive DDL:** `QG001` (`DELETE`/`UPDATE` missing `WHERE`), `QG002` (`DROP TABLE`/`DROP COLUMN`/`TRUNCATE`), `QG010` (`ON DELETE CASCADE`)
- **Zero-Downtime Migration Locks:** `QG003` (`CREATE INDEX` without `CONCURRENTLY`), `QG004` (`ADD FOREIGN KEY` without `NOT VALID`), `QG005` (`ADD CHECK` without `NOT VALID`), `QG006` (`ALTER COLUMN TYPE` table rewrite), `QG007` (`SET NOT NULL` without pre-validated `CHECK`), `QG008` (`ADD COLUMN ... DEFAULT` volatile function), `QG021` (`RENAME` breaking rolling deploys), `QG022` (missing `SET lock_timeout`), `QG025` (`VACUUM FULL` / `REINDEX` / `CLUSTER`)
- **Performance & Schema Design:** `QG009` (Missing FK index), `QG011` (`FLOAT`/`DOUBLE` money column), `QG012` (timezone-naive `TIMESTAMP`), `QG013` (`NOT IN (SELECT ...)` NULL trap), `QG014` (leading-wildcard `LIKE '%...'`), `QG015` (`SELECT *`), `QG016` (deep `OFFSET` pagination), `QG020` (missing `PRIMARY KEY`), `QG023` (legacy `SERIAL`/`BIGSERIAL`), `QG024` (plain `JSON` vs `JSONB`), `QG026` (Cartesian comma-join), `QG027` (nullable `UNIQUE` trap), `QG028` (`ORDER BY RANDOM()`)
- **Security & Privacy:** `QG017` (`SECURITY DEFINER` missing `SET search_path`), `QG018` (dynamic SQL injection / `format(%s)`), `QG019` (embedded DSN / API key / JWT / email / IP / SSN / card literal)

## Additional Studio Tools
- **PostgreSQL `EXPLAIN (FORMAT JSON)` Plan Analyzer** with flame-bar execution timing, `Seq Scan` filter-discard alerts, disk-spill detection, and row-estimate mismatch warnings.
- **Interactive Draggable SVG ER Diagram** with FK index/cascade highlighting.
- **Schema Drift & Breaking-Change PR Diff Comparator** (`base.sql` vs `pr.sql`).
- **Hardened `.sql` Patch & Standalone Printable HTML Audit Report** exports.
- **Persistent Browser-Local Audit History Vault** (secret-free) + **14-check MVP Profile 0.3 Conformance Self-Test** + **Consent-Gated External Peer Manifest Probe**.

---

## Run Locally

No build step or dependencies required. Serve the folder over HTTP:

```bash
# Python
python -m http.server 8787

# Or PowerShell (Windows)
pwsh -File ./serve.ps1
```

Open `http://127.0.0.1:8787/`.

## License

MIT — see [LICENSE](./LICENSE).
