/**
 * QueryGuard local site-actions registration module (MVP Profile 0.3).
 * Exposes typed capabilities with JSON Schemas and explicit effect classifications.
 */
import { analyzeSql, redactSql } from './engine/sql-analyzer.js';
import { sealAuditReceipt } from './engine/crypto-receipt.js';

export function createSiteActions({ getCurrentSql, getCurrentDialect, onReceiptSealed }) {
  return {
    audit_sql_schema: {
      name: 'audit_sql_schema',
      effect: 'read',
      purpose: 'Analyze SQL DDL, migrations, or queries locally and return deterministic risk score, findings, indexes, and ER graph (raw SQL never leaves the tab).',
      inputSchema: {
        type: 'object',
        properties: {
          sql: { type: 'string', description: 'Optional SQL override; defaults to current editor content.' },
          dialect: { type: 'string', enum: ['postgresql', 'mysql', 'sqlite'] }
        }
      },
      handler: async (args = {}) => {
        const sql = args.sql != null ? String(args.sql) : getCurrentSql();
        const dialect = args.dialect || getCurrentDialect();
        const res = analyzeSql(sql, { dialect });
        // Strip internal _slyData before returning across action boundary
        const { _slyData, ...safeResult } = res;
        return safeResult;
      }
    },

    analyze_migration_locks: {
      name: 'analyze_migration_locks',
      effect: 'read',
      purpose: 'Inspect DDL statements for PostgreSQL lock contention and emit zero-downtime expand-and-contract rewrites.',
      inputSchema: {
        type: 'object',
        properties: {
          sql: { type: 'string' },
          dialect: { type: 'string', enum: ['postgresql', 'mysql', 'sqlite'] }
        }
      },
      handler: async (args = {}) => {
        const sql = args.sql != null ? String(args.sql) : getCurrentSql();
        const dialect = args.dialect || getCurrentDialect();
        const res = analyzeSql(sql, { dialect });
        return {
          dialect: res.dialect,
          peakLock: res.peakLock,
          peakLockInfo: res.peakLockInfo,
          lockEvents: res.lockEvents,
          safeRewrites: res.safeRewrites,
          lockFindings: res.findings.filter((f) => f.category === 'Migration Locks' || f.category === 'Destructive DDL')
        };
      }
    },

    redact_sql_payload: {
      name: 'redact_sql_payload',
      effect: 'read',
      purpose: 'Scrub DSNs, API keys, JWTs, emails, IPs, SSNs, cards, and hardcoded secrets from SQL before sharing with any external model or peer.',
      inputSchema: {
        type: 'object',
        properties: {
          sql: { type: 'string' },
          preserveSchema: { type: 'boolean' }
        }
      },
      handler: async (args = {}) => {
        const sql = args.sql != null ? String(args.sql) : getCurrentSql();
        const r = redactSql(sql, { preserveSchema: args.preserveSchema !== false });
        // Never return slyDataMap across tool boundary
        return {
          redactedSql: r.redactedSql,
          redactionCount: r.redactionCount,
          redactions: r.redactions
        };
      }
    },

    save_audit_receipt: {
      name: 'save_audit_receipt',
      effect: 'write',
      purpose: 'Seal a secret-free SHA-256 + ECDSA P-256 audit receipt for the current SQL analysis and store it in browser-local history.',
      inputSchema: {
        type: 'object',
        properties: {
          label: { type: 'string', description: 'Short label for the pull request or migration.' }
        }
      },
      handler: async (args = {}) => {
        const res = analyzeSql(getCurrentSql(), { dialect: getCurrentDialect() });
        const receipt = await sealAuditReceipt(res);
        if (args.label) receipt.label = String(args.label).slice(0, 80);
        if (onReceiptSealed) onReceiptSealed(receipt);
        return {
          receipt_id: receipt.receipt_id,
          sha256: receipt.sha256,
          score: receipt.payload.score,
          grade: receipt.payload.grade,
          verdict: receipt.payload.verdict
        };
      }
    }
  };
}
