/**
 * QueryGuard Deterministic SQL Schema, Migration Lock & Security Analyzer
 * Zero dependencies. Runs 100% client-side in the browser.
 *
 * Implements 20 production-grade static checks (QG001–QG020),
 * PostgreSQL lock compatibility matrix, expand-and-contract rewrite patches,
 * ER graph extraction, and deny-by-default PII / DSN / secret redaction.
 */

export const LOCK_LEVELS = {
  NONE: { rank: 0, label: 'No Lock', short: 'NONE', blocksReads: false, blocksWrites: false, color: '#10b981' },
  ACCESS_SHARE: { rank: 1, label: 'ACCESS SHARE', short: 'AS', blocksReads: false, blocksWrites: false, color: '#10b981' },
  SHARE_UPDATE_EXCLUSIVE: { rank: 2, label: 'SHARE UPDATE EXCLUSIVE', short: 'SUE', blocksReads: false, blocksWrites: false, color: '#38bdf8' },
  SHARE: { rank: 3, label: 'SHARE', short: 'SHARE', blocksReads: false, blocksWrites: true, color: '#f59e0b' },
  SHARE_ROW_EXCLUSIVE: { rank: 4, label: 'SHARE ROW EXCLUSIVE', short: 'SRE', blocksReads: false, blocksWrites: true, color: '#f97316' },
  ACCESS_EXCLUSIVE: { rank: 5, label: 'ACCESS EXCLUSIVE', short: 'AE', blocksReads: true, blocksWrites: true, color: '#ef4444' }
};

export const SEVERITY_WEIGHTS = {
  CRITICAL: 18,
  HIGH: 9,
  MEDIUM: 4,
  LOW: 2
};

const SENSITIVE_COLUMN_RE = /^(email|user_email|phone|mobile|ssn|sin|tax_id|passport|card_number|pan|cvv|password|password_hash|passwd|secret|api_key|token|access_token|refresh_token|private_key|address|street|dob|birth_date|iban|routing_number|account_number)$/i;
const MONEY_COLUMN_RE = /(amount|price|cost|total|balance|fee|salary|revenue|subtotal|tax|discount|payout|usd|eur|cents|ledger_val)/i;

/**
 * Strip comments while preserving exact newlines for accurate line numbers.
 */
function stripCommentsPreserveLines(sql) {
  let out = '';
  let i = 0;
  let inSingle = false;
  let inDouble = false;
  let inDollarTag = null;

  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1];

    if (inDollarTag) {
      if (sql.startsWith(inDollarTag, i)) {
        out += inDollarTag;
        i += inDollarTag.length;
        inDollarTag = null;
        continue;
      }
      out += ch;
      i++;
      continue;
    }

    if (!inSingle && !inDouble) {
      // Dollar-quoted string start e.g. $$ or $tag$
      if (ch === '$') {
        const m = sql.slice(i).match(/^\$[A-Za-z_][A-Za-z0-9_]*\$|^\$\$/);
        if (m) {
          inDollarTag = m[0];
          out += m[0];
          i += m[0].length;
          continue;
        }
      }
      // Line comment
      if (ch === '-' && next === '-') {
        while (i < sql.length && sql[i] !== '\n') {
          out += ' ';
          i++;
        }
        continue;
      }
      // Block comment
      if (ch === '/' && next === '*') {
        out += '  ';
        i += 2;
        while (i < sql.length && !(sql[i] === '*' && sql[i + 1] === '/')) {
          out += sql[i] === '\n' ? '\n' : ' ';
          i++;
        }
        if (i < sql.length) {
          out += '  ';
          i += 2;
        }
        continue;
      }
    }

    if (ch === "'" && !inDouble) {
      if (inSingle && next === "'") {
        out += "''";
        i += 2;
        continue;
      }
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    }

    out += ch;
    i++;
  }
  return out;
}

/**
 * Split SQL text into statements with start/end character offsets and 1-based line numbers.
 */
export function splitStatements(sql) {
  const clean = stripCommentsPreserveLines(sql);
  const stmts = [];
  let start = 0;
  let i = 0;
  let inSingle = false;
  let inDouble = false;
  let inDollarTag = null;

  const pushStmt = (endIdx) => {
    const rawSlice = sql.slice(start, endIdx);
    const cleanSlice = clean.slice(start, endIdx);
    const trimmed = cleanSlice.trim();
    if (!trimmed) return;
    const leadWs = cleanSlice.length - cleanSlice.trimStart().length;
    const offset = start + leadWs;
    const line = sql.slice(0, offset).split('\n').length;
    stmts.push({
      raw: rawSlice.trim(),
      clean: trimmed,
      upper: trimmed.toUpperCase(),
      line,
      offset
    });
  };

  while (i < clean.length) {
    const ch = clean[i];
    const next = clean[i + 1];

    if (inDollarTag) {
      if (clean.startsWith(inDollarTag, i)) {
        i += inDollarTag.length;
        inDollarTag = null;
        continue;
      }
      i++;
      continue;
    }

    if (!inSingle && !inDouble && ch === '$') {
      const m = clean.slice(i).match(/^\$[A-Za-z_][A-Za-z0-9_]*\$|^\$\$/);
      if (m) {
        inDollarTag = m[0];
        i += m[0].length;
        continue;
      }
    }

    if (ch === "'" && !inDouble) {
      if (inSingle && next === "'") {
        i += 2;
        continue;
      }
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (ch === ';' && !inSingle && !inDouble) {
      pushStmt(i);
      start = i + 1;
    }
    i++;
  }
  pushStmt(clean.length);
  return stmts;
}

function unquoteIdent(name) {
  return String(name || '').trim().replace(/^["`]|["`]$/g, '').replace(/^public\./i, '').toLowerCase();
}

function lineOfPattern(text, re, baseLine = 1) {
  const m = text.match(re);
  if (!m || m.index == null) return baseLine;
  return baseLine + text.slice(0, m.index).split('\n').length - 1;
}

function splitTopLevelCommas(body) {
  const parts = [];
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let start = 0;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch === "'" && !inDouble) {
      if (inSingle && body[i + 1] === "'") { i++; continue; }
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (!inSingle && !inDouble) {
      if (ch === '(') depth++;
      else if (ch === ')') depth = Math.max(0, depth - 1);
      else if (ch === ',' && depth === 0) {
        parts.push(body.slice(start, i).trim());
        start = i + 1;
      }
    }
  }
  const tail = body.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

function extractParenBody(str, openIdx) {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = openIdx; i < str.length; i++) {
    const ch = str[i];
    if (ch === "'" && !inDouble) {
      if (inSingle && str[i + 1] === "'") { i++; continue; }
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (!inSingle && !inDouble) {
      if (ch === '(') depth++;
      else if (ch === ')') {
        depth--;
        if (depth === 0) return str.slice(openIdx + 1, i);
      }
    }
  }
  return str.slice(openIdx + 1);
}

/**
 * Redact DSNs, API keys, JWTs, emails, IPs, card/SSN-like numbers, and quoted secrets.
 * Returns { redactedSql, redactions, map } where `map` stays strictly in local sly_data.
 */
export function redactSql(sql, options = {}) {
  const preserveSchema = options.preserveSchema !== false;
  const redactions = [];
  const map = {};
  let counter = 0;

  const replaceWithTag = (match, kind, reason) => {
    counter++;
    const tag = `<REDACTED_${kind}_${counter}>`;
    map[tag] = match;
    redactions.push({ tag, kind, reason, length: match.length, preview: maskPreview(match) });
    return tag;
  };

  let out = String(sql || '');

  // 1. Database connection strings / DSNs with credentials
  out = out.replace(
    /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|mssql|sqlserver):\/\/[^\s'"`]+/gi,
    (m) => replaceWithTag(m, 'DSN', 'Database connection string / embedded credentials')
  );

  // 2. Bearer / JWT tokens
  out = out.replace(
    /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g,
    (m) => replaceWithTag(m, 'JWT', 'JSON Web Token')
  );

  // 3. Common API key prefixes (OpenAI, Anthropic, Stripe, AWS, GitHub, Slack, Google)
  out = out.replace(
    /\b(?:sk-[A-Za-z0-9_-]{16,}|pk_live_[A-Za-z0-9]{12,}|sk_live_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{20,})\b/g,
    (m) => replaceWithTag(m, 'API_KEY', 'Cloud or API secret key')
  );

  // 4. Emails
  out = out.replace(
    /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    (m) => replaceWithTag(m, 'EMAIL', 'Personal email address')
  );

  // 5. IPv4 addresses (non-0.0.0.0/127.0.0.1 version noise)
  out = out.replace(
    /\b(?!0\.0\.0\.0\b|127\.0\.0\.1\b)(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g,
    (m) => replaceWithTag(m, 'IP', 'IPv4 host address')
  );

  // 6. Card-like 13-19 digit sequences or SSN-like patterns
  out = out.replace(
    /\b\d{3}-\d{2}-\d{4}\b/g,
    (m) => replaceWithTag(m, 'SSN', 'SSN-formatted identifier')
  );
  out = out.replace(
    /\b(?:\d[ -]?){15,16}\b/g,
    (m) => replaceWithTag(m, 'CARD', 'Payment card-formatted number')
  );

  // 7. Password/secret assignments in SQL literals or SET statements
  out = out.replace(
    /((?:password|passwd|secret|api_key|token|auth_token|encryption_key)\s*(?:=|:=|:)\s*)'([^']{3,})'/gi,
    (full, prefix, val) => {
      if (val.startsWith('<REDACTED_')) return full;
      const tag = replaceWithTag(val, 'SECRET', 'Hardcoded password/secret literal');
      return `${prefix}'${tag}'`;
    }
  );

  // 8. Optional aggressive string literal scrubbing (keeps DDL/identifiers intact)
  if (!preserveSchema) {
    out = out.replace(/'([^']{2,})'/g, (full, val) => {
      if (val.startsWith('<REDACTED_')) return full;
      const tag = replaceWithTag(val, 'LITERAL', 'String literal scrubbed in strict mode');
      return `'${tag}'`;
    });
  }

  return {
    redactedSql: out,
    redactionCount: redactions.length,
    redactions,
    slyDataMap: map
  };
}

function maskPreview(str) {
  if (str.length <= 6) return '••••••';
  return `${str.slice(0, 3)}•••${str.slice(-2)}`;
}

/**
 * Full deterministic SQL analysis returning findings, score, schema ER graph,
 * lock timeline, index suggestions, safe rewrite patch, and redaction summary.
 */
export function analyzeSql(sql, options = {}) {
  const dialect = (options.dialect || 'postgresql').toLowerCase();
  const input = String(sql || '');
  const redaction = redactSql(input, { preserveSchema: options.preserveSchema !== false });
  const statements = splitStatements(input);

  const tables = new Map(); // name -> { name, columns: [], pks: Set, fks: [], line, hasPk }
  const indexes = []; // { name, table, columns: [], concurrent, unique, line }
  const findings = [];
  const lockEvents = [];
  const recommendedIndexes = [];
  const safeRewrites = [];

  const addFinding = (f) => {
    findings.push({
      id: `${f.ruleId}-${findings.length + 1}`,
      ruleId: f.ruleId,
      severity: f.severity,
      category: f.category,
      title: f.title,
      line: f.line || 1,
      lock: f.lock || 'NONE',
      snippet: (f.snippet || '').replace(/\s+/g, ' ').trim().slice(0, 140),
      impact: f.impact,
      fix: f.fix,
      patch: f.patch || ''
    });
  };

  // --- Pass 1: Extract schema (CREATE TABLE, CREATE INDEX, ALTER TABLE ADD FK/PK) ---
  let hasLockTimeout = /\bSET\s+(?:LOCAL\s+)?lock_timeout\b/i.test(input);
  let hasDdlMutation = false;

  for (const stmt of statements) {
    // CREATE TABLE
    const ctMatch = stmt.clean.match(/^CREATE\s+(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_."`]+)\s*\(/i);
    if (ctMatch) {
      const tableName = unquoteIdent(ctMatch[1]);
      const openIdx = stmt.clean.indexOf('(');
      const body = extractParenBody(stmt.clean, openIdx);
      const parts = splitTopLevelCommas(body);
      const table = {
        name: tableName,
        columns: [],
        pks: new Set(),
        fks: [],
        uniqueCols: new Set(),
        line: stmt.line,
        hasPk: false
      };

      for (const part of parts) {
        const up = part.toUpperCase().trim();
        if (/^(PRIMARY\s+KEY|CONSTRAINT\s+\S+\s+PRIMARY\s+KEY)\b/.test(up)) {
          const pkMatch = part.match(/PRIMARY\s+KEY\s*\(([^)]+)\)/i);
          if (pkMatch) {
            table.hasPk = true;
            pkMatch[1].split(',').forEach((c) => table.pks.add(unquoteIdent(c)));
          }
          continue;
        }
        if (/^(UNIQUE|CONSTRAINT\s+\S+\s+UNIQUE)\b/.test(up)) {
          const uMatch = part.match(/UNIQUE\s*\(([^)]+)\)/i);
          if (uMatch) {
            const cols = uMatch[1].split(',').map((c) => unquoteIdent(c));
            if (cols.length) table.uniqueCols.add(cols[0]);
            indexes.push({ name: `uq_${tableName}_${cols[0]}`, table: tableName, columns: cols, concurrent: true, unique: true, line: stmt.line });
          }
          continue;
        }
        if (/^(FOREIGN\s+KEY|CONSTRAINT\s+\S+\s+FOREIGN\s+KEY)\b/.test(up)) {
          const fkMatch = part.match(/FOREIGN\s+KEY\s*\(([^)]+)\)\s*REFERENCES\s+([A-Za-z0-9_."`]+)(?:\s*\(([^)]+)\))?(.*)$/i);
          if (fkMatch) {
            const col = unquoteIdent(fkMatch[1].split(',')[0]);
            const refTable = unquoteIdent(fkMatch[2]);
            const refCol = fkMatch[3] ? unquoteIdent(fkMatch[3].split(',')[0]) : 'id';
            const cascade = /ON\s+DELETE\s+CASCADE/i.test(fkMatch[4] || '');
            table.fks.push({ column: col, refTable, refCol, cascade, line: stmt.line + lineOfPattern(body, new RegExp(fkMatch[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i'), 1) - 1 });
          }
          continue;
        }
        if (/^(CHECK|CONSTRAINT\s+\S+\s+CHECK|EXCLUDE)\b/.test(up)) continue;

        // Column definition
        const colMatch = part.match(/^([A-Za-z0-9_"`]+)\s+([A-Za-z][A-Za-z0-9_]*(?:\s+WITHOUT\s+TIME\s+ZONE|\s+WITH\s+TIME\s+ZONE|\s+PRECISION|\s+VARYING)?(?:\s*\([^)]*\))?)(.*)$/i);
        if (colMatch) {
          const colName = unquoteIdent(colMatch[1]);
          const colType = colMatch[2].trim();
          const rest = colMatch[3] || '';
          const colLine = stmt.line + lineOfPattern(body, new RegExp(`\\b${colMatch[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`), 1) - 1;
          const isPk = /\bPRIMARY\s+KEY\b/i.test(rest);
          const isUnique = /\bUNIQUE\b/i.test(rest);
          const isSensitive = SENSITIVE_COLUMN_RE.test(colName);
          if (isPk) { table.hasPk = true; table.pks.add(colName); }
          if (isUnique) table.uniqueCols.add(colName);
          table.columns.push({ name: colName, type: colType, isPk, isUnique, isSensitive, notNull: /\bNOT\s+NULL\b/i.test(rest), line: colLine });

          const refMatch = rest.match(/REFERENCES\s+([A-Za-z0-9_."`]+)(?:\s*\(([^)]+)\))?/i);
          if (refMatch) {
            const refT = unquoteIdent(refMatch[1]);
            const refC = refMatch[2] ? unquoteIdent(refMatch[2]) : 'id';
            if (!table.fks.some((e) => e.column === colName && e.refTable === refT && e.refCol === refC)) {
              table.fks.push({
                column: colName,
                refTable: refT,
                refCol: refC,
                cascade: /ON\s+DELETE\s+CASCADE/i.test(rest),
                line: colLine
              });
            }
          }
          // QG023: SERIAL / BIGSERIAL legacy auto-increment
          if (/\b(SMALLSERIAL|SERIAL|BIGSERIAL)\b/i.test(colType) && dialect === 'postgresql') {
            addFinding({
              ruleId: 'QG023',
              severity: 'LOW',
              category: 'Schema Design',
              title: `Legacy ${colType.toUpperCase()} on "${tableName}.${colName}"`,
              line: colLine,
              lock: 'NONE',
              snippet: `${colName} ${colType}`,
              impact: 'SERIAL creates an implicit sequence with weaker permission isolation and non-standard DDL compared to IDENTITY columns.',
              fix: 'Use SQL-standard BIGINT GENERATED BY DEFAULT AS IDENTITY (PostgreSQL 10+).',
              patch: `${colName} BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY`
            });
          }
          // QG024: Plain JSON instead of JSONB (PG)
          if (/^JSON$/i.test(colType) && dialect === 'postgresql') {
            addFinding({
              ruleId: 'QG024',
              severity: 'LOW',
              category: 'Performance',
              title: `Plain JSON column "${tableName}.${colName}" instead of JSONB`,
              line: colLine,
              lock: 'NONE',
              snippet: `${colName} ${colType}`,
              impact: 'PostgreSQL JSON re-parses text on every read and does not support GIN indexing or containment (@>) operators.',
              fix: 'Switch to JSONB for binary storage, faster reads, and GIN index support.',
              patch: `${colName} JSONB`
            });
          }
        }
      }
      tables.set(tableName, table);
      lockEvents.push({ line: stmt.line, statement: `CREATE TABLE ${tableName}`, table: tableName, lock: 'ACCESS_EXCLUSIVE', newTableOnly: true, note: 'New table only — zero contention with existing readers/writers.' });
      continue;
    }

    // CREATE INDEX
    const idxMatch = stmt.clean.match(/^CREATE\s+(UNIQUE\s+)?INDEX\s+(CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?:([A-Za-z0-9_."`]+)\s+)?ON\s+(?:ONLY\s+)?([A-Za-z0-9_."`]+)(?:\s+USING\s+\w+)?\s*\(([^)]+)\)/i);
    if (idxMatch) {
      const unique = Boolean(idxMatch[1]);
      const concurrent = Boolean(idxMatch[2]);
      const idxName = idxMatch[3] ? unquoteIdent(idxMatch[3]) : 'unnamed_idx';
      const tableName = unquoteIdent(idxMatch[4]);
      const cols = idxMatch[5].split(',').map((c) => unquoteIdent(c.trim().split(/\s+/)[0]));
      indexes.push({ name: idxName, table: tableName, columns: cols, concurrent, unique, line: stmt.line });

      if (!concurrent && dialect === 'postgresql') {
        hasDdlMutation = true;
        const patch = stmt.raw.replace(/CREATE\s+(UNIQUE\s+)?INDEX\s+/i, 'CREATE $1INDEX CONCURRENTLY ');
        addFinding({
          ruleId: 'QG003',
          severity: 'HIGH',
          category: 'Migration Locks',
          title: `CREATE INDEX without CONCURRENTLY on "${tableName}"`,
          line: stmt.line,
          lock: 'SHARE',
          snippet: stmt.raw,
          impact: 'Acquires a SHARE lock for the entire index build, blocking all INSERT, UPDATE, and DELETE writes on the table until completion.',
          fix: 'Use CREATE INDEX CONCURRENTLY outside a transaction block so writes continue during the build.',
          patch
        });
        safeRewrites.push(patch.endsWith(';') ? patch : `${patch};`);
        lockEvents.push({ line: stmt.line, statement: `CREATE INDEX ${idxName}`, table: tableName, lock: 'SHARE', note: 'Blocks ALL writes (INSERT/UPDATE/DELETE) until index finishes.' });
      } else {
        lockEvents.push({ line: stmt.line, statement: `CREATE INDEX CONCURRENTLY ${idxName}`, table: tableName, lock: 'SHARE_UPDATE_EXCLUSIVE', note: 'Online build — allows concurrent reads and writes.' });
      }
      continue;
    }

    // ALTER TABLE
    const altMatch = stmt.clean.match(/^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([A-Za-z0-9_."`]+)\s+([\s\S]+)$/i);
    if (altMatch) {
      hasDdlMutation = true;
      const tableName = unquoteIdent(altMatch[1]);
      const action = altMatch[2].trim();

      // QG021: RENAME COLUMN / RENAME TO breaks active app replicas
      if (/\bRENAME\s+(?:COLUMN|TO)\b/i.test(action)) {
        addFinding({
          ruleId: 'QG021',
          severity: 'HIGH',
          category: 'Migration Locks',
          title: `RENAME operation on "${tableName}" breaks rolling deploys`,
          line: stmt.line,
          lock: 'ACCESS_EXCLUSIVE',
          snippet: stmt.raw,
          impact: 'Running application pods still querying the old column/table name immediately throw 42703/42P01 errors until every replica finishes restarting.',
          fix: 'Use expand-and-contract: add new name, dual-write, backfill, switch reads, then drop old name in a later release.',
          patch: `-- Avoid direct RENAME on live tables; add new column/view alias instead.`
        });
        lockEvents.push({ line: stmt.line, statement: `RENAME on ${tableName}`, table: tableName, lock: 'ACCESS_EXCLUSIVE', note: 'Breaks older app pods during rolling deploys.' });
      }

      // Track FK additions via ALTER TABLE
      const fkAdd = action.match(/ADD\s+(?:CONSTRAINT\s+([A-Za-z0-9_"`]+)\s+)?FOREIGN\s+KEY\s*\(([^)]+)\)\s*REFERENCES\s+([A-Za-z0-9_."`]+)(?:\s*\(([^)]+)\))?/i);
      if (fkAdd) {
        const cName = fkAdd[1] ? unquoteIdent(fkAdd[1]) : `fk_${tableName}_${unquoteIdent(fkAdd[2].split(',')[0])}`;
        const col = unquoteIdent(fkAdd[2].split(',')[0]);
        const refTable = unquoteIdent(fkAdd[3]);
        const refCol = fkAdd[4] ? unquoteIdent(fkAdd[4].split(',')[0]) : 'id';
        const cascade = /ON\s+DELETE\s+CASCADE/i.test(action);
        const notValid = /\bNOT\s+VALID\b/i.test(action);
        if (!tables.has(tableName)) {
          tables.set(tableName, { name: tableName, columns: [], pks: new Set(), fks: [], uniqueCols: new Set(), line: stmt.line, hasPk: true });
        }
        const tObj = tables.get(tableName);
        if (!tObj.fks.some((e) => e.column === col && e.refTable === refTable && e.refCol === refCol)) {
          tObj.fks.push({ column: col, refTable, refCol, cascade, line: stmt.line });
        }

        if (!notValid && dialect === 'postgresql') {
          const patch = `-- Step 1: fast metadata-only lock\n${stmt.raw.replace(/;?\s*$/, '')} NOT VALID;\n-- Step 2: validate without blocking writes\nALTER TABLE ${tableName} VALIDATE CONSTRAINT ${cName};`;
          addFinding({
            ruleId: 'QG004',
            severity: 'HIGH',
            category: 'Migration Locks',
            title: `ADD FOREIGN KEY without NOT VALID on "${tableName}"`,
            line: stmt.line,
            lock: 'SHARE_ROW_EXCLUSIVE',
            snippet: stmt.raw,
            impact: `Acquires SHARE ROW EXCLUSIVE locks on both "${tableName}" and "${refTable}" while scanning every existing row to validate the constraint.`,
            fix: 'Add the FK with NOT VALID first (brief lock), then run VALIDATE CONSTRAINT in a separate statement (SHARE UPDATE EXCLUSIVE — writes continue).',
            patch
          });
          safeRewrites.push(patch);
          lockEvents.push({ line: stmt.line, statement: `ADD FK ${cName}`, table: tableName, lock: 'SHARE_ROW_EXCLUSIVE', note: `Full table scan holding write-blocking lock on ${tableName} & ${refTable}.` });
        } else {
          lockEvents.push({ line: stmt.line, statement: `ADD FK ${cName} NOT VALID`, table: tableName, lock: 'SHARE_UPDATE_EXCLUSIVE', note: 'Safe two-step FK creation.' });
        }
      }

      // ADD CHECK without NOT VALID
      if (/\bADD\s+(?:CONSTRAINT\s+\S+\s+)?CHECK\s*\(/i.test(action) && !/\bNOT\s+VALID\b/i.test(action) && dialect === 'postgresql') {
        const cMatch = action.match(/CONSTRAINT\s+([A-Za-z0-9_"`]+)/i);
        const cName = cMatch ? unquoteIdent(cMatch[1]) : `chk_${tableName}`;
        const patch = `-- Step 1: brief lock\n${stmt.raw.replace(/;?\s*$/, '')} NOT VALID;\n-- Step 2: online validation\nALTER TABLE ${tableName} VALIDATE CONSTRAINT ${cName};`;
        addFinding({
          ruleId: 'QG005',
          severity: 'HIGH',
          category: 'Migration Locks',
          title: `ADD CHECK constraint without NOT VALID on "${tableName}"`,
          line: stmt.line,
          lock: 'ACCESS_EXCLUSIVE',
          snippet: stmt.raw,
          impact: 'Full table scan under ACCESS EXCLUSIVE lock blocks all SELECT, INSERT, UPDATE, and DELETE queries until validation finishes.',
          fix: 'Split into ADD CHECK ... NOT VALID followed by VALIDATE CONSTRAINT.',
          patch
        });
        safeRewrites.push(patch);
        lockEvents.push({ line: stmt.line, statement: `ADD CHECK ${cName}`, table: tableName, lock: 'ACCESS_EXCLUSIVE', note: 'Blocks ALL reads and writes during full table scan.' });
      }

      // ALTER COLUMN ... TYPE
      if (/\bALTER\s+(?:COLUMN\s+)?\S+\s+(?:SET\s+DATA\s+)?TYPE\b/i.test(action)) {
        const colM = action.match(/ALTER\s+(?:COLUMN\s+)?([A-Za-z0-9_"`]+)\s+(?:SET\s+DATA\s+)?TYPE\s+([A-Za-z][A-Za-z0-9_]*(?:\s+PRECISION|\s+VARYING|\s+WITH(?:OUT)?\s+TIME\s+ZONE)?(?:\s*\([^)]*\))?)/i);
        const col = colM ? colM[1] : 'col';
        const newType = colM ? colM[2].trim() : 'new_type';
        const patch = `-- Expand-and-Contract zero-downtime rewrite:\nALTER TABLE ${tableName} ADD COLUMN ${col}_v2 ${newType};\n-- Backfill in small batches (1k-5k rows), dual-write via app or trigger,\n-- then swap column names inside a brief lock_timeout transaction.`;
        addFinding({
          ruleId: 'QG006',
          severity: 'CRITICAL',
          category: 'Migration Locks',
          title: `ALTER COLUMN TYPE on "${tableName}.${col}" may rewrite table`,
          line: stmt.line,
          lock: 'ACCESS_EXCLUSIVE',
          snippet: stmt.raw,
          impact: 'Most type changes force a full table & index rewrite while holding ACCESS EXCLUSIVE lock, causing outages on large production tables.',
          fix: 'Use the expand-and-contract pattern: add a new column, backfill in batches, dual-write, switch reads, then drop the old column later.',
          patch
        });
        safeRewrites.push(patch);
        lockEvents.push({ line: stmt.line, statement: `ALTER COLUMN ${col} TYPE ${newType}`, table: tableName, lock: 'ACCESS_EXCLUSIVE', note: 'Full table rewrite — total read/write downtime risk!' });
      }

      // SET NOT NULL
      if (/\bSET\s+NOT\s+NULL\b/i.test(action) && dialect === 'postgresql') {
        const colM = action.match(/ALTER\s+(?:COLUMN\s+)?([A-Za-z0-9_"`]+)\s+SET\s+NOT\s+NULL/i);
        const col = colM ? colM[1] : 'col';
        const patch = `-- PG 12+ zero-downtime NOT NULL pattern:\nALTER TABLE ${tableName} ADD CONSTRAINT chk_${tableName}_${unquoteIdent(col)}_nn CHECK (${col} IS NOT NULL) NOT VALID;\nALTER TABLE ${tableName} VALIDATE CONSTRAINT chk_${tableName}_${unquoteIdent(col)}_nn;\nALTER TABLE ${tableName} ALTER COLUMN ${col} SET NOT NULL;\nALTER TABLE ${tableName} DROP CONSTRAINT chk_${tableName}_${unquoteIdent(col)}_nn;`;
        addFinding({
          ruleId: 'QG007',
          severity: 'HIGH',
          category: 'Migration Locks',
          title: `SET NOT NULL on "${tableName}.${col}" without pre-validated CHECK`,
          line: stmt.line,
          lock: 'ACCESS_EXCLUSIVE',
          snippet: stmt.raw,
          impact: 'Scanning for NULLs while holding ACCESS EXCLUSIVE lock blocks all traffic on large tables unless a validated CHECK (col IS NOT NULL) exists first (PG 12+).',
          fix: 'Add CHECK (col IS NOT NULL) NOT VALID, VALIDATE CONSTRAINT online, then promote SET NOT NULL instantaneously.',
          patch
        });
        safeRewrites.push(patch);
        lockEvents.push({ line: stmt.line, statement: `SET NOT NULL (${col})`, table: tableName, lock: 'ACCESS_EXCLUSIVE', note: 'Full scan blocks reads/writes without prior validated CHECK.' });
      }

      // ADD COLUMN ... DEFAULT volatile
      if (/\bADD\s+(?:COLUMN\s+)?\S+[\s\S]*\bDEFAULT\b/i.test(action) && /\b(gen_random_uuid|uuid_generate_v4|random|clock_timestamp|timeofday)\s*\(/i.test(action)) {
        const patch = `-- Add nullable column without volatile default first:\nALTER TABLE ${tableName} ADD COLUMN <col> <type>;\n-- Set default only for future inserts, then backfill existing rows in batches.`;
        addFinding({
          ruleId: 'QG008',
          severity: 'CRITICAL',
          category: 'Migration Locks',
          title: `ADD COLUMN with volatile DEFAULT on "${tableName}"`,
          line: stmt.line,
          lock: 'ACCESS_EXCLUSIVE',
          snippet: stmt.raw,
          impact: 'Even on PostgreSQL 11+, volatile DEFAULT functions (e.g. gen_random_uuid(), random(), clock_timestamp()) force a FULL table rewrite under ACCESS EXCLUSIVE lock.',
          fix: 'Add the column without a default, run ALTER COLUMN ... SET DEFAULT for new rows, and backfill in batches.',
          patch
        });
        safeRewrites.push(patch);
        lockEvents.push({ line: stmt.line, statement: `ADD COLUMN (volatile DEFAULT)`, table: tableName, lock: 'ACCESS_EXCLUSIVE', note: 'Volatile default forces full rewrite even on PG 11+.' });
      }

      // DROP COLUMN
      if (/\bDROP\s+COLUMN\b/i.test(action)) {
        const colM = action.match(/DROP\s+COLUMN\s+(?:IF\s+EXISTS\s+)?([A-Za-z0-9_"`]+)/i);
        const col = colM ? colM[1] : 'col';
        addFinding({
          ruleId: 'QG002',
          severity: 'CRITICAL',
          category: 'Destructive DDL',
          title: `Irreversible DROP COLUMN "${tableName}.${col}"`,
          line: stmt.line,
          lock: 'ACCESS_EXCLUSIVE',
          snippet: stmt.raw,
          impact: 'Permanently removes column data and breaks running application pods still selecting or inserting that column during rolling deploys.',
          fix: 'Deploy app code that stops referencing the column first, ignore it for one release, verify backups, then drop with a short lock_timeout.',
          patch: `SET lock_timeout = '3s';\n-- Ensure zero active queries reference "${col}" before executing:\n${stmt.raw.replace(/;?\s*$/, '')};`
        });
        lockEvents.push({ line: stmt.line, statement: `DROP COLUMN ${col}`, table: tableName, lock: 'ACCESS_EXCLUSIVE', note: 'Irreversible + breaks older app replicas during deploy.' });
      }
      continue;
    }

    // QG025: VACUUM FULL / REINDEX / CLUSTER full-table blocking maintenance
    if (/^(VACUUM\s+FULL|CLUSTER)\b/i.test(stmt.clean) || (/^REINDEX\b/i.test(stmt.clean) && !/\bCONCURRENTLY\b/i.test(stmt.clean))) {
      hasDdlMutation = true;
      addFinding({
        ruleId: 'QG025',
        severity: 'CRITICAL',
        category: 'Migration Locks',
        title: `Blocking maintenance "${stmt.clean.split(/\s+/).slice(0, 2).join(' ')}" halts all traffic`,
        line: stmt.line,
        lock: 'ACCESS_EXCLUSIVE',
        snippet: stmt.raw,
        impact: 'Acquires an ACCESS EXCLUSIVE lock while rewriting the entire table or index on disk, causing total read/write downtime.',
        fix: dialect === 'postgresql'
          ? 'Use REINDEX INDEX CONCURRENTLY (PG 12+), regular autovacuum, or pg_repack for online bloat reclamation.'
          : 'Use pt-online-schema-change or gh-ost for zero-downtime rebuilds.',
        patch: `-- Zero-downtime replacement:\nREINDEX INDEX CONCURRENTLY <index_name>;`
      });
      lockEvents.push({ line: stmt.line, statement: stmt.clean.split(/\s+/).slice(0, 2).join(' '), table: 'global', lock: 'ACCESS_EXCLUSIVE', note: 'Total read/write lock during full rewrite.' });
    }

    // QG026: Implicit Cartesian cross join (FROM a, b without WHERE/JOIN)
    if (/\bFROM\s+[A-Za-z0-9_."`]+(?:\s+(?:AS\s+)?[A-Za-z0-9_"`]+)?\s*,\s*[A-Za-z0-9_."`]+/i.test(stmt.clean) && !/\bWHERE\b/i.test(stmt.clean)) {
      addFinding({
        ruleId: 'QG026',
        severity: 'HIGH',
        category: 'Query Correctness',
        title: 'Comma-join without WHERE risks accidental Cartesian product',
        line: lineOfPattern(stmt.clean, /\bFROM\s+/i, stmt.line),
        lock: 'ACCESS_SHARE',
        snippet: stmt.raw,
        impact: 'Joining two tables with a comma and no join predicate multiplies row counts (M × N), exhausting memory and CPU.',
        fix: 'Use explicit INNER JOIN ... ON (...) syntax so missing predicates fail at parse time.',
        patch: `-- Replace comma join with explicit JOIN:\nSELECT ... FROM table_a a JOIN table_b b ON b.a_id = a.id;`
      });
    }

    // QG028: ORDER BY RANDOM() full sort
    if (/\bORDER\s+BY\s+RANDOM\s*\(\s*\)/i.test(stmt.clean) || /\bORDER\s+BY\s+RAND\s*\(\s*\)/i.test(stmt.clean)) {
      addFinding({
        ruleId: 'QG028',
        severity: 'MEDIUM',
        category: 'Performance',
        title: 'ORDER BY RANDOM() forces full-table sort O(N log N)',
        line: lineOfPattern(stmt.clean, /\bORDER\s+BY\s+RAND/i, stmt.line),
        lock: 'ACCESS_SHARE',
        snippet: stmt.raw,
        impact: 'Evaluates a random value for every row and sorts the entire table before applying LIMIT.',
        fix: 'Use TABLESAMPLE SYSTEM (1) on PostgreSQL, or pick random indexed IDs in application code.',
        patch: `-- Faster approximate sampling (PG):\nSELECT id FROM <table> TABLESAMPLE SYSTEM (1) LIMIT 10;`
      });
    }

    // DROP TABLE / TRUNCATE
    if (/^(DROP\s+TABLE|TRUNCATE)\b/i.test(stmt.clean)) {
      hasDdlMutation = true;
      addFinding({
        ruleId: 'QG002',
        severity: 'CRITICAL',
        category: 'Destructive DDL',
        title: `Destructive ${stmt.clean.split(/\s+/).slice(0, 2).join(' ')} statement`,
        line: stmt.line,
        lock: 'ACCESS_EXCLUSIVE',
        snippet: stmt.raw,
        impact: 'Permanently destroys table rows/schema under an ACCESS EXCLUSIVE lock. Cannot be rolled back easily once committed outside a transaction.',
        fix: 'Confirm point-in-time recovery backup exists, rename to _deprecated first if retiring a table, and set lock_timeout.',
        patch: `-- Safer retirement alternative:\n-- ALTER TABLE <table> RENAME TO <table>_deprecated_2026;`
      });
      lockEvents.push({ line: stmt.line, statement: stmt.clean.split(/\s+/).slice(0, 3).join(' '), table: 'global', lock: 'ACCESS_EXCLUSIVE', note: 'Irreversible destructive operation.' });
    }

    // DELETE / UPDATE without WHERE
    if (/^DELETE\s+FROM\b/i.test(stmt.clean) && !/\bWHERE\b/i.test(stmt.clean)) {
      addFinding({
        ruleId: 'QG001',
        severity: 'CRITICAL',
        category: 'Data Safety',
        title: 'DELETE statement missing WHERE clause',
        line: stmt.line,
        lock: 'SHARE_ROW_EXCLUSIVE',
        snippet: stmt.raw,
        impact: 'Deletes EVERY row in the table and generates massive WAL/bloat.',
        fix: 'Add an explicit WHERE predicate or test row count inside a transaction before executing.',
        patch: `-- Always scope deletes:\n${stmt.raw.replace(/;?\s*$/, '')} WHERE <primary_key> = <id>;`
      });
    }
    if (/^UPDATE\b/i.test(stmt.clean) && !/\bWHERE\b/i.test(stmt.clean)) {
      addFinding({
        ruleId: 'QG001',
        severity: 'CRITICAL',
        category: 'Data Safety',
        title: 'UPDATE statement missing WHERE clause',
        line: stmt.line,
        lock: 'SHARE_ROW_EXCLUSIVE',
        snippet: stmt.raw,
        impact: 'Overwrites EVERY row in the table, locking all rows and risking silent data corruption.',
        fix: 'Add a scoped WHERE predicate and batch large updates.',
        patch: `-- Always scope updates:\n${stmt.raw.replace(/;?\s*$/, '')} WHERE <primary_key> IN (...);`
      });
    }

    // NOT IN (SELECT ...)
    if (/\bNOT\s+IN\s*\(\s*SELECT\b/i.test(stmt.clean)) {
      addFinding({
        ruleId: 'QG013',
        severity: 'HIGH',
        category: 'Query Correctness',
        title: 'NOT IN (SELECT ...) NULL-semantics trap',
        line: lineOfPattern(stmt.clean, /\bNOT\s+IN\s*\(\s*SELECT\b/i, stmt.line),
        lock: 'ACCESS_SHARE',
        snippet: stmt.raw,
        impact: 'If the subquery returns even ONE NULL value, NOT IN evaluates to UNKNOWN and silently returns ZERO rows — plus optimizers cannot use an anti-join efficiently.',
        fix: 'Rewrite with NOT EXISTS (SELECT 1 FROM ... WHERE ...) which is NULL-safe and compiles to a fast anti-join.',
        patch: `-- Replace NOT IN (SELECT ...) with:\nWHERE NOT EXISTS (\n  SELECT 1 FROM <sub_table> s WHERE s.<key> = t.<key>\n)`
      });
    }

    // Leading wildcard LIKE '%...'
    if (/\bI?LIKE\s+'%[^']+'/i.test(stmt.clean)) {
      addFinding({
        ruleId: 'QG014',
        severity: 'MEDIUM',
        category: 'Performance',
        title: 'Leading-wildcard LIKE / ILIKE defeats B-Tree index',
        line: lineOfPattern(stmt.clean, /\bI?LIKE\s+'%[^']+'/i, stmt.line),
        lock: 'ACCESS_SHARE',
        snippet: stmt.raw,
        impact: 'A leading % forces a sequential scan across the entire table on every query.',
        fix: 'Use pg_trgm GIN index for substring matching, Full-Text Search (tsvector), or switch to a prefix search.',
        patch: `-- Enable trigram search for fast ILIKE '%term%':\nCREATE EXTENSION IF NOT EXISTS pg_trgm;\nCREATE INDEX CONCURRENTLY idx_trgm_col ON <table> USING gin (<col> gin_trgm_ops);`
      });
    }

    // SELECT *
    if (/\bSELECT\s+(?:DISTINCT\s+)?\*\s+FROM\b/i.test(stmt.clean) && !/COUNT\s*\(\s*\*\s*\)/i.test(stmt.clean)) {
      addFinding({
        ruleId: 'QG015',
        severity: 'MEDIUM',
        category: 'Performance',
        title: 'SELECT * prevents index-only scans & leaks new columns',
        line: lineOfPattern(stmt.clean, /\bSELECT\s+(?:DISTINCT\s+)?\*\s+FROM\b/i, stmt.line),
        lock: 'ACCESS_SHARE',
        snippet: stmt.raw,
        impact: 'Transfers unneeded large columns/PII over the network, blocks covering index-only scans, and breaks consumers or views when columns change.',
        fix: 'List only the exact columns required by the caller.',
        patch: `-- Replace SELECT * with explicit column projection:\nSELECT id, status, created_at FROM <table> ...`
      });
    }

    // High OFFSET pagination
    const offM = stmt.clean.match(/\bOFFSET\s+(\d+)/i);
    if (offM && Number(offM[1]) >= 100) {
      addFinding({
        ruleId: 'QG016',
        severity: 'MEDIUM',
        category: 'Performance',
        title: `Deep OFFSET ${offM[1]} pagination degrades O(N)`,
        line: lineOfPattern(stmt.clean, /\bOFFSET\s+\d+/i, stmt.line),
        lock: 'ACCESS_SHARE',
        snippet: stmt.raw,
        impact: `Database must scan and discard ${Number(offM[1]).toLocaleString()} rows before returning a single result, spiking CPU and latency.`,
        fix: 'Switch to keyset (cursor) pagination using WHERE (created_at, id) < ($1, $2) ORDER BY created_at DESC, id DESC LIMIT N.',
        patch: `-- Keyset pagination (constant time O(log N)):\nWHERE (created_at, id) < (:last_created_at, :last_id)\nORDER BY created_at DESC, id DESC\nLIMIT 50;`
      });
    }

    // SECURITY DEFINER missing SET search_path
    if (/\bSECURITY\s+DEFINER\b/i.test(stmt.clean) && !/\bSET\s+search_path\b/i.test(stmt.clean)) {
      addFinding({
        ruleId: 'QG017',
        severity: 'CRITICAL',
        category: 'Security',
        title: 'SECURITY DEFINER function missing pinned search_path',
        line: lineOfPattern(stmt.clean, /\bSECURITY\s+DEFINER\b/i, stmt.line),
        lock: 'NONE',
        snippet: stmt.raw,
        impact: 'Classic PostgreSQL privilege-escalation CVE pattern: an attacker can shadow operators or tables in a writable schema to execute arbitrary code as the function owner.',
        fix: 'Always pin SET search_path = pg_catalog, public (or a dedicated schema) directly on every SECURITY DEFINER function.',
        patch: `-- Add pinned search_path immediately after SECURITY DEFINER:\nSECURITY DEFINER\nSET search_path = pg_catalog, public`
      });
    }

    // SQL Injection dynamic string concat / template interpolation
    if (/\bEXECUTE\s+format\s*\([^)]*%s/i.test(stmt.clean) || /\+\s*['"]?\s*\$\{[^}]+\}/.test(stmt.raw) || /['"]\s*\|\|\s*[a-z_][a-z0-9_]*\s*\|\|\s*['"]/i.test(stmt.clean)) {
      addFinding({
        ruleId: 'QG018',
        severity: 'CRITICAL',
        category: 'Security',
        title: 'Dynamic SQL string concatenation / unsafe format(%s)',
        line: stmt.line,
        lock: 'NONE',
        snippet: stmt.raw,
        impact: 'Unsanitized string interpolation inside dynamic SQL enables SQL injection (authentication bypass, data exfiltration, or RCE).',
        fix: 'Use parameterized queries ($1, $2) or format(%I, %L) for identifiers and literals inside PL/pgSQL EXECUTE.',
        patch: `-- Safe PL/pgSQL dynamic SQL:\nEXECUTE format('SELECT id FROM %I WHERE status = %L', tbl_name, status_val);`
      });
    }
  }

  // --- Pass 2: Schema-level checks (missing PK, float money, timestamp, missing FK index, cascade) ---
  for (const table of tables.values()) {
    if (!table.hasPk && table.columns.length > 0) {
      addFinding({
        ruleId: 'QG020',
        severity: 'MEDIUM',
        category: 'Schema Design',
        title: `Table "${table.name}" has no PRIMARY KEY`,
        line: table.line,
        lock: 'NONE',
        snippet: `CREATE TABLE ${table.name} (...)`,
        impact: 'Breaks logical replication, UPSERT/ON CONFLICT deduplication, ORM identity tracking, and safe row-level deletes.',
        fix: 'Add an explicit PRIMARY KEY (e.g. id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY or UUID PRIMARY KEY).',
        patch: `ALTER TABLE ${table.name} ADD COLUMN id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY;`
      });
    }

    for (const col of table.columns) {
      if (MONEY_COLUMN_RE.test(col.name) && /^(FLOAT|FLOAT4|FLOAT8|DOUBLE|DOUBLE\s+PRECISION|REAL)\b/i.test(col.type)) {
        addFinding({
          ruleId: 'QG011',
          severity: 'HIGH',
          category: 'Schema Design',
          title: `Floating-point money column "${table.name}.${col.name}" (${col.type})`,
          line: col.line,
          lock: 'NONE',
          snippet: `${col.name} ${col.type}`,
          impact: 'IEEE-754 floating-point arithmetic introduces silent rounding drift (e.g. 0.1 + 0.2 = 0.30000000000000004), corrupting ledgers and invoices.',
          fix: 'Use exact NUMERIC(18, 2) / NUMERIC(18, 4) or integer minor units (e.g. amount_cents BIGINT).',
          patch: `${col.name} NUMERIC(18, 2) NOT NULL -- exact decimal arithmetic`
        });
      }
      if (/^TIMESTAMP\b/i.test(col.type) && !/WITH\s+TIME\s+ZONE/i.test(col.type)) {
        addFinding({
          ruleId: 'QG012',
          severity: 'LOW',
          category: 'Schema Design',
          title: `Timezone-naive TIMESTAMP on "${table.name}.${col.name}"`,
          line: col.line,
          lock: 'NONE',
          snippet: `${col.name} ${col.type}`,
          impact: 'Stores wall-clock time without UTC offset, causing DST bugs and inconsistent timestamps across distributed servers or regions.',
          fix: 'Use TIMESTAMPTZ (timestamp with time zone) to store instants unambiguously in UTC.',
          patch: `${col.name} TIMESTAMPTZ NOT NULL DEFAULT now()`
        });
      }
    }

    // Check FK indexes & CASCADE blast radius
    for (const fk of table.fks) {
      const coveredByPk = table.pks.has(fk.column) && table.pks.size === 1;
      const coveredByUnique = table.uniqueCols.has(fk.column);
      const coveredByIdx = indexes.some(
        (idx) => idx.table === table.name && idx.columns[0] === fk.column
      );
      fk.indexed = coveredByPk || coveredByUnique || coveredByIdx;

      if (!fk.indexed) {
        const recIdx = `CREATE INDEX CONCURRENTLY idx_${table.name}_${fk.column} ON ${table.name} (${fk.column});`;
        recommendedIndexes.push(recIdx);
        addFinding({
          ruleId: 'QG009',
          severity: 'HIGH',
          category: 'Performance',
          title: `Missing index on foreign key "${table.name}.${fk.column}" → "${fk.refTable}"`,
          line: fk.line,
          lock: 'SHARE',
          snippet: `${fk.column} REFERENCES ${fk.refTable}(${fk.refCol})`,
          impact: `PostgreSQL does NOT auto-index foreign keys. Parent DELETE/UPDATE on "${fk.refTable}" triggers a full sequential scan of "${table.name}", causing severe contention and slow JOINs.`,
          fix: `Add a leading B-Tree index concurrently on "${table.name}(${fk.column})".`,
          patch: recIdx
        });
      }

      if (fk.cascade) {
        addFinding({
          ruleId: 'QG010',
          severity: 'MEDIUM',
          category: 'Data Safety',
          title: `ON DELETE CASCADE on "${table.name}.${fk.column}" → "${fk.refTable}"`,
          line: fk.line,
          lock: 'NONE',
          snippet: `REFERENCES ${fk.refTable}(${fk.refCol}) ON DELETE CASCADE`,
          impact: `Deleting one row in "${fk.refTable}" silently wipes all dependent rows in "${table.name}" (and any downstream cascades) — catastrophic for financial/audit tables.`,
          fix: 'Prefer ON DELETE RESTRICT for ledger/audit data, or soft-delete with explicit archival jobs.',
          patch: `REFERENCES ${fk.refTable}(${fk.refCol}) ON DELETE RESTRICT`
        });
      }
    }
  }

  // --- Pass 3: Migration Lock Timeout Check (QG022) ---
  if (hasDdlMutation && !hasLockTimeout && dialect === 'postgresql') {
    addFinding({
      ruleId: 'QG022',
      severity: 'HIGH',
      category: 'Migration Locks',
      title: 'DDL migration missing SET lock_timeout safety guard',
      line: 1,
      lock: 'NONE',
      snippet: 'Missing SET lock_timeout / SET statement_timeout header',
      impact: 'Without lock_timeout, an ALTER TABLE waiting on a single slow SELECT creates a lock queue that blocks EVERY subsequent read and write on the table — causing a cascading outage.',
      fix: "Prepend SET lock_timeout = '3s'; and SET statement_timeout = '30s'; at the top of every migration transaction so stuck migrations fail fast instead of taking production down.",
      patch: "SET lock_timeout = '3s';\nSET statement_timeout = '30s';"
    });
  }

  // --- Pass 4: Nullable UNIQUE semantics trap (QG027) ---
  for (const table of tables.values()) {
    for (const col of table.columns) {
      if (col.isUnique && !col.notNull && !col.isPk && dialect === 'postgresql') {
        addFinding({
          ruleId: 'QG027',
          severity: 'LOW',
          category: 'Schema Design',
          title: `Nullable UNIQUE column "${table.name}.${col.name}" allows duplicate NULLs`,
          line: col.line,
          lock: 'NONE',
          snippet: `${col.name} ${col.type} UNIQUE`,
          impact: 'In standard SQL, NULL != NULL, so multiple rows with NULL values are permitted unless NULLS NOT DISTINCT (PG 15+) or NOT NULL is specified.',
          fix: 'Add NOT NULL if required, or use UNIQUE NULLS NOT DISTINCT (PostgreSQL 15+) if only one NULL row should exist.',
          patch: `${col.name} ${col.type} NOT NULL UNIQUE`
        });
      }
    }
  }

  // --- Pass 5: PII / DSN / Secret leaks ---
  if (redaction.redactionCount > 0) {
    const kinds = [...new Set(redaction.redactions.map((r) => r.kind))].join(', ');
    addFinding({
      ruleId: 'QG019',
      severity: 'CRITICAL',
      category: 'Privacy & Secrets',
      title: `${redaction.redactionCount} sensitive literal(s) detected (${kinds})`,
      line: 1,
      lock: 'NONE',
      snippet: `Detected: ${redaction.redactions.slice(0, 3).map((r) => `${r.kind}:${r.preview}`).join(', ')}`,
      impact: 'Embedded DSNs, API keys, JWTs, or PII inside SQL files leak to git history, logs, and third-party AI tools. QueryGuard has quarantined them inside browser-local sly_data.',
      fix: 'Move credentials to environment variables / secret managers and share only the redacted SQL payload.',
      patch: '-- Use environment references / parameterized bindings instead of literal secrets.'
    });
  }

  // --- Compute Risk Score (0 = disastrous, 100 = production-ready) ---
  let penalty = 0;
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    penalty += SEVERITY_WEIGHTS[f.severity] || 0;
  }
  const score = Math.max(0, Math.min(100, 100 - penalty));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';
  const verdict = score >= 85 ? 'PASS' : score >= 55 ? 'CAUTION' : 'BLOCK';

  // --- Build ER Graph representation ---
  const nodes = [];
  const edges = [];
  for (const table of tables.values()) {
    nodes.push({
      id: table.name,
      columns: table.columns,
      hasPk: table.hasPk,
      sensitiveCount: table.columns.filter((c) => c.isSensitive).length,
      missingFkCount: table.fks.filter((fk) => !fk.indexed).length,
      line: table.line
    });
    for (const fk of table.fks) {
      if (!tables.has(fk.refTable)) {
        // Add external ghost node so graph stays complete
        if (!nodes.some((n) => n.id === fk.refTable)) {
          nodes.push({ id: fk.refTable, columns: [], hasPk: true, external: true, sensitiveCount: 0, missingFkCount: 0, line: fk.line });
        }
      }
      edges.push({
        from: table.name,
        to: fk.refTable,
        column: fk.column,
        refCol: fk.refCol,
        indexed: fk.indexed,
        cascade: fk.cascade
      });
    }
  }

  const maxLockRank = lockEvents
    .filter((e) => !e.newTableOnly)
    .reduce((m, e) => Math.max(m, (LOCK_LEVELS[e.lock] || LOCK_LEVELS.NONE).rank), 0);
  const peakLock = Object.keys(LOCK_LEVELS).find((k) => LOCK_LEVELS[k].rank === maxLockRank) || 'NONE';

  return {
    dialect,
    statementCount: statements.length,
    score,
    grade,
    verdict,
    counts,
    peakLock,
    peakLockInfo: LOCK_LEVELS[peakLock],
    findings,
    lockEvents,
    recommendedIndexes,
    safeRewrites,
    graph: { nodes, edges },
    redaction: {
      redactionCount: redaction.redactionCount,
      redactions: redaction.redactions,
      redactedSql: redaction.redactedSql
    },
    // Internal sly_data — callers MUST NOT forward outside the browser without explicit consent
    _slyData: {
      raw_sql: input,
      redaction_map: redaction.slyDataMap
    }
  };
}

/**
 * Generate a clean, ready-to-paste Markdown PR review checklist from an analysis result.
 */
export function buildMarkdownChecklist(result, meta = {}) {
  const lines = [
    `# QueryGuard SQL Audit Report`,
    ``,
    `- **Score:** ${result.score}/100 (Grade **${result.grade}** — \`${result.verdict}\`)`,
    `- **Dialect:** \`${result.dialect}\` · **Statements:** ${result.statementCount} · **Peak Lock:** \`${result.peakLockInfo.label}\``,
    `- **Findings:** ${result.counts.CRITICAL} Critical · ${result.counts.HIGH} High · ${result.counts.MEDIUM} Medium · ${result.counts.LOW} Low`,
    `- **Privacy Quarantine:** ${result.redaction.redactionCount} secret/PII literal(s) redacted locally (never sent to external peers)`,
    meta.digest ? `- **SHA-256 Digest:** \`${meta.digest}\`` : '',
    ``,
    `## Findings & Required Fixes`,
    ``
  ].filter(Boolean);

  if (!result.findings.length) {
    lines.push(`No static hazards detected. Proceed with standard staging benchmark verification.`);
  } else {
    for (const f of result.findings) {
      lines.push(`- [ ] **[${f.severity}] ${f.ruleId} (Line ${f.line})** — ${f.title}`);
      lines.push(`  - *Impact:* ${f.impact}`);
      lines.push(`  - *Fix:* ${f.fix}`);
    }
  }

  if (result.recommendedIndexes.length) {
    lines.push(``, `## Recommended Online Indexes`, ``, '```sql', ...result.recommendedIndexes, '```');
  }

  lines.push(``, `---`, `*Generated locally in browser by QueryGuard (Open Agentic Web MVP Profile 0.3). Zero raw SQL left the device.*`);
  return lines.join('\n');
}
