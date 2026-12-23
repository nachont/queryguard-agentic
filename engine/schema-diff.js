/**
 * Browser-native SQL Schema Drift & Breaking-Change Diff Engine.
 * Compares a baseline schema (base.sql) against a proposed PR schema (pr.sql).
 */
import { analyzeSql } from './sql-analyzer.js';

export function diffSchemas(baseSql, prSql, dialect = 'postgresql') {
  const base = analyzeSql(baseSql, { dialect });
  const pr = analyzeSql(prSql, { dialect });

  const baseTables = new Map(base.graph.nodes.filter((n) => !n.external).map((n) => [n.id, n]));
  const prTables = new Map(pr.graph.nodes.filter((n) => !n.external).map((n) => [n.id, n]));

  const changes = [];

  for (const [name, bt] of baseTables) {
    if (!prTables.has(name)) {
      changes.push({ severity: 'CRITICAL', kind: 'TABLE_DROPPED', target: name, detail: `Table "${name}" exists in base schema but was dropped in PR schema.` });
      continue;
    }
    const pt = prTables.get(name);
    const bCols = new Map(bt.columns.map((c) => [c.name, c]));
    const pCols = new Map(pt.columns.map((c) => [c.name, c]));

    for (const [colName, bc] of bCols) {
      if (!pCols.has(colName)) {
        changes.push({ severity: 'CRITICAL', kind: 'COLUMN_DROPPED', target: `${name}.${colName}`, detail: `Dropped column "${name}.${colName}" (${bc.type}). Breaks active readers/writers during rolling deploy.` });
      } else {
        const pc = pCols.get(colName);
        if (bc.type.toUpperCase() !== pc.type.toUpperCase()) {
          changes.push({ severity: 'HIGH', kind: 'TYPE_CHANGED', target: `${name}.${colName}`, detail: `Type changed from ${bc.type} → ${pc.type}. May trigger ACCESS EXCLUSIVE table rewrite.` });
        }
        if (!bc.notNull && pc.notNull) {
          changes.push({ severity: 'HIGH', kind: 'NOT_NULL_ADDED', target: `${name}.${colName}`, detail: `Tightened to NOT NULL on existing column. Backfill NULLs & validate CHECK first.` });
        }
      }
    }

    for (const [colName, pc] of pCols) {
      if (!bCols.has(colName)) {
        changes.push({ severity: pc.notNull ? 'HIGH' : 'LOW', kind: 'COLUMN_ADDED', target: `${name}.${colName}`, detail: `Added column "${name}.${colName}" (${pc.type}${pc.notNull ? ' NOT NULL' : ''}).` });
      }
    }
  }

  for (const [name, pt] of prTables) {
    if (!baseTables.has(name)) {
      changes.push({ severity: 'LOW', kind: 'TABLE_ADDED', target: name, detail: `Added new table "${name}" with ${pt.columns.length} column(s).` });
    }
  }

  const baseRuleSet = new Set(base.findings.map((f) => `${f.ruleId}:${f.title}`));
  const newFindings = pr.findings.filter((f) => !baseRuleSet.has(`${f.ruleId}:${f.title}`));

  return {
    baseScore: base.score,
    prScore: pr.score,
    scoreDelta: pr.score - base.score,
    baseGrade: base.grade,
    prGrade: pr.grade,
    changes,
    newFindingsCount: newFindings.length,
    newFindings
  };
}
