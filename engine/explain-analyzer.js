/**
 * PostgreSQL EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) Query Plan Analyzer
 * Runs 100% locally in the browser with zero dependencies.
 */

export const SAMPLE_EXPLAIN_JSON = JSON.stringify([
  {
    "Plan": {
      "Node Type": "Limit",
      "Startup Cost": 18421.40,
      "Total Cost": 18421.52,
      "Plan Rows": 50,
      "Actual Startup Time": 812.44,
      "Actual Total Time": 812.51,
      "Actual Rows": 50,
      "Actual Loops": 1,
      "Plans": [
        {
          "Node Type": "Sort",
          "Parent Relationship": "Outer",
          "Sort Key": ["orders.created_at DESC"],
          "Sort Method": "external merge  Disk",
          "Sort Space Used": 24576,
          "Sort Space Type": "Disk",
          "Startup Cost": 18421.40,
          "Total Cost": 18695.10,
          "Plan Rows": 109480,
          "Actual Startup Time": 812.11,
          "Actual Total Time": 812.39,
          "Actual Rows": 50,
          "Actual Loops": 1,
          "Plans": [
            {
              "Node Type": "Hash Join",
              "Parent Relationship": "Outer",
              "Join Type": "Inner",
              "Hash Cond": "(orders.customer_id = customers.id)",
              "Startup Cost": 2410.00,
              "Total Cost": 13910.00,
              "Plan Rows": 109480,
              "Actual Startup Time": 28.40,
              "Actual Total Time": 688.70,
              "Actual Rows": 98210,
              "Actual Loops": 1,
              "Plans": [
                {
                  "Node Type": "Seq Scan",
                  "Parent Relationship": "Outer",
                  "Relation Name": "orders",
                  "Alias": "orders",
                  "Filter": "(tracking_code ~~* '%99482'::text)",
                  "Rows Removed by Filter": 841290,
                  "Startup Cost": 0.00,
                  "Total Cost": 9200.00,
                  "Plan Rows": 980,
                  "Actual Startup Time": 0.09,
                  "Actual Total Time": 512.18,
                  "Actual Rows": 98210,
                  "Actual Loops": 1
                },
                {
                  "Node Type": "Hash",
                  "Parent Relationship": "Inner",
                  "Startup Cost": 1410.00,
                  "Total Cost": 1410.00,
                  "Plan Rows": 42000,
                  "Actual Startup Time": 27.90,
                  "Actual Total Time": 27.91,
                  "Actual Rows": 42000,
                  "Actual Loops": 1,
                  "Plans": [
                    {
                      "Node Type": "Seq Scan",
                      "Parent Relationship": "Outer",
                      "Relation Name": "customers",
                      "Alias": "customers",
                      "Startup Cost": 0.00,
                      "Total Cost": 1410.00,
                      "Plan Rows": 42000,
                      "Actual Startup Time": 0.03,
                      "Actual Total Time": 14.20,
                      "Actual Rows": 42000,
                      "Actual Loops": 1
                    }
                  ]
                }
              ]
            }
          ]
        }
      ]
    },
    "Planning Time": 1.42,
    "Execution Time": 813.09
  }
], null, 2);

export function analyzeExplainJson(rawJson) {
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    return { ok: false, error: `Invalid JSON: ${err.message}` };
  }

  const root = Array.isArray(parsed) ? parsed[0] : parsed;
  const plan = root?.Plan;
  if (!plan) {
    return { ok: false, error: 'Missing top-level "Plan" object (expected PostgreSQL EXPLAIN (FORMAT JSON)).' };
  }

  const nodes = [];
  const hazards = [];
  const maxTime = Math.max(plan['Actual Total Time'] || 0, root['Execution Time'] || 0, 1);
  const maxCost = Math.max(plan['Total Cost'] || 0, 1);

  const walk = (n, depth) => {
    const nodeType = n['Node Type'] || 'Unknown';
    const rel = n['Relation Name'] || n['Index Name'] || '';
    const actualTime = n['Actual Total Time'] ?? null;
    const totalCost = n['Total Cost'] ?? 0;
    const planRows = n['Plan Rows'] ?? 0;
    const actualRows = n['Actual Rows'] ?? null;
    const loops = n['Actual Loops'] ?? 1;
    const removed = n['Rows Removed by Filter'] ?? 0;
    const sortSpaceType = n['Sort Space Type'] || '';
    const sortSpaceKb = n['Sort Space Used'] || 0;

    const totalExecMs = actualTime != null ? actualTime * loops : null;
    const timePct = totalExecMs != null ? Math.min(100, Math.round((totalExecMs / maxTime) * 100)) : Math.min(100, Math.round((totalCost / maxCost) * 100));

    const flags = [];

    if (nodeType === 'Seq Scan' && (removed >= 5000 || (actualRows || planRows) >= 20000)) {
      flags.push({ severity: 'HIGH', text: `Seq Scan on ${rel || 'table'} (${removed.toLocaleString()} rows discarded)` });
      hazards.push({
        severity: 'HIGH',
        node: `${nodeType} (${rel || 'table'})`,
        detail: `Discarded ${removed.toLocaleString()} rows via filter ${n['Filter'] || '(none)'}. Consider a B-Tree, partial, or GIN pg_trgm index.`
      });
    }

    if (sortSpaceType === 'Disk') {
      flags.push({ severity: 'CRITICAL', text: `Disk spill (${Math.round(sortSpaceKb / 1024)} MB)` });
      hazards.push({
        severity: 'CRITICAL',
        node: `Sort (${(n['Sort Key'] || []).join(', ')})`,
        detail: `Spilled ${sortSpaceKb.toLocaleString()} KB to disk ("${n['Sort Method']}"). Add a matching ORDER BY index or raise work_mem cautiously.`
      });
    }

    if (actualRows != null && planRows > 0) {
      const ratio = Math.max(actualRows / planRows, planRows / Math.max(actualRows, 1));
      if (ratio >= 10 && Math.max(actualRows, planRows) >= 500) {
        flags.push({ severity: 'MEDIUM', text: `Est. off ${Math.round(ratio)}×` });
        hazards.push({
          severity: 'MEDIUM',
          node: `${nodeType} ${rel ? '(' + rel + ')' : ''}`,
          detail: `Planner estimated ${planRows.toLocaleString()} rows but executed ${actualRows.toLocaleString()} (${Math.round(ratio)}× mismatch). Run ANALYZE ${rel || '<table>'}; or create extended statistics.`
        });
      }
    }

    nodes.push({
      depth,
      nodeType,
      rel,
      filter: n['Filter'] || n['Hash Cond'] || n['Index Cond'] || '',
      totalCost,
      planRows,
      actualRows,
      loops,
      actualTime,
      timePct,
      removed,
      flags
    });

    if (Array.isArray(n.Plans)) {
      n.Plans.forEach((child) => walk(child, depth + 1));
    }
  };

  walk(plan, 0);

  return {
    ok: true,
    executionTimeMs: root['Execution Time'] ?? null,
    planningTimeMs: root['Planning Time'] ?? null,
    nodes,
    hazards
  };
}
