/**
 * Builds a complete, deployable zero-downtime migration rewrite from an analysis result
 * AND a standalone printable HTML audit report (zero external assets).
 */

export function generateHardenedMigration(analysis) {
  const header = [
    `-- =====================================================================`,
    `-- QueryGuard Auto-Hardened Zero-Downtime Migration (PostgreSQL)`,
    `-- Source Score: ${analysis.score}/100 (${analysis.grade}) · Findings: ${analysis.findings.length}`,
    `-- IMPORTANT: Review & test against staging before applying to production.`,
    `-- =====================================================================`,
    ``,
    `SET lock_timeout = '3s';`,
    `SET statement_timeout = '30s';`,
    ``
  ];

  const body = [];

  if (analysis.recommendedIndexes.length) {
    body.push(`-- Step 1: Build missing foreign-key indexes online (run OUTSIDE transaction)`);
    body.push(...analysis.recommendedIndexes);
    body.push(``);
  }

  if (analysis.safeRewrites.length) {
    body.push(`-- Step 2: Safe expand-and-contract / NOT VALID DDL replacements`);
    for (const rw of analysis.safeRewrites) {
      body.push(rw);
      body.push(``);
    }
  }

  // Add concrete fix snippets for remaining security/schema findings
  const secFixes = analysis.findings.filter((f) => ['QG017', 'QG018', 'QG011', 'QG012', 'QG020'].includes(f.ruleId) && f.patch);
  if (secFixes.length) {
    body.push(`-- Step 3: Security & schema integrity patches`);
    for (const f of secFixes) {
      body.push(`-- [${f.ruleId} L${f.line}] ${f.title}`);
      body.push(f.patch);
      body.push(``);
    }
  }

  if (!analysis.recommendedIndexes.length && !analysis.safeRewrites.length && !secFixes.length) {
    body.push(`-- No automated patches required. Migration already follows zero-downtime best practices.`);
  }

  return [...header, ...body].join('\n');
}

export function generateStandaloneHtmlReport(analysis, receipt = null) {
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const color = analysis.verdict === 'PASS' ? '#059669' : analysis.verdict === 'CAUTION' ? '#d97706' : '#dc2626';

  const rows = analysis.findings.map((f) => `
    <tr>
      <td><strong>${esc(f.ruleId)}</strong></td>
      <td><span class="sev sev-${esc(f.severity)}">${esc(f.severity)}</span></td>
      <td>L${f.line}</td>
      <td>${esc(f.lock)}</td>
      <td><strong>${esc(f.title)}</strong><div class="sub">${esc(f.impact)}<br/><em>Fix:</em> ${esc(f.fix)}</div></td>
    </tr>
  `).join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>QueryGuard SQL Audit Report — ${analysis.score}/100 (${analysis.verdict})</title>
  <style>
    body { font-family: ui-sans-serif, system-ui, sans-serif; color: #0f172a; max-width: 1020px; margin: 32px auto; padding: 0 20px; line-height: 1.5; }
    .hdr { display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #e2e8f0; padding-bottom: 16px; margin-bottom: 24px; }
    .score { font-size: 40px; font-weight: 800; color: ${color}; }
    .pill { display: inline-block; padding: 4px 10px; border-radius: 999px; background: ${color}20; color: ${color}; font-weight: 700; font-size: 13px; }
    .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
    .box { border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; text-align: center; }
    .box .n { font-size: 22px; font-weight: 800; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; margin-bottom: 24px; }
    th, td { border-bottom: 1px solid #e2e8f0; padding: 10px 8px; text-align: left; vertical-align: top; }
    th { background: #f8fafc; font-size: 11px; text-transform: uppercase; color: #475569; }
    .sub { font-size: 12px; color: #475569; margin-top: 4px; }
    .sev { padding: 2px 6px; border-radius: 4px; font-size: 11px; font-weight: 700; }
    .sev-CRITICAL { background: #fee2e2; color: #b91c1c; }
    .sev-HIGH { background: #ffedd5; color: #c2410c; }
    .sev-MEDIUM { background: #fef3c7; color: #b45309; }
    .sev-LOW { background: #e0f2fe; color: #0369a1; }
    pre { background: #0f172a; color: #6ee7b7; padding: 14px; border-radius: 8px; overflow-x: auto; font-size: 12px; }
    .foot { font-size: 11.5px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 12px; }
  </style>
</head>
<body>
  <div class="hdr">
    <div>
      <h1 style="margin:0;">QueryGuard SQL Audit Report</h1>
      <div style="color:#475569; font-size:13px;">Dialect: <code>${esc(analysis.dialect)}</code> · Peak Lock: <code>${esc(analysis.peakLockInfo.label)}</code> · Generated locally (zero raw SQL exported)</div>
    </div>
    <div style="text-align:right;">
      <div class="score">${analysis.score}/100</div>
      <span class="pill">Grade ${esc(analysis.grade)} · ${esc(analysis.verdict)}</span>
    </div>
  </div>
  <div class="grid">
    <div class="box"><div class="n" style="color:#b91c1c;">${analysis.counts.CRITICAL}</div><div>Critical</div></div>
    <div class="box"><div class="n" style="color:#c2410c;">${analysis.counts.HIGH}</div><div>High</div></div>
    <div class="box"><div class="n" style="color:#b45309;">${analysis.counts.MEDIUM}</div><div>Medium</div></div>
    <div class="box"><div class="n" style="color:#0369a1;">${analysis.counts.LOW}</div><div>Low</div></div>
  </div>
  <h2>Findings (${analysis.findings.length})</h2>
  <table>
    <thead><tr><th>Rule</th><th>Severity</th><th>Line</th><th>Lock</th><th>Issue &amp; Remediation</th></tr></thead>
    <tbody>${rows || '<tr><td colspan="5">No hazards detected across all 28 deterministic rules.</td></tr>'}</tbody>
  </table>
  <h2>Hardened Zero-Downtime SQL Patch</h2>
  <pre>${esc(generateHardenedMigration(analysis))}</pre>
  ${receipt ? `<h2>Cryptographic Verification Seal</h2><p style="font-family:monospace;font-size:12px;">Receipt ID: ${esc(receipt.receipt_id)}<br/>Algorithm: ${esc(receipt.algorithm)}<br/>SHA-256: ${esc(receipt.sha256)}</p>` : ''}
  <div class="foot">Generated by QueryGuard (Open Agentic Web MVP Profile 0.3). Secrets/PII quarantined locally: ${analysis.redaction.redactionCount}.</div>
</body>
</html>`;
}
