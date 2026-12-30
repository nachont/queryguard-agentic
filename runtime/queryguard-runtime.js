/**
 * QueryGuard MVP Profile 0.3 Browser Agent Runtime
 *
 * Implements the three tenets of the Worldwide Agentic Web MVP Spec (0.3):
 * 1. Common multi-agent representation (parses & validates Neuro SAN JSON networks)
 * 2. Browser execution, bounded recursion, cycle/budget guards, deny-by-default sly_data,
 *    per-hop consent policy, and user-owned write confirmation dialogs
 * 3. Pluggable inference: BYOK OpenAI-compatible router (Otari, OpenRouter, Gemini, Ollama)
 *    with strict router-only key disclosure + honestly labelled zero-key deterministic mode.
 */

import { analyzeSql, redactSql } from '../engine/sql-analyzer.js';

const STORAGE_KEY = 'queryguard_byok_profile_v1';

export const PROVIDER_PRESETS = [
  {
    id: 'otari',
    label: 'Mozilla Otari (default)',
    baseUrl: 'https://api.otari.ai/api/v1',
    model: 'alibaba/qwen3.8-flash',
    note: 'CORS-enabled hosted router recommended by the Open Agentic Web Challenge.'
  },
  {
    id: 'openrouter',
    label: 'OpenRouter',
    baseUrl: 'https://openrouter.ai/api/v1',
    model: 'google/gemini-2.5-flash',
    note: 'Wide model catalog with browser CORS support.'
  },
  {
    id: 'gemini',
    label: 'Google Gemini (OpenAI-compat)',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
    model: 'gemini-2.5-flash',
    note: 'Direct browser access with a Gemini API key.'
  },
  {
    id: 'ollama',
    label: 'Local Ollama (no key needed)',
    baseUrl: 'http://127.0.0.1:11434/v1',
    model: 'qwen2.5-coder:7b',
    note: '100% offline local inference (requires OLLAMA_ORIGINS=*).'
  }
];

/**
 * Validate a Neuro SAN resolved JSON network definition before any model call.
 * Fails closed on malformed graphs, duplicate agents, missing front agent,
 * broken references, or disallowed executable definitions.
 */
export function validateNetworkDefinition(network, manifestEntry = null) {
  const errors = [];
  const warnings = [];

  if (!network || typeof network !== 'object' || Array.isArray(network)) {
    return { valid: false, errors: ['Network definition must be a JSON object.'], warnings };
  }
  if (!Array.isArray(network.tools) || network.tools.length === 0) {
    return { valid: false, errors: ['Network must declare a non-empty "tools" array.'], warnings };
  }

  const toolNames = new Set();
  const agentMap = new Map();

  for (const t of network.tools) {
    if (!t || typeof t !== 'object' || typeof t.name !== 'string' || !t.name.trim()) {
      errors.push('Every entry in "tools" must have a non-empty string "name".');
      continue;
    }
    if (toolNames.has(t.name)) {
      errors.push(`Duplicate tool/agent name "${t.name}".`);
    }
    toolNames.add(t.name);
    if (t.instructions) {
      agentMap.set(t.name, t);
    }
    if (t.code || t.script || t.eval) {
      errors.push(`Disallowed executable field in portable data definition "${t.name}".`);
    }
  }

  const frontMan = manifestEntry?.front_man || network.tools[0]?.name;
  if (!frontMan || !toolNames.has(frontMan)) {
    errors.push(`Front agent "${frontMan}" is missing from network "tools".`);
  }

  // Validate internal tool references
  for (const agent of agentMap.values()) {
    for (const ref of agent.tools || []) {
      const refName = typeof ref === 'string' ? ref : ref?.url;
      if (!refName) {
        errors.push(`Agent "${agent.name}" contains an invalid tool reference.`);
        continue;
      }
      if (/^https?:\/\//i.test(refName)) {
        warnings.push(`Agent "${agent.name}" references external peer URL "${refName}" (requires consent & allowed_peers).`);
      } else if (!toolNames.has(refName)) {
        errors.push(`Agent "${agent.name}" references missing tool/agent "${refName}".`);
      }
    }
  }

  // Detect pure cycles among internal agents
  const visiting = new Set();
  const visited = new Set();
  const cycles = [];

  const dfs = (name, stack) => {
    if (visiting.has(name)) {
      cycles.push([...stack.slice(stack.indexOf(name)), name].join(' → '));
      return;
    }
    if (visited.has(name)) return;
    const node = agentMap.get(name);
    if (!node) return;
    visiting.add(name);
    stack.push(name);
    for (const ref of node.tools || []) {
      if (typeof ref === 'string' && agentMap.has(ref)) dfs(ref, stack);
    }
    stack.pop();
    visiting.delete(name);
    visited.add(name);
  };

  if (frontMan && agentMap.has(frontMan)) dfs(frontMan, []);
  if (cycles.length) {
    errors.push(`Composition cycle detected: ${cycles[0]}`);
  }

  if (network.max_steps != null && (typeof network.max_steps !== 'number' || network.max_steps < 1 || network.max_steps > 50)) {
    errors.push('max_steps must be a number between 1 and 50.');
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    agentCount: agentMap.size,
    toolCount: toolNames.size,
    frontMan
  };
}

/**
 * Filter private context (sly_data) with deny-by-default rules across network boundaries.
 */
export function filterSlyData(slyData, allowedFields = []) {
  const safe = {};
  const blocked = [];
  const allowSet = new Set(allowedFields);
  for (const [key, val] of Object.entries(slyData || {})) {
    if (allowSet.has(key)) {
      safe[key] = val;
    } else {
      blocked.push(key);
    }
  }
  return { forwarded: safe, blocked };
}

export class QueryGuardRuntime {
  constructor({ manifest, network, onTrace, onConsentRequest, onWriteConfirm }) {
    this.manifest = manifest;
    this.network = network;
    this.onTrace = onTrace || (() => {});
    this.onConsentRequest = onConsentRequest || (async () => false);
    this.onWriteConfirm = onWriteConfirm || (async () => false);
    this.sessionApprovedOrigins = new Set();
    this.trace = [];
    this.slyData = {};
    this.localActions = new Map();
    this.maxSteps = Math.min(network?.max_steps || 12, 20);
    this.maxDepth = Math.min(network?.max_depth || 3, 5);
  }

  emitTrace(entry) {
    const item = {
      id: `tr-${Date.now()}-${this.trace.length + 1}`,
      ts: new Date().toISOString().slice(11, 19),
      ...entry
    };
    this.trace.push(item);
    this.onTrace(item);
    return item;
  }

  registerAction(name, spec) {
    this.localActions.set(name, spec);
  }

  loadByokProfile() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return null;
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }

  saveByokProfile(profile) {
    if (!profile) {
      localStorage.removeItem(STORAGE_KEY);
      return;
    }
    localStorage.setItem(STORAGE_KEY, JSON.stringify({
      providerId: profile.providerId || 'custom',
      baseUrl: String(profile.baseUrl || '').replace(/\/+$/, ''),
      model: String(profile.model || '').trim(),
      apiKey: String(profile.apiKey || '').trim()
    }));
  }

  clearByokProfile() {
    localStorage.removeItem(STORAGE_KEY);
  }

  /**
   * Check origin policy and ask visitor consent before contacting any third-party origin.
   */
  async authorizeOrigin(urlString, purpose) {
    let origin;
    try {
      origin = new URL(urlString, location.href).origin;
    } catch {
      this.emitTrace({ agent: 'runtime', kind: 'error', title: 'Invalid origin URL', detail: urlString });
      return { allowed: false, reason: 'Invalid URL' };
    }

    if (origin === location.origin) return { allowed: true, origin };

    const denied = this.manifest?.peer_policy?.deny_origins || [];
    if (denied.includes(origin)) {
      this.emitTrace({ agent: 'runtime', kind: 'blocked', title: `Origin explicitly denied: ${origin}`, detail: purpose });
      return { allowed: false, origin, reason: `Origin ${origin} is listed in deny_origins.` };
    }

    const mode = this.manifest?.peer_policy?.mode || 'closed';
    const allowedPeers = this.manifest?.allowed_peers || [];
    if (mode !== 'open' && !allowedPeers.includes(origin)) {
      this.emitTrace({ agent: 'runtime', kind: 'blocked', title: `Unlisted peer blocked (fail-closed): ${origin}`, detail: purpose });
      return { allowed: false, origin, reason: `Origin ${origin} is not in allowed_peers (peer_policy.mode="${mode}").` };
    }

    if (this.sessionApprovedOrigins.has(origin)) {
      return { allowed: true, origin };
    }

    const approved = await this.onConsentRequest({ origin, url: urlString, purpose });
    if (approved) {
      this.sessionApprovedOrigins.add(origin);
      this.emitTrace({ agent: 'runtime', kind: 'consent', title: `Consent granted: ${origin}`, detail: purpose });
      return { allowed: true, origin };
    }

    this.emitTrace({ agent: 'runtime', kind: 'blocked', title: `Consent declined by visitor: ${origin}`, detail: purpose });
    return { allowed: false, origin, reason: 'Visitor declined consent.' };
  }

  /**
   * Invoke a local site action with effect checking & explicit user confirmation on writes.
   */
  async callLocalAction(name, args) {
    const action = this.localActions.get(name);
    if (!action) {
      return { status: 'error', error: `Unknown local action: ${name}` };
    }
    if (action.effect === 'write' || action.effect === 'irreversible') {
      const confirmed = await this.onWriteConfirm({
        action: name,
        origin: location.origin,
        effect: action.effect,
        purpose: action.purpose,
        args
      });
      if (!confirmed) {
        this.emitTrace({ agent: 'runtime', kind: 'blocked', title: `Write cancelled by user: ${name}`, detail: 'No state changed.' });
        return { status: 'cancelled', reason: 'Visitor declined confirmation.' };
      }
    }
    try {
      const result = await action.handler(args);
      this.emitTrace({ agent: 'runtime', kind: 'tool', title: `Action succeeded: ${name}`, detail: `effect=${action.effect}` });
      return { status: 'succeeded', result };
    } catch (err) {
      this.emitTrace({ agent: 'runtime', kind: 'error', title: `Action failed: ${name}`, detail: err.message });
      return {
        status: action.effect === 'read' ? 'error' : 'unknown',
        error: err.message
      };
    }
  }

  /**
   * Run a user query through either:
   *  - Live BYOK OpenAI-compatible inference (sending ONLY redacted SQL — never raw secrets or key leakage)
   *  - Labelled deterministic 4-agent orchestration (zero-key mode)
   */
  async run(userQuery, { sql, dialect = 'postgresql' } = {}) {
    const profile = this.loadByokProfile();
    const analysis = analyzeSql(sql || '', { dialect });
    const redaction = redactSql(sql || '');

    // Keep raw SQL and redaction map strictly inside browser-local sly_data
    this.slyData = {
      raw_sql: sql || '',
      redaction_map: redaction.slyDataMap,
      byok_api_key: profile?.apiKey ? '<PRESENT_IN_MEMORY_ONLY>' : null
    };

    const filtered = filterSlyData(this.slyData, this.network?.private_context?.allowed_downstream || []);
    this.emitTrace({
      agent: 'sly_data_firewall',
      kind: 'security',
      title: `Quarantined ${filtered.blocked.length} protected key(s)`,
      detail: `Blocked from egress: ${filtered.blocked.join(', ') || 'none'} · Redacted literals: ${redaction.redactionCount}`
    });

    // Live BYOK path if user saved a router + model (and either key or local Ollama)
    const isLocalOllama = profile?.baseUrl?.includes('127.0.0.1') || profile?.baseUrl?.includes('localhost');
    if (profile && profile.baseUrl && profile.model && (profile.apiKey || isLocalOllama)) {
      return await this._runByok(userQuery, analysis, redaction, profile);
    }

    // Zero-key honest deterministic multi-agent orchestration
    return this._runDeterministic(userQuery, analysis, redaction);
  }

  async _runByok(userQuery, analysis, redaction, profile) {
    this.emitTrace({
      agent: 'queryguard_architect',
      kind: 'llm',
      title: `Live BYOK call → ${new URL(profile.baseUrl).origin}`,
      detail: `Model: ${profile.model} · Key attached only to router Authorization header · Raw secrets redacted (${redaction.redactionCount})`
    });

    const groundedSummary = {
      dialect: analysis.dialect,
      score: analysis.score,
      grade: analysis.grade,
      verdict: analysis.verdict,
      peak_lock: analysis.peakLock,
      counts: analysis.counts,
      redactions_quarantined: redaction.redactionCount,
      findings: analysis.findings.map((f) => ({
        ruleId: f.ruleId,
        severity: f.severity,
        line: f.line,
        lock: f.lock,
        title: f.title,
        impact: f.impact,
        fix: f.fix
      })),
      recommendedIndexes: analysis.recommendedIndexes
    };

    const systemPrompt = [
      this.network.tools[0].instructions.replace('{grounding_rules}', this.network.commondefs?.replacement_strings?.grounding_rules || ''),
      '',
      'Coordinate your reply with three labeled specialist sections when relevant: Migration Lock Auditor, Index & Perf Optimizer, and SQL Security Reviewer.',
      'Be crisp, concrete, and cite exact rule IDs and line numbers from the deterministic JSON below.'
    ].join('\n');

    const headers = { 'Content-Type': 'application/json' };
    if (profile.apiKey) headers.Authorization = `Bearer ${profile.apiKey}`;

    const endpoint = `${profile.baseUrl}/chat/completions`;
    const toolDefs = [...this.localActions.entries()].map(([name, spec]) => ({
      type: 'function',
      function: {
        name,
        description: spec.purpose || `QueryGuard local action ${name} (effect: ${spec.effect})`,
        parameters: spec.inputSchema || { type: 'object', properties: {} }
      }
    }));

    const messages = [
      { role: 'system', content: systemPrompt },
      {
        role: 'user',
        content: `User request: ${userQuery}\n\nDeterministic audit facts:\n${JSON.stringify(groundedSummary, null, 2)}\n\nRedacted SQL:\n\`\`\`sql\n${redaction.redactedSql}\n\`\`\``
      }
    ];

    const maxTurns = Math.min(this.maxSteps, 6);

    try {
      let lastModel = profile.model;
      for (let step = 0; step < maxTurns; step++) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 30000);
        let res;
        try {
          res = await fetch(endpoint, {
            method: 'POST',
            headers,
            signal: controller.signal,
            body: JSON.stringify({
              model: profile.model,
              temperature: 0.1,
              stream: false,
              tools: toolDefs,
              tool_choice: 'auto',
              messages
            })
          });
        } finally {
          clearTimeout(timer);
        }

        if (!res.ok) {
          const errText = await res.text().catch(() => '');
          throw new Error(`HTTP ${res.status} from ${new URL(profile.baseUrl).origin}: ${errText.slice(0, 180)}`);
        }
        const data = await res.json();
        lastModel = data?.model || profile.model;
        const msg = data?.choices?.[0]?.message;
        if (!msg) throw new Error('Model returned no assistant message.');

        const toolCalls = Array.isArray(msg.tool_calls) ? msg.tool_calls : [];
        if (toolCalls.length === 0) {
          const text = msg.content || '(Empty response from model)';
          this.emitTrace({ agent: 'queryguard_architect', kind: 'done', title: `Completed via ${lastModel}`, detail: `BYOK key never exposed to peers or traces.` });
          return {
            mode: 'byok',
            model: lastModel,
            routerOrigin: new URL(profile.baseUrl).origin,
            answer: text,
            analysis
          };
        }

        messages.push({ role: 'assistant', content: msg.content ?? null, tool_calls: toolCalls });

        for (const tc of toolCalls) {
          const rawName = tc?.function?.name || '';
          const mappedName = this.localActions.has(rawName)
            ? rawName
            : this.localActions.has(rawName.replace(/^website_/, ''))
              ? rawName.replace(/^website_/, '')
              : rawName;
          let parsedArgs = {};
          try {
            parsedArgs = typeof tc?.function?.arguments === 'string' && tc.function.arguments.trim()
              ? JSON.parse(tc.function.arguments)
              : (tc?.function?.arguments || {});
          } catch {
            parsedArgs = {};
          }
          const outcome = await this.callLocalAction(mappedName, parsedArgs);
          messages.push({
            role: 'tool',
            tool_call_id: tc.id || `call_${step}_${mappedName}`,
            content: JSON.stringify(outcome)
          });
        }
      }

      throw new Error(`Reached bounded tool-call limit (${maxTurns} turns) without a final answer.`);
    } catch (err) {
      this.emitTrace({ agent: 'runtime', kind: 'error', title: 'BYOK request failed (fail-closed)', detail: err.message });
      const fallback = this._runDeterministic(userQuery, analysis, redaction);
      fallback.byokError = err.message;
      return fallback;
    }
  }

  _runDeterministic(userQuery, analysis, redaction) {
    this.emitTrace({ agent: 'queryguard_architect', kind: 'agent', title: 'Delegated to 3 specialists (zero-key deterministic mode)', detail: userQuery.slice(0, 120) });

    const lockFindings = analysis.findings.filter((f) => f.category === 'Migration Locks' || f.category === 'Destructive DDL');
    const perfFindings = analysis.findings.filter((f) => f.category === 'Performance' || f.category === 'Schema Design' || f.category === 'Query Correctness');
    const secFindings = analysis.findings.filter((f) => f.category === 'Security' || f.category === 'Privacy & Secrets' || f.category === 'Data Safety');

    this.emitTrace({ agent: 'migration_lock_auditor', kind: 'tool', title: 'website_analyze_migration_locks', detail: `${lockFindings.length} lock/DDL finding(s) · Peak lock: ${analysis.peakLock}` });
    this.emitTrace({ agent: 'index_perf_optimizer', kind: 'tool', title: 'website_audit_sql_schema', detail: `${perfFindings.length} perf/schema finding(s) · ${analysis.recommendedIndexes.length} index(es) suggested` });
    this.emitTrace({ agent: 'sql_security_reviewer', kind: 'tool', title: 'website_redact_sql_payload', detail: `${secFindings.length} security finding(s) · ${redaction.redactionCount} secret/PII literal(s) quarantined` });

    const q = userQuery.toLowerCase();
    const parts = [
      `### QueryGuard Front Architect *(Zero-Key Deterministic Mode)*`,
      `Overall score: **${analysis.score}/100** (**Grade ${analysis.grade} — ${analysis.verdict}**) · **${analysis.statementCount}** statement(s) · Peak lock: **${analysis.peakLockInfo.label}**.`,
      ``
    ];

    const showLocks = lockFindings.length > 0 && (!q.includes('redact') || q.includes('lock') || q.includes('audit'));
    const showPerf = perfFindings.length > 0 && (!q.includes('redact') || q.includes('index') || q.includes('audit'));
    const showSec = secFindings.length > 0 || q.includes('redact') || q.includes('secret') || q.includes('pii');

    if (showLocks) {
      parts.push(`#### 🔒 Migration Lock Auditor`);
      for (const f of lockFindings) {
        parts.push(`- **[${f.severity}] ${f.ruleId} (Line ${f.line}, \`${f.lock}\`)**: ${f.title}. *Fix:* ${f.fix}`);
      }
      parts.push(``);
    }
    if (showPerf) {
      parts.push(`#### ⚡ Index & Perf Optimizer`);
      for (const f of perfFindings) {
        parts.push(`- **[${f.severity}] ${f.ruleId} (Line ${f.line})**: ${f.title}. *Fix:* ${f.fix}`);
      }
      if (analysis.recommendedIndexes.length) {
        parts.push('', '```sql', ...analysis.recommendedIndexes, '```');
      }
      parts.push(``);
    }
    if (showSec) {
      parts.push(`#### 🛡️ SQL Security & Privacy Reviewer`);
      if (!secFindings.length) {
        parts.push(`- No SQL injection, unpinned \`SECURITY DEFINER\`, or secret literals detected.`);
      } else {
        for (const f of secFindings) {
          parts.push(`- **[${f.severity}] ${f.ruleId} (Line ${f.line})**: ${f.title}. *Fix:* ${f.fix}`);
        }
      }
      parts.push(`- **sly_data firewall:** ${redaction.redactionCount} literal(s) redacted locally before any external call.`);
      parts.push(``);
    }
    if (!analysis.findings.length) {
      parts.push(`✅ No static hazards detected across all 28 deterministic rules.`);
    }

    parts.push(`> *Tip: Connect any BYOK router (Otari, OpenRouter, Gemini, or local Ollama) above for free-form conversational reasoning using the exact same grounded JSON facts.*`);

    this.emitTrace({ agent: 'queryguard_architect', kind: 'done', title: 'Audit brief synthesized', detail: `Score ${analysis.score}/100 (${analysis.verdict})` });

    return {
      mode: 'deterministic',
      model: 'QueryGuard Deterministic Engine v1.0',
      routerOrigin: 'browser-local',
      answer: parts.join('\n'),
      analysis
    };
  }
}
