/**
 * Zero-dependency <queryguard-badge> Web Component.
 * Embed anywhere in docs, PR dashboards, or developer portals.
 * Usage: <queryguard-badge score="88" grade="B" verdict="PASS" locks="SHARE_UPDATE_EXCLUSIVE"></queryguard-badge>
 */
class QueryGuardBadge extends HTMLElement {
  static get observedAttributes() {
    return ['score', 'grade', 'verdict', 'locks', 'redactions'];
  }

  constructor() {
    super();
    this.attachShadow({ mode: 'open' });
  }

  connectedCallback() {
    this.render();
  }

  attributeChangedCallback() {
    this.render();
  }

  render() {
    const score = this.getAttribute('score') ?? '0';
    const grade = this.getAttribute('grade') ?? '-';
    const verdict = (this.getAttribute('verdict') ?? 'BLOCK').toUpperCase();
    const locks = this.getAttribute('locks') ?? 'NONE';
    const redactions = this.getAttribute('redactions') ?? '0';
    const color = verdict === 'PASS' ? '#10b981' : verdict === 'CAUTION' ? '#f59e0b' : '#ef4444';

    this.shadowRoot.innerHTML = `
      <style>
        :host { display: inline-block; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; }
        .badge {
          display: inline-flex; align-items: stretch; border-radius: 6px; overflow: hidden;
          border: 1px solid rgba(255,255,255,0.12); background: #0f172a; color: #f8fafc;
          font-size: 12px; font-weight: 600; line-height: 1; letter-spacing: 0.01em;
        }
        .brand { padding: 7px 10px; background: #1e293b; color: #cbd5e1; display: flex; align-items: center; gap: 6px; }
        .dot { width: 7px; height: 7px; border-radius: 50%; background: ${color}; }
        .score { padding: 7px 10px; background: ${color}22; color: ${color}; border-left: 1px solid rgba(255,255,255,0.08); }
        .meta { padding: 7px 10px; color: #94a3b8; font-weight: 500; border-left: 1px solid rgba(255,255,255,0.08); font-family: ui-monospace, monospace; font-size: 11px; }
      </style>
      <div class="badge" role="status" aria-label="QueryGuard SQL audit score ${score} grade ${grade} verdict ${verdict}">
        <span class="brand"><span class="dot"></span>QueryGuard</span>
        <span class="score">${score}/100 · ${grade} · ${verdict}</span>
        <span class="meta">lock:${locks} · redacted:${redactions}</span>
      </div>
    `;
  }
}

if (!customElements.get('queryguard-badge')) {
  customElements.define('queryguard-badge', QueryGuardBadge);
}
