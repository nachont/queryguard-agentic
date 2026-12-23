/**
 * Web Crypto SHA-256 + ECDSA P-256 tamper-evident receipt signer & verifier.
 * Runs 100% locally in the browser using native SubtleCrypto.
 */

function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function toBase64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function fromBase64(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

export async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return toHex(digest);
}

/**
 * Create a canonicalized, secret-free audit payload suitable for cryptographic sealing.
 */
export function buildCanonicalPayload(analysis, meta = {}) {
  return JSON.stringify({
    schema: 'queryguard-receipt/v1',
    spec_profile: 'wwaw-mvp-0.3',
    issued_at: meta.issuedAt || new Date().toISOString(),
    dialect: analysis.dialect,
    statement_count: analysis.statementCount,
    score: analysis.score,
    grade: analysis.grade,
    verdict: analysis.verdict,
    peak_lock: analysis.peakLock,
    counts: analysis.counts,
    redactions_quarantined: analysis.redaction.redactionCount,
    findings_digest: analysis.findings.map((f) => ({
      rule: f.ruleId,
      severity: f.severity,
      line: f.line,
      lock: f.lock
    })),
    raw_sql_exported: false
  });
}

let cachedKeyPair = null;

async function getSessionKeyPair() {
  if (cachedKeyPair) return cachedKeyPair;
  cachedKeyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  return cachedKeyPair;
}

/**
 * Sign an audit result into a tamper-evident JSON receipt (contains ZERO raw SQL or secrets).
 */
export async function sealAuditReceipt(analysis) {
  const keyPair = await getSessionKeyPair();
  const payload = buildCanonicalPayload(analysis);
  const payloadHash = await sha256Hex(payload);
  const data = new TextEncoder().encode(payload);
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    keyPair.privateKey,
    data
  );
  const publicJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const receiptId = `qg-${payloadHash.slice(0, 12)}`;

  return {
    receipt_id: receiptId,
    algorithm: 'ECDSA-P256-SHA256',
    sha256: payloadHash,
    signature_b64: toBase64(signature),
    public_jwk: publicJwk,
    payload: JSON.parse(payload),
    canonical_json: payload
  };
}

/**
 * Verify a sealed receipt's SHA-256 digest and ECDSA P-256 signature.
 */
export async function verifyAuditReceipt(receipt) {
  if (!receipt || !receipt.canonical_json || !receipt.signature_b64 || !receipt.public_jwk) {
    return { valid: false, reason: 'Malformed receipt: missing required fields.' };
  }
  const actualHash = await sha256Hex(receipt.canonical_json);
  const hashMatches = actualHash === receipt.sha256;
  try {
    const pubKey = await crypto.subtle.importKey(
      'jwk',
      receipt.public_jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const sigOk = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pubKey,
      fromBase64(receipt.signature_b64),
      new TextEncoder().encode(receipt.canonical_json)
    );
    if (!hashMatches) {
      return { valid: false, hashMatches: false, sigOk, actualHash, reason: 'SHA-256 digest mismatch — payload tampered!' };
    }
    if (!sigOk) {
      return { valid: false, hashMatches: true, sigOk: false, actualHash, reason: 'ECDSA P-256 signature invalid!' };
    }
    return { valid: true, hashMatches: true, sigOk: true, actualHash, reason: 'Cryptographically intact (SHA-256 + ECDSA P-256 verified).' };
  } catch (err) {
    return { valid: false, hashMatches, sigOk: false, actualHash, reason: `Verification error: ${err.message}` };
  }
}
