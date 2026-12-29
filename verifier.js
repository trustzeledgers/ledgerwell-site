/* LedgerWell Verification Service (Abel Gutu Jemal) — Verify OS
   Browser Receipt, Seal & Boundary Verifier
   Pure ES2022, zero dependencies, Web Crypto only. All checks run locally. */
(() => {
  'use strict';

  const PUBLIC_KEY_SPKI_B64 = 'MCowBQYDK2VwAyEAnV7vl6GtLND+mYlOdUEWHd4tOVVzdyu1vmebyYp7RUY=';
  const RAW_BUNDLE_BASE = 'https://raw.githubusercontent.com/trustzeledgers/ledgerwell-site/main/samples/';
  const CARBON_STATUSES = new Set(['issued', 'retired', 'bridged', 'cancelled']);
  const HEX64_RE = /^[a-fA-F0-9]{64}$/;
  const HARD_NON_RETRY_VERDICTS = new Set([
    'CERTIFIED-NO', 'CALIBRATE', 'THRESHOLD-REQUIRED', 'NOT-TESTABLE', 'EDGE',
    'INVALID', 'FORM-SPLIT', 'LICENSE-REQUIRED', 'DOUBLE-COUNT-REFUSED'
  ]);
  const NON_CONSUMABLE_BOUNDARIES = new Set(['NO-RECEIPT', 'P4-REFUSED', 'CI-NEGATIVE']);
  const POSITIVE_AUDIT_STATUSES = new Set([
    'CERTIFIED-PASS', 'E233-PREDICTED-OK', 'E233-PREDICTED-AND-CONFIRMED',
    'BACKWARD-BOUND-RESOLVED', 'FORWARD-CHECK-RESOLVED'
  ]);

  const BUNDLE_RECEIPTS = [
    'carbon_cbam_cement_between_method.receipt.json',
    'carbon_eutl_live_double_count.receipt.json',
    'carbon_eutl_overallocation.receipt.json',
    'carbon_gcc_backward_physical_bound_v6.receipt.json',
    'carbon_gcc_cross_registry_doublecount.receipt.json',
    'carbon_gcc_forward_overissuance.receipt.json',
    'dd_floor_gate.receipt.json',
    'manifold_bettors.receipt.json',
    'manifold_volume.receipt.json',
    'polymarket_activity.receipt.json',
    'polymarket_volume.receipt.json',
    'rwa_peg_stability.receipt.json',
    'rwa_private_audit.receipt.json',
    'rwa_yield_stability.receipt.json'
  ];

  const BUNDLE_SEALS = [
    'carbon_cbam_cement_between_method.seal.json',
    'carbon_eutl_live_double_count.seal.json',
    'carbon_eutl_overallocation.seal.json',
    'carbon_gcc_backward_physical_bound_v6.seal.json',
    'carbon_gcc_cross_registry_doublecount.seal.json',
    'carbon_gcc_forward_overissuance.seal.json',
    'dd_floor_gate.seal.json',
    'manifold_volume.seal.json',
    'polymarket_activity.seal.json',
    'polymarket_volume.seal.json',
    'rwa_peg_stability.seal.json',
    'rwa_private_audit.seal.json',
    'rwa_yield_stability.seal.json'
  ];

  const PRESET1_LABEL = 'Polymarket Volume (CERTIFIED-PASS)';
  const PRESET2_LABEL = 'Manifold Volume Regime Drift (NO-RECEIPT — z = 10.74)';
  const PRESET3_LABEL = 'Carbon Registry Cross-Bridge Double Count (DOUBLE-COUNT-REFUSED)';

  const PRESET1_DOC = {
    input_type: 'unsigned_boundary_scenario',
    scenario_name: 'Polymarket volume floor boundary gate at sealed tau = 0.3',
    signature_status: 'UNSIGNED-SANDBOX-SCENARIO (not an issuer-signed receipt)',
    disclosure: 'Fit values inside source_fit are verbatim fields from the public Ed25519-signed receipt polymarket_volume.receipt.json. threshold = 0.3 is prediction.taus[0] from the pre-run seal polymarket_volume.seal.json. In the published signed run, floor_boundary was recorded as NO-RECEIPT because predicted_B was null (no boundary-transfer prediction attached). This unsigned sandbox input supplies threshold tau = 0.3 so you can watch the baseline floor gates (anti_tbc_separates, p4_valid, B and B_ci_upper vs tau) evaluate directly.',
    source_fit: {
      A: 11.334084021392796,
      B: 0.039342340489457756,
      B_ci: [0.0252982633871565, 0.05313844052578505],
      anti_tbc_separates: true,
      floor_validity: 'real (structureless residual)',
      input_sha256: '0490b980cb3f9f8bf7ac9c325beb8f5b139f729e388749105e4a30fa290604aa',
      n: 196,
      predicted_B: null,
      sqrtB: 0.19834903702679718,
      verdict: 'RESOLVED'
    },
    source_fit_sha256: 'e0e03e05317c07872252c8d40ecbfb8060821d0623887e1104114d8bca8a085c',
    source_seal_sha256: '92e35af03f1531631b4fac113ac9614b5edb201e52a1b15779f915c068ebd551',
    baseline_fit: {
      B: 0.039342340489457756,
      B_ci: [0.0252982633871565, 0.05313844052578505],
      B_ci_upper: 0.05313844052578505,
      predicted_B: null,
      threshold: 0.3,
      anti_tbc_separates: true,
      p4_valid: true
    }
  };

  // ---------------- Exact JSON parser preserving number lexemes ----------------
  const NUM = Symbol('rawNumber');

  function parseJsonExact(text) {
    let i = 0;
    const n = text.length;

    function ws() {
      while (i < n) {
        const c = text.charCodeAt(i);
        if (c === 32 || c === 9 || c === 10 || c === 13) i++;
        else break;
      }
    }

    function parseString() {
      const start = i;
      i++;
      while (i < n) {
        const code = text.charCodeAt(i);
        if (code === 34) {
          i++;
          return JSON.parse(text.slice(start, i));
        }
        if (code === 92) {
          i += 2;
          if (text[i - 1] === 'u') i += 4;
        } else {
          if (code < 0x20) throw new Error('Invalid control character in string at position ' + i);
          i++;
        }
      }
      throw new Error('Unterminated string at position ' + start);
    }

    function parseNumber() {
      const re = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
      re.lastIndex = i;
      const m = re.exec(text);
      if (!m) throw new Error('Invalid number at position ' + i);
      i += m[0].length;
      return { [NUM]: m[0] };
    }

    function parseArray() {
      i++;
      const arr = [];
      ws();
      if (text[i] === ']') { i++; return arr; }
      while (true) {
        arr.push(parseValue());
        ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === ']') { i++; break; }
        throw new Error('Expected , or ] in array at position ' + i);
      }
      return arr;
    }

    function parseObject() {
      i++;
      const obj = Object.create(null);
      ws();
      if (text[i] === '}') { i++; return obj; }
      while (true) {
        ws();
        if (text[i] !== '"') throw new Error('Expected string key in object at position ' + i);
        const key = parseString();
        ws();
        if (text[i] !== ':') throw new Error('Expected : after key at position ' + i);
        i++;
        const val = parseValue();
        Object.defineProperty(obj, key, { value: val, enumerable: true, writable: true, configurable: true });
        ws();
        if (text[i] === ',') { i++; continue; }
        if (text[i] === '}') { i++; break; }
        throw new Error('Expected , or } in object at position ' + i);
      }
      return obj;
    }

    function parseValue() {
      ws();
      if (i >= n) throw new Error('Unexpected end of JSON input');
      const ch = text[i];
      if (ch === '"') return parseString();
      if (ch === '{') return parseObject();
      if (ch === '[') return parseArray();
      if (ch === 't' && text.startsWith('true', i)) { i += 4; return true; }
      if (ch === 'f' && text.startsWith('false', i)) { i += 5; return false; }
      if (ch === 'n' && text.startsWith('null', i)) { i += 4; return null; }
      if (ch === '-' || (ch >= '0' && ch <= '9')) return parseNumber();
      throw new Error('Unexpected character "' + ch + '" at position ' + i);
    }

    const value = parseValue();
    ws();
    if (i !== n) throw new Error('Unexpected trailing content at position ' + i);
    return value;
  }

  function toPlain(v) {
    if (v === null || typeof v !== 'object') return v;
    if (NUM in v) {
      const raw = v[NUM];
      return /[.eE]/.test(raw) ? Number(raw) : Number(BigInt(raw));
    }
    if (Array.isArray(v)) return v.map(toPlain);
    const out = {};
    for (const k of Object.keys(v)) out[k] = toPlain(v[k]);
    return out;
  }

  // ---------------- Python-exact canonical JSON (json.dumps sort_keys=True) ----------------
  function pyFloatFromRaw(raw) {
    const x = Number(raw);
    if (!Number.isFinite(x)) throw new Error('Non-finite float in JSON');
    if (x === 0) return Object.is(x, -0) ? '-0.0' : '0.0';
    const neg = x < 0;
    const es = Math.abs(x).toExponential();
    const m = es.match(/^(\d)(?:\.(\d+))?e([+-]\d+)$/);
    if (!m) throw new Error('Unexpected float exponent format: ' + es);
    const digits = m[1] + (m[2] || '');
    const exp = parseInt(m[3], 10);
    let out;
    if (exp < -4 || exp >= 16) {
      let mant = digits[0];
      if (digits.length > 1) mant += '.' + digits.slice(1);
      out = mant + 'e' + (exp < 0 ? '-' : '+') + String(Math.abs(exp)).padStart(2, '0');
    } else if (exp >= 0) {
      out = digits.length > exp + 1
        ? digits.slice(0, exp + 1) + '.' + digits.slice(exp + 1)
        : digits + '0'.repeat(exp + 1 - digits.length) + '.0';
    } else {
      out = '0.' + '0'.repeat(-exp - 1) + digits;
    }
    return (neg ? '-' : '') + out;
  }

  function escapeJsonString(s, ensureAscii) {
    let out = '"';
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      const code = s.charCodeAt(i);
      if (ch === '"') out += '\\"';
      else if (ch === '\\') out += '\\\\';
      else if (ch === '\b') out += '\\b';
      else if (ch === '\f') out += '\\f';
      else if (ch === '\n') out += '\\n';
      else if (ch === '\r') out += '\\r';
      else if (ch === '\t') out += '\\t';
      else if (code < 0x20 || (ensureAscii && code >= 0x7f) || (code >= 0xd800 && code <= 0xdfff)) {
        if (code >= 0xd800 && code <= 0xdbff && i + 1 < s.length) {
          const next = s.charCodeAt(i + 1);
          if (next >= 0xdc00 && next <= 0xdfff) {
            out += ensureAscii
              ? '\\u' + code.toString(16).padStart(4, '0') + '\\u' + next.toString(16).padStart(4, '0')
              : ch + s[i + 1];
            i++;
            continue;
          }
        }
        out += '\\u' + code.toString(16).padStart(4, '0');
      } else {
        out += ch;
      }
    }
    return out + '"';
  }

  function cmpCodePoint(a, b) {
    let i = 0, j = 0;
    while (i < a.length && j < b.length) {
      const ca = a.codePointAt(i), cb = b.codePointAt(j);
      if (ca !== cb) return ca < cb ? -1 : 1;
      i += ca > 0xFFFF ? 2 : 1;
      j += cb > 0xFFFF ? 2 : 1;
    }
    return i === a.length && j === b.length ? 0 : (i === a.length ? -1 : 1);
  }

  function pyDumps(val, opts = {}) {
    const prettySep = !!opts.prettySep;
    const ensureAscii = !!opts.ensureAscii;
    const comma = prettySep ? ', ' : ',';
    const colon = prettySep ? ': ' : ':';

    function ser(v) {
      if (v === null || v === undefined) return 'null';
      if (typeof v === 'object' && NUM in v) {
        const raw = v[NUM];
        if (/[.eE]/.test(raw)) return pyFloatFromRaw(raw);
        return BigInt(raw).toString();
      }
      if (typeof v === 'string') return escapeJsonString(v, ensureAscii);
      if (typeof v === 'boolean') return v ? 'true' : 'false';
      if (typeof v === 'number') {
        if (Number.isInteger(v) && !Object.is(v, -0)) return String(v);
        return pyFloatFromRaw(String(v));
      }
      if (Array.isArray(v)) return '[' + v.map(ser).join(comma) + ']';
      if (typeof v === 'object') {
        const keys = Object.keys(v).sort(cmpCodePoint);
        return '{' + keys.map(k => escapeJsonString(k, ensureAscii) + colon + ser(v[k])).join(comma) + '}';
      }
      throw new Error('Unsupported JSON value type: ' + typeof v);
    }
    return ser(val);
  }

  // ---------------- Web Crypto helpers ----------------
  const encoder = new TextEncoder();

  function bytesToHex(buf) {
    const b = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
    return s;
  }

  function hexToBytes(hex) {
    const clean = hex.trim();
    if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) throw new Error('Invalid hex string');
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  function base64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function subtle() {
    return (typeof crypto !== 'undefined' && crypto.subtle) ? crypto.subtle : null;
  }

  async function sha256HexBytes(data) {
    const s = subtle();
    if (!s) throw new Error('Web Crypto (crypto.subtle) is unavailable — open this page over HTTPS or localhost.');
    // Real Web Crypto digest call required by the specification.
    const digest = await crypto.subtle.digest('SHA-256', data);
    return bytesToHex(digest);
  }

  async function sha256HexText(str) {
    return sha256HexBytes(encoder.encode(str));
  }

  let edKeyPromise = null;
  function getEd25519PublicKey() {
    if (!edKeyPromise) {
      edKeyPromise = (async () => {
        const s = subtle();
        if (!s) throw new Error('Web Crypto unavailable');
        const spki = base64ToBytes(PUBLIC_KEY_SPKI_B64);
        try {
          return await s.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
        } catch (_e) {
          const raw = spki.slice(spki.length - 32);
          return await s.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
        }
      })().catch(err => {
        edKeyPromise = null;
        throw err;
      });
    }
    return edKeyPromise;
  }

  async function verifyEd25519Hex(sigHex, messageBytes) {
    const s = subtle();
    if (!s) return { supported: false, ok: false, reason: 'Web Crypto unavailable' };
    let key;
    try {
      key = await getEd25519PublicKey();
    } catch (e) {
      const name = e && e.name ? String(e.name) : '';
      if (name === 'NotSupportedError' || name === 'InvalidAccessError' || name === 'AlgorithmNotSupportedError') {
        return { supported: false, ok: false, reason: 'This browser Web Crypto implementation does not support Ed25519 verification.' };
      }
      throw e;
    }
    let sig;
    try {
      sig = hexToBytes(sigHex);
    } catch (e) {
      return { supported: true, ok: false, reason: e && e.message ? e.message : 'Invalid signature hex' };
    }
    if (sig.length !== 64) return { supported: true, ok: false, reason: 'Signature must be 64 bytes' };
    try {
      const ok = await s.verify({ name: 'Ed25519' }, key, sig, messageBytes);
      return { supported: true, ok };
    } catch (e) {
      const name = e && e.name ? String(e.name) : '';
      if (name === 'NotSupportedError' || name === 'InvalidAccessError' || name === 'AlgorithmNotSupportedError') {
        return { supported: false, ok: false, reason: 'This browser Web Crypto implementation does not support Ed25519 verification.' };
      }
      // Retry with string algorithm name for implementations that expect it.
      try {
        const ok = await s.verify('Ed25519', key, sig, messageBytes);
        return { supported: true, ok };
      } catch (e2) {
        const name2 = e2 && e2.name ? String(e2.name) : '';
        if (name2 === 'NotSupportedError' || name2 === 'InvalidAccessError' || name2 === 'AlgorithmNotSupportedError') {
          return { supported: false, ok: false, reason: 'This browser Web Crypto implementation does not support Ed25519 verification.' };
        }
        return { supported: true, ok: false, reason: e2 && e2.message ? e2.message : 'Ed25519 verify error' };
      }
    }
  }

  // ---------------- DOM helpers (textContent only — XSS safe) ----------------
  const $ = id => document.getElementById(id);

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function make(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function appendCheckItem(ul, item) {
    const state = item.state || 'info';
    const li = make('li', 'check-item ' + state);
    const icon = make('span', 'check-icon', state === 'pass' ? '✓' : (state === 'fail' ? '✕' : ((state === 'warn' || state === 'unsupported') ? '!' : 'i')));
    icon.setAttribute('aria-hidden', 'true');
    const body = document.createElement('div');
    body.appendChild(make('span', 'check-title', item.title));
    if (item.detail) body.appendChild(make('div', 'check-detail', item.detail));
    li.appendChild(icon);
    li.appendChild(body);
    ul.appendChild(li);
  }

  function appendHashRow(dl, label, value) {
    if (!value) return;
    const row = make('div', 'hash-row');
    const dt = make('dt', null, label);
    const dd = document.createElement('dd');
    const btn = make('button', 'hash-val', value);
    btn.type = 'button';
    btn.title = 'Click to copy value';
    btn.addEventListener('click', () => {
      copyText(String(value)).then(ok => {
        if (!ok) return;
        const prev = btn.textContent;
        btn.textContent = 'Copied to clipboard';
        setTimeout(() => { btn.textContent = prev; }, 1200);
      });
    });
    dd.appendChild(btn);
    row.appendChild(dt);
    row.appendChild(dd);
    dl.appendChild(row);
  }

  function appendDetail(dl, label, value, mono = true) {
    if (value === undefined || value === null || value === '') return;
    const item = make('div', 'detail-item');
    item.appendChild(make('dt', null, label));
    item.appendChild(make('dd', mono ? 'mono' : null, typeof value === 'object' ? JSON.stringify(toPlain(value)) : String(value)));
    dl.appendChild(item);
  }

  function fmtNum(v) {
    if (typeof v !== 'number' || !Number.isFinite(v)) return String(v);
    return String(Number(v.toPrecision(12)));
  }

  function numOf(v) {
    if (typeof v === 'number') return Number.isFinite(v) ? v : undefined;
    if (v && typeof v === 'object' && NUM in v) {
      const n = Number(v[NUM]);
      return Number.isFinite(n) ? n : undefined;
    }
    return undefined;
  }

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_e) { /* fall back below */ }
    }
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.left = '-9999px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    } catch (_e) {
      return false;
    }
  }

  async function fetchTextFrom(urls) {
    for (const url of urls) {
      try {
        const res = await fetch(url, { cache: 'force-cache' });
        if (res.ok) return await res.text();
      } catch (_e) { /* try next URL silently */ }
    }
    return null;
  }

  // ---------------- Classification & field extraction ----------------
  function isPlainObj(v) {
    return v !== null && typeof v === 'object' && !Array.isArray(v);
  }

  function classifyDoc(doc) {
    if (!isPlainObj(doc)) return 'scalar';
    if (isPlainObj(doc.receipt)) {
      const sig = isPlainObj(doc.signature) ? doc.signature : {};
      if (typeof sig.sig_hex === 'string') return 'ed25519-receipt';
      if (isPlainObj(sig.mcp) || (typeof sig.scheme === 'string' && sig.scheme.includes('certified-compute-mcp'))) return 'rail-receipt';
      return 'unsigned-receipt-wrapper';
    }
    if (typeof doc.sha256 === 'string' && HEX64_RE.test(doc.sha256) && !('p4_valid' in doc) && !('anti_tbc_separates' in doc) && !('baseline_fit' in doc)) {
      return 'seal';
    }
    if (isPlainObj(doc.signature) || doc.kind === 'ledgerwell-engine-receipt') {
      return 'unsigned-receipt-wrapper';
    }
    if (doc.input_type === 'unsigned_boundary_scenario' || isPlainObj(doc.baseline_fit) || Array.isArray(doc.serial_records)) {
      return 'scenario';
    }
    if ('p4_valid' in doc || 'anti_tbc_separates' in doc || 'floor_boundary' in doc || 'verdict' in doc || 'audit_status' in doc) {
      return 'gate-object';
    }
    return 'generic-json';
  }

  function getRec(doc) {
    return isPlainObj(doc.receipt) ? doc.receipt : null;
  }

  function getSealRef(rec) {
    if (!rec) return null;
    if (isPlainObj(rec.seal) && (rec.seal.sha256 || rec.seal.file)) return rec.seal;
    const cert = isPlainObj(rec.certificate) ? rec.certificate : null;
    if (cert && isPlainObj(cert.seal) && (cert.seal.sha256 || cert.seal.file)) return cert.seal;
    return null;
  }

  function getResultObj(rec) {
    if (!rec) return null;
    if (isPlainObj(rec.result) && Object.keys(rec.result).length > 0) return rec.result;
    const cert = isPlainObj(rec.certificate) ? rec.certificate : null;
    if (cert && isPlainObj(cert.result) && Object.keys(cert.result).length > 0) return cert.result;
    return null;
  }

  function extractZ(r) {
    if (!isPlainObj(r)) return undefined;
    const direct = numOf(r.z);
    if (direct !== undefined) return direct;
    const pz = numOf(r.p4_z);
    if (pz !== undefined) return pz;
    if (Array.isArray(r.notes)) {
      for (const note of r.notes) {
        if (typeof note === 'string') {
          const m = note.match(/residual-structure z=(-?\d+(?:\.\d+)?(?:e[+-]?\d+)?)/i);
          if (m) return Number(m[1]);
        }
      }
    }
    return undefined;
  }

  function extractP4(r) {
    if (!isPlainObj(r)) return { value: undefined, basis: 'not recorded' };
    if (typeof r.p4_valid === 'boolean') return { value: r.p4_valid, basis: 'p4_valid field' };
    if (isPlainObj(r.backward_audit) && isPlainObj(r.backward_audit.baseline_separation) && typeof r.backward_audit.baseline_separation.p4_valid === 'boolean') {
      return { value: r.backward_audit.baseline_separation.p4_valid, basis: 'baseline_separation.p4_valid' };
    }
    if (typeof r.floor_validity === 'string') {
      const fv = r.floor_validity.toLowerCase();
      if (fv.startsWith('false')) return { value: false, basis: 'floor_validity' };
      if (fv.startsWith('real')) return { value: true, basis: 'floor_validity' };
      if (fv.startsWith('uncertain')) return { value: false, basis: 'floor_validity (uncertain — fail closed)' };
    }
    if (r.floor_boundary === 'P4-REFUSED') return { value: false, basis: 'floor_boundary P4-REFUSED' };
    const z = extractZ(r);
    if (z !== undefined) return { value: Math.abs(z) <= 4, basis: '|z| <= 4 rule' };
    return { value: undefined, basis: 'not recorded' };
  }

  function extractAnti(r) {
    if (!isPlainObj(r)) return undefined;
    if (typeof r.anti_tbc_separates === 'boolean') return r.anti_tbc_separates;
    if (isPlainObj(r.backward_audit) && isPlainObj(r.backward_audit.baseline_separation) && typeof r.backward_audit.baseline_separation.anti_tbc_separates === 'boolean') {
      return r.backward_audit.baseline_separation.anti_tbc_separates;
    }
    return undefined;
  }

  // ---------------- Exact port of ledgerwell_carbon_audit serial & forward gates ----------------
  function carbonAudit(input) {
    const direction = typeof input.audit_direction === 'string' ? input.audit_direction : 'back-and-forward';
    const registryName = typeof input.registry_name === 'string' ? input.registry_name : null;
    const projectId = typeof input.project_id === 'string' ? input.project_id : null;
    const serialRecords = input.serial_records;
    const baselineFit = isPlainObj(input.baseline_fit) ? input.baseline_fit : null;
    const commitment = typeof input.commitment_sha256 === 'string' ? input.commitment_sha256.trim().toLowerCase() : null;
    const hasCommitment = input.commitment_sha256 !== undefined && input.commitment_sha256 !== null;
    const findings = [];

    if (!['backward', 'forward', 'back-and-forward'].includes(direction)) {
      return { status: 'INVALID-INPUT', ok: false, findings: ['audit_direction must be backward, forward, or back-and-forward'] };
    }
    if (!registryName || !registryName.trim()) {
      return { status: 'INVALID-INPUT', ok: false, findings: ['registry_name is required'] };
    }
    if (!projectId || !projectId.trim()) {
      return { status: 'INVALID-INPUT', ok: false, findings: ['project_id is required'] };
    }
    if (input.baseline_fit !== undefined && input.baseline_fit !== null && !isPlainObj(input.baseline_fit)) {
      return { status: 'INVALID-INPUT', ok: false, findings: ['baseline_fit must be an object when provided'] };
    }
    if (hasCommitment && (typeof input.commitment_sha256 !== 'string' || !HEX64_RE.test(input.commitment_sha256.trim()))) {
      return { status: 'INVALID-INPUT', ok: false, findings: ['commitment_sha256 must be a 64-character hex string'] };
    }

    const seen = new Map();
    const retiredSerials = new Set();
    const doubleRetired = [];
    const invalidStatusSerials = [];
    const bridgeAnomalies = [];
    const invalidRecords = [];

    serialRecords.forEach((rec, idx) => {
      if (!isPlainObj(rec)) { invalidRecords.push('record[' + idx + ']'); return; }
      let sid = rec.serial_id;
      const status = rec.status;
      const qty = numOf(rec.quantity_tco2e);
      const vyear = numOf(rec.vintage_year);
      if (typeof sid !== 'string' || !sid.trim()) { invalidRecords.push('record[' + idx + '].serial_id'); return; }
      sid = sid.trim();
      if (!CARBON_STATUSES.has(status)) invalidStatusSerials.push(sid);
      if (qty === undefined || qty <= 0) invalidRecords.push(sid);
      if (vyear === undefined || !Number.isInteger(vyear) || vyear < 1990 || vyear > 2100) invalidRecords.push(sid);
      if (typeof qty === 'number' && !Number.isFinite(qty)) invalidRecords.push(sid);
      if (!seen.has(sid)) seen.set(sid, []);
      seen.get(sid).push(rec);
      if (status === 'retired') {
        if (retiredSerials.has(sid) && !doubleRetired.includes(sid)) doubleRetired.push(sid);
        retiredSerials.add(sid);
      }
      if (status === 'bridged') {
        const verified = rec.bridge_verified;
        const ben = rec.beneficiary_commitment;
        const hasLock = verified === true || (typeof ben === 'string' && HEX64_RE.test(ben.trim()));
        if (verified === false || !hasLock) {
          bridgeAnomalies.push(sid);
          findings.push('unverified registry bridge or missing lock/cancellation commitment for serial ' + sid);
        }
      }
    });

    const duplicateSerials = Array.from(seen.entries()).filter(([, rs]) => rs.length > 1).map(([sid]) => sid).sort();
    const statusConflicts = [];
    for (const [sid, recs] of seen.entries()) {
      const statuses = new Set(recs.map(r => r.status));
      if (statuses.has('bridged') && (statuses.has('issued') || statuses.has('retired'))) {
        const hasLock = recs.some(r => r.bridge_verified === true || (typeof r.beneficiary_commitment === 'string' && HEX64_RE.test(r.beneficiary_commitment.trim())));
        if (!hasLock) statusConflicts.push(sid);
      }
    }

    const parcelVintages = new Map();
    for (const rec of serialRecords) {
      if (!isPlainObj(rec)) continue;
      const parcel = rec.parcel_id;
      const vyear = numOf(rec.vintage_year);
      const sid = rec.serial_id;
      if (typeof parcel === 'string' && parcel.trim() && vyear !== undefined && Number.isInteger(vyear) && typeof sid === 'string') {
        const key = parcel.trim();
        if (!parcelVintages.has(key)) parcelVintages.set(key, []);
        parcelVintages.get(key).push([vyear, sid.trim()]);
      }
    }
    const overlappingBoundaries = [];
    const sortedParcels = Array.from(parcelVintages.keys()).sort(cmpCodePoint);
    for (const parcel of sortedParcels) {
      const byYear = new Map();
      for (const [vy, sid] of parcelVintages.get(parcel)) {
        if (!byYear.has(vy)) byYear.set(vy, new Set());
        byYear.get(vy).add(sid);
      }
      for (const vy of Array.from(byYear.keys()).sort((a, b) => a - b)) {
        const sids = Array.from(byYear.get(vy));
        if (sids.length > 1) {
          overlappingBoundaries.push({ parcel_id: parcel, vintage_year: vy, serial_ids: sids.slice().sort(cmpCodePoint) });
          findings.push('overlapping parcel/vintage boundary on parcel ' + parcel + ' vintage ' + vy + ': multiple serials');
        }
      }
    }

    let netValid = 0;
    for (const [sid, recs] of seen.entries()) {
      if (recs.length === 1) {
        const rec = recs[0];
        const qty = numOf(rec.quantity_tco2e);
        if (qty !== undefined && qty > 0 && (rec.status === 'issued' || rec.status === 'bridged') && !bridgeAnomalies.includes(sid) && !invalidStatusSerials.includes(sid)) {
          netValid += qty;
        }
      }
    }

    const offending = Array.from(new Set([...duplicateSerials, ...doubleRetired, ...statusConflicts, ...invalidStatusSerials, ...bridgeAnomalies, ...invalidRecords])).sort(cmpCodePoint);
    const dcCheck = {
      duplicate_serials: duplicateSerials,
      double_retired: doubleRetired,
      net_valid_tco2e: netValid,
      offending_serials: offending,
      bridge_anomalies: Array.from(new Set(bridgeAnomalies)).sort(cmpCodePoint),
      status_conflicts: statusConflicts.slice().sort(cmpCodePoint),
      invalid_status_serials: Array.from(new Set(invalidStatusSerials)).sort(cmpCodePoint),
      invalid_records: Array.from(new Set(invalidRecords)).sort(cmpCodePoint),
      overlapping_boundaries: overlappingBoundaries
    };

    const emptyBack = { checked: false };
    const emptyFwd = { checked: false };

    if (offending.length > 0 || overlappingBoundaries.length > 0) {
      if (duplicateSerials.length) findings.push('DOUBLE-COUNT-REFUSED: duplicate serial IDs ' + duplicateSerials.join(', '));
      if (doubleRetired.length) findings.push('DOUBLE-COUNT-REFUSED: double-retired serial IDs ' + doubleRetired.join(', '));
      if (statusConflicts.length) findings.push('DOUBLE-COUNT-REFUSED: issued/bridged lock conflicts ' + statusConflicts.join(', '));
      if (bridgeAnomalies.length) findings.push('CERTIFIED-NO: unverified bridge serial IDs ' + Array.from(new Set(bridgeAnomalies)).sort(cmpCodePoint).join(', '));
      if (invalidStatusSerials.length) findings.push('CERTIFIED-NO: invalid status serial IDs ' + invalidStatusSerials.slice().join(', '));
      if (invalidRecords.length) findings.push('CERTIFIED-NO: invalid record fields ' + invalidRecords.join(', '));
      const status = (duplicateSerials.length || doubleRetired.length || statusConflicts.length) ? 'DOUBLE-COUNT-REFUSED' : 'CERTIFIED-NO';
      return { status, ok: status === 'CERTIFIED-PASS' || status === 'E233-PREDICTED-OK', findings, double_count_check: dcCheck, backward_audit: emptyBack, forward_certification: emptyFwd, commitment_sha256: commitment };
    }

    const backwardAudit = { checked: direction === 'backward' || direction === 'back-and-forward' };
    let baselineFailure = false;
    if (backwardAudit.checked) {
      backwardAudit.serial_continuity = {
        total_records: serialRecords.length,
        unique_serials: seen.size
      };
      findings.push('backward audit: serial continuity and positive quantities verified; no duplicate or double-retired serials');
      if (baselineFit !== null) {
        const anti = extractAnti(baselineFit);
        const p4 = typeof baselineFit.p4_valid === 'boolean' ? baselineFit.p4_valid : undefined;
        backwardAudit.baseline_separation = { anti_tbc_separates: anti, p4_valid: p4, pass: anti === true && p4 === true };
        if (anti !== true || p4 !== true) {
          baselineFailure = true;
          findings.push('CERTIFIED-NO: baseline separation failed (anti_tbc_separates and p4_valid must both be true)');
        }
      }
    }

    const forwardCert = { checked: direction === 'forward' || direction === 'back-and-forward' };
    let forwardNoReceipt = false;
    let forwardFailure = false;
    let e233Ok = false;
    if (forwardCert.checked) {
      if (baselineFit === null) {
        forwardNoReceipt = true;
        forwardCert.floor_boundary = 'NO-RECEIPT';
        findings.push('NO-RECEIPT: baseline_fit is required for forward ex-ante certification');
      } else {
        const B = numOf(baselineFit.B);
        const Bci = numOf(baselineFit.B_ci_upper);
        const threshold = numOf(baselineFit.threshold);
        const predictedB = baselineFit.predicted_B === null || baselineFit.predicted_B === undefined ? null : numOf(baselineFit.predicted_B);
        const anti = extractAnti(baselineFit);
        const p4 = typeof baselineFit.p4_valid === 'boolean' ? baselineFit.p4_valid : undefined;
        for (const [nm, val] of [['B', B], ['B_ci_upper', Bci], ['threshold', threshold]]) {
          if (val === undefined) {
            forwardNoReceipt = true;
            findings.push('NO-RECEIPT: baseline_fit.' + nm + ' is required and must be numeric');
          }
        }
        if (!forwardNoReceipt) {
          if (threshold <= 0 || B < 0 || Bci < 0) {
            forwardFailure = true;
            findings.push('CERTIFIED-NO: threshold must be > 0 and B/B_ci_upper >= 0');
          } else if (anti !== true || p4 !== true) {
            baselineFailure = true;
            forwardFailure = true;
            findings.push('CERTIFIED-NO: failed baseline separation on forward gate (anti_tbc_separates and p4_valid must both be true)');
          } else if (Bci > threshold || B > threshold) {
            forwardFailure = true;
            forwardCert.floor_boundary = 'NO-RECEIPT';
            findings.push('CERTIFIED-NO: permanence floor B_ci_upper ' + fmtNum(Bci) + ' exceeds threshold ' + fmtNum(threshold));
          } else {
            forwardCert.floor_boundary = 'OK';
            if (predictedB !== null) {
              if (predictedB === undefined || predictedB < 0) {
                forwardFailure = true;
                findings.push('CERTIFIED-NO: predicted_B must be numeric and >= 0 when provided');
              } else {
                const denom = B !== 0 ? Math.abs(B) : 1;
                const relGap = Math.abs(predictedB - B) / denom;
                forwardCert.predicted_boundary_transfer = { relative_gap: relGap, within_25_percent: relGap <= 0.25 };
                if (relGap <= 0.25) {
                  e233Ok = true;
                  findings.push('E233-PREDICTED-OK: predicted_B rel gap ' + relGap.toFixed(4) + ' <= 0.25 boundary transfer');
                } else {
                  forwardFailure = true;
                  findings.push('CERTIFIED-NO: predicted_B rel gap ' + relGap.toFixed(4) + ' exceeds 0.25 band');
                }
              }
            } else {
              findings.push('forward certification: B_ci_upper within threshold; no predicted_B boundary transfer');
            }
          }
        }
      }
    }

    let status;
    if (forwardNoReceipt) status = 'NO-RECEIPT';
    else if (baselineFailure || forwardFailure) status = 'CERTIFIED-NO';
    else if (e233Ok) status = 'E233-PREDICTED-OK';
    else status = 'CERTIFIED-PASS';

    return {
      status,
      ok: status === 'CERTIFIED-PASS' || status === 'E233-PREDICTED-OK',
      findings,
      double_count_check: dcCheck,
      backward_audit: backwardAudit,
      forward_certification: forwardCert,
      commitment_sha256: commitment
    };
  }

  // Baseline boundary gate without serial_records (mirrors baseline_fit threshold logic)
  function baselineFitGate(doc) {
    const bf = isPlainObj(doc.baseline_fit) ? doc.baseline_fit : doc;
    const checks = [];
    const B = numOf(bf.B);
    let Bci = numOf(bf.B_ci_upper);
    if (Bci === undefined && Array.isArray(bf.B_ci)) Bci = numOf(bf.B_ci[1]);
    const threshold = numOf(bf.threshold !== undefined ? bf.threshold : doc.threshold);
    const predictedB = bf.predicted_B === null || bf.predicted_B === undefined ? null : numOf(bf.predicted_B);
    const anti = extractAnti(bf);
    const p4Info = extractP4(bf);
    const p4 = p4Info.value;

    checks.push({
      state: anti === true ? 'pass' : 'fail',
      title: 'anti_tbc_separates === true',
      detail: anti === undefined ? 'Not supplied (required: true)' : 'Observed ' + String(anti)
    });
    checks.push({
      state: p4 === true ? 'pass' : 'fail',
      title: 'p4_valid === true (P4 floor-validity gate)',
      detail: p4 === undefined ? 'Not supplied or not derivable (required: true)' : 'Evaluated ' + String(p4) + ' (source: ' + p4Info.basis + ')'
    });

    const numericMissing = [];
    if (B === undefined) numericMissing.push('B');
    if (Bci === undefined) numericMissing.push('B_ci_upper');
    if (threshold === undefined) numericMissing.push('threshold');

    if (numericMissing.length > 0) {
      checks.push({ state: 'fail', title: 'Threshold & floor numerics present', detail: 'NO-RECEIPT: missing numeric ' + numericMissing.join(', ') });
      return { pass: false, statusCode: 'NO-RECEIPT', headline: 'Missing required baseline_fit fields (' + numericMissing.join(', ') + ')', summary: 'Fail-closed NO-RECEIPT: B, B_ci_upper (or B_ci[1]), and threshold must all be numeric to certify a floor.', checks, extraFields: { B, B_ci_upper: Bci, threshold } };
    }

    checks.push({
      state: threshold > 0 && B >= 0 && Bci >= 0 ? 'pass' : 'fail',
      title: 'Domain bounds: threshold > 0, B >= 0, B_ci_upper >= 0',
      detail: 'threshold = ' + fmtNum(threshold) + ', B = ' + fmtNum(B) + ', B_ci_upper = ' + fmtNum(Bci)
    });

    if (threshold <= 0 || B < 0 || Bci < 0) {
      return { pass: false, statusCode: 'CERTIFIED-NO', headline: 'Floor domain bounds failed', summary: 'threshold must be > 0 and B / B_ci_upper must be >= 0.', checks, extraFields: { B, B_ci_upper: Bci, threshold } };
    }

    if (anti !== true || p4 !== true) {
      return {
        pass: false,
        statusCode: 'CERTIFIED-NO',
        headline: 'Baseline separation failed (anti_tbc_separates and p4_valid must both be true)',
        summary: 'Anti-TBC separation and P4 residual validity are mandatory; neither may be false, missing, or uncertain.',
        checks,
        extraFields: { B, B_ci_upper: Bci, threshold }
      };
    }

    const withinTau = Bci <= threshold && B <= threshold;
    checks.push({
      state: withinTau ? 'pass' : 'fail',
      title: 'Permanence floor within threshold (B <= tau and B_ci_upper <= tau)',
      detail: 'B = ' + fmtNum(B) + ', B_ci_upper = ' + fmtNum(Bci) + ', threshold τ = ' + fmtNum(threshold)
    });

    if (!withinTau) {
      return {
        pass: false,
        statusCode: 'CERTIFIED-NO',
        headline: 'Permanence floor B_ci_upper exceeds threshold τ',
        summary: 'B_ci_upper ' + fmtNum(Bci) + ' exceeds threshold ' + fmtNum(threshold) + ' (floor_boundary: NO-RECEIPT).',
        checks,
        extraFields: { B, B_ci_upper: Bci, threshold }
      };
    }

    if (predictedB !== null) {
      if (predictedB === undefined || predictedB < 0) {
        checks.push({ state: 'fail', title: 'predicted_B numeric and >= 0 when provided', detail: 'Invalid predicted_B value' });
        return { pass: false, statusCode: 'CERTIFIED-NO', headline: 'predicted_B must be numeric and >= 0', summary: 'Invalid predicted_B field.', checks, extraFields: { B, B_ci_upper: Bci, threshold } };
      }
      const relGap = Math.abs(predictedB - B) / (B !== 0 ? Math.abs(B) : 1);
      checks.push({
        state: relGap <= 0.25 ? 'pass' : 'fail',
        title: 'E233 predicted_B transfer within 25% relative gap',
        detail: '|predicted_B − B| / |B| = ' + (relGap * 100).toFixed(2) + '% (band: ≤ 25%)'
      });
      if (relGap <= 0.25) {
        return { pass: true, statusCode: 'E233-PREDICTED-OK', headline: 'Predicted floor transfer confirmed within 25% band', summary: 'Baseline separation holds, floor is within τ = ' + fmtNum(threshold) + ', and predicted_B transfers within 25% relative gap.', checks, extraFields: { B, B_ci_upper: Bci, threshold, predicted_B: predictedB } };
      }
      return { pass: false, statusCode: 'CERTIFIED-NO', headline: 'predicted_B rel gap exceeds 25% band', summary: 'Relative gap ' + (relGap * 100).toFixed(2) + '% exceeds the 25% E233 transfer band.', checks, extraFields: { B, B_ci_upper: Bci, threshold, predicted_B: predictedB } };
    }

    checks.push({
      state: 'pass',
      title: 'Predicted transfer (predicted_B)',
      detail: 'predicted_B not supplied — direct threshold evaluation on fitted B and B_ci_upper (CERTIFIED-PASS branch)'
    });
    return {
      pass: true,
      statusCode: 'CERTIFIED-PASS',
      headline: 'All baseline boundary rules pass (CERTIFIED-PASS)',
      summary: 'anti_tbc_separates = true and p4_valid = true; B (' + fmtNum(B) + ') and B_ci_upper (' + fmtNum(Bci) + ') are both at or below threshold τ = ' + fmtNum(threshold) + '.',
      checks,
      extraFields: { B, B_ci_upper: Bci, threshold }
    };
  }

  // Evaluate a recorded result dictionary (from a receipt / certificate)
  function evaluateRecordedResult(r, labelPrefix = '') {
    const checks = [];
    const tag = labelPrefix ? labelPrefix + ': ' : '';
    const verdict = typeof r.verdict === 'string' ? r.verdict : undefined;
    const auditStatus = typeof r.audit_status === 'string' ? r.audit_status : undefined;
    const floorBoundary = typeof r.floor_boundary === 'string' ? r.floor_boundary : undefined;
    const floorReceipt = typeof r.floor_receipt === 'string' && r.floor_receipt ? r.floor_receipt : undefined;
    const recordedVerdict = typeof r.recorded_verdict === 'string' ? r.recorded_verdict : undefined;
    const anti = extractAnti(r);
    const p4Info = extractP4(r);
    const p4 = p4Info.value;
    const z = extractZ(r);

    checks.push({
      state: anti === true ? 'pass' : anti === false ? 'fail' : 'warn',
      title: tag + 'anti_tbc_separates',
      detail: anti === undefined ? 'Not recorded in this result object' : 'anti_tbc_separates = ' + String(anti) + (anti === false ? ' (fitted axis does not separate from shuffle null)' : '')
    });
    checks.push({
      state: p4 === true ? 'pass' : p4 === false ? 'fail' : 'warn',
      title: tag + 'p4_valid (floor validity)',
      detail: (p4 === undefined ? 'Not recorded' : 'p4_valid = ' + String(p4) + ' (' + p4Info.basis + ')') + (z !== undefined ? ' · residual-structure z = ' + fmtNum(z) + (Math.abs(z) > 6 ? ' (> 6 → false)' : Math.abs(z) > 4 ? ' (4 < |z| ≤ 6 → uncertain)' : ' (|z| ≤ 4)') : '')
    });

    if (floorBoundary !== undefined) {
      checks.push({
        state: NON_CONSUMABLE_BOUNDARIES.has(floorBoundary) ? 'fail' : floorBoundary === 'OK' ? 'pass' : 'warn',
        title: tag + 'Recorded floor_boundary',
        detail: 'floor_boundary = ' + floorBoundary + (floorBoundary === 'NO-RECEIPT' ? ' (no consumable floor receipt)' : floorBoundary === 'P4-REFUSED' ? ' (floor refused)' : '')
      });
    }
    if (verdict !== undefined || recordedVerdict !== undefined) {
      const vBad = verdict !== undefined && HARD_NON_RETRY_VERDICTS.has(verdict);
      const vGood = verdict === 'RESOLVED' || verdict === 'CERTIFIED-PASS' || (typeof verdict === 'string' && verdict.startsWith('ATTESTED'));
      checks.push({
        state: vBad ? 'fail' : vGood ? 'pass' : 'warn',
        title: tag + 'Recorded verdict',
        detail: 'verdict = ' + (verdict || '—') + (recordedVerdict ? ' · recorded_verdict = ' + recordedVerdict : '') + (verdict === 'CALIBRATE' ? ' (unearned floor — requires model calibration, hard stop)' : '')
      });
    }
    if (auditStatus !== undefined) {
      checks.push({
        state: auditStatus === 'DOUBLE-COUNT-REFUSED' || auditStatus === 'CERTIFIED-NO' ? 'fail' : POSITIVE_AUDIT_STATUSES.has(auditStatus) ? 'pass' : 'warn',
        title: tag + 'audit_status',
        detail: 'audit_status = ' + auditStatus
      });
    }

    const resultText = {
      verdict, auditStatus, floorBoundary, recordedVerdict, anti, p4, p4Basis: p4Info.basis, z,
      B: numOf(r.B), threshold: numOf(r.threshold),
      predicted_B: numOf(r.predicted_B),
      n: numOf(r.n),
      floor_validity: typeof r.floor_validity === 'string' ? r.floor_validity : undefined
    };

    // Fail-closed priority — never upgrade a refusal into a pass.
    if (auditStatus === 'DOUBLE-COUNT-REFUSED' || verdict === 'DOUBLE-COUNT-REFUSED') {
      const notes = Array.isArray(r.notes) && typeof r.notes[r.notes.length - 1] === 'string' ? r.notes[r.notes.length - 1] : '';
      return {
        pass: false, statusCode: 'DOUBLE-COUNT-REFUSED', checks, resultText,
        headline: 'Double-count / cross-registry provenance gate refuses certification',
        summary: 'Recorded audit_status is DOUBLE-COUNT-REFUSED and verdict is ' + (verdict || '—') + ' (recorded_verdict: ' + (recordedVerdict || '—') + '). ' + notes + ' This is a fail-closed hard stop.'
      };
    }

    if (floorBoundary && NON_CONSUMABLE_BOUNDARIES.has(floorBoundary)) {
      return {
        pass: false, statusCode: floorBoundary, checks, resultText,
        headline: 'Floor boundary is ' + floorBoundary + (verdict ? ' · recorded verdict ' + verdict : ''),
        summary: 'Recorded floor_boundary = ' + floorBoundary + ' is non-consumable under KERNEL_SPEC priority (NO-RECEIPT / P4-REFUSED / CI-NEGATIVE cannot be promoted to a pass)' + (verdict ? ', and the recorded verdict is ' + verdict : '') + '.'
      };
    }

    if (verdict && HARD_NON_RETRY_VERDICTS.has(verdict)) {
      return {
        pass: false, statusCode: verdict, checks, resultText,
        headline: 'Recorded verdict ' + verdict + ' is a fail-closed non-pass state',
        summary: 'The issuer recorded verdict ' + verdict + '. Terminal or calibration verdicts are hard stops and are never promoted to passes.'
      };
    }

    if (auditStatus === 'CERTIFIED-NO') {
      return {
        pass: false, statusCode: 'CERTIFIED-NO', checks, resultText,
        headline: 'Recorded audit_status CERTIFIED-NO refuses certification',
        summary: 'The recorded certificate audit_status is CERTIFIED-NO — fail-closed hard stop.'
      };
    }

    if (anti === false || p4 === false) {
      return {
        pass: false, statusCode: floorBoundary && floorBoundary !== 'OK' ? floorBoundary : 'P4-REFUSED', checks, resultText,
        headline: anti === false ? 'Anti-TBC separation failed (anti_tbc_separates = false)' : 'P4 floor-validity gate failed (p4_valid = false)',
        summary: 'Required boundary separation predicates must both hold: anti_tbc_separates = ' + String(anti) + ', p4_valid = ' + String(p4) + (z !== undefined ? ' (z = ' + fmtNum(z) + ')' : '') + '.'
      };
    }

    if (isPlainObj(r.invariants)) {
      const entries = Object.entries(r.invariants);
      let allPass = entries.length > 0;
      for (const [name, inv] of entries) {
        const att = isPlainObj(inv) ? inv.attested : undefined;
        if (att !== 'PASS') allPass = false;
        checks.push({
          state: att === 'PASS' ? 'pass' : 'fail',
          title: tag + 'Invariant: ' + name,
          detail: 'attested = ' + String(att) + (isPlainObj(inv) && inv.policy_bound ? ' · policy bound ' + inv.policy_bound : '')
        });
      }
      if (allPass && (verdict || '').startsWith('ATTESTED')) {
        return {
          pass: true, statusCode: 'ATTESTED', checks, resultText,
          headline: 'Issuer-signed pool invariant attestation — all committed checks PASS',
          summary: 'Every recorded invariant in the issuer-signed attestation reports PASS (' + entries.map(([k]) => k).join(', ') + '). Attestation is over committed aggregates, not a zero-knowledge proof.'
        };
      }
    }

    const positiveVerdict = verdict === 'RESOLVED' || verdict === 'CERTIFIED-PASS' || (typeof verdict === 'string' && verdict.startsWith('ATTESTED'));
    const positiveAudit = auditStatus !== undefined && POSITIVE_AUDIT_STATUSES.has(auditStatus);
    const positiveFloorReceipt = floorReceipt === 'PREDICTED-AND-CONFIRMED';
    const boundaryConsumable = floorBoundary === 'OK' || floorBoundary === undefined || floorBoundary === 'FLOOR-AT-ZERO';

    if ((positiveVerdict || positiveAudit || positiveFloorReceipt || floorBoundary === 'OK') && boundaryConsumable) {
      const code = verdict === 'RESOLVED' && positiveAudit ? auditStatus : (verdict || auditStatus || floorReceipt || 'CERTIFIED-PASS');
      return {
        pass: true, statusCode: code, checks, resultText,
        headline: 'Recorded boundary rules pass (' + code + ')',
        summary: 'Recorded outcome passes the boundary rules (verdict: ' + (verdict || '—') + (auditStatus ? ', audit_status: ' + auditStatus : '') + ', floor_boundary: ' + (floorBoundary || '—') + ') and neither anti-TBC nor P4 reports failure.'
      };
    }

    // Direct boolean gate objects (no recorded verdict/floor_boundary)
    if (floorBoundary === undefined && verdict === undefined && auditStatus === undefined) {
      const bothTrue = anti === true && p4 === true;
      checks.push({
        state: bothTrue ? 'pass' : 'fail',
        title: 'Combined boundary gate predicate (anti_tbc_separates ∧ p4_valid)',
        detail: 'Requires both predicates === true; got ' + String(anti) + ' and ' + String(p4)
      });
      return {
        pass: bothTrue,
        statusCode: bothTrue ? 'CERTIFIED-PASS' : 'NO-RECEIPT',
        checks, resultText,
        headline: bothTrue ? 'Supplied gate predicates both evaluate to true' : 'Required boundary predicates are missing or false',
        summary: bothTrue ? 'anti_tbc_separates === true and p4_valid === true on this input object.' : 'Fail-closed: anti_tbc_separates and p4_valid must both be present and true.'
      };
    }

    return {
      pass: false, statusCode: floorBoundary || verdict || 'NO-RECEIPT', checks, resultText,
      headline: 'Insufficient positive boundary evidence (fail-closed)',
      summary: 'No positive terminal boundary certificate could be established from the recorded fields without overriding recorded gates.'
    };
  }

  function evaluateBoundary(doc, kind) {
    if (kind === 'scenario' || kind === 'gate-object') {
      if (Array.isArray(doc.serial_records)) {
        if (doc.serial_records.length === 0) {
          return { pass: false, statusCode: 'INVALID-INPUT', headline: 'serial_records must be non-empty', summary: 'Empty serial_records list fails closed.', checks: [{ state: 'fail', title: 'serial_records non-empty', detail: 'serial_records is required (non-empty list)' }], extraFields: {} };
        }
        const out = carbonAudit(doc);
        const checks = [];
        if (out.double_count_check) {
          const dc = out.double_count_check;
          checks.push({
            state: (dc.duplicate_serials.length || dc.double_retired.length || dc.status_conflicts.length) ? 'fail' : 'pass',
            title: 'Double-count & serial integrity gate',
            detail: 'duplicates: ' + (dc.duplicate_serials.join(', ') || 'none') + ' · double-retired: ' + (dc.double_retired.join(', ') || 'none') + ' · lock conflicts: ' + (dc.status_conflicts.join(', ') || 'none')
          });
          checks.push({
            state: (dc.bridge_anomalies.length || dc.overlapping_boundaries.length || dc.invalid_records.length || dc.invalid_status_serials.length) ? 'fail' : 'pass',
            title: 'Bridge verification, status & parcel/vintage checks',
            detail: 'unverified bridges: ' + (dc.bridge_anomalies.length || 0) + ' · parcel/vintage overlaps: ' + dc.overlapping_boundaries.length + ' · invalid records/statuses: ' + (dc.invalid_records.length + dc.invalid_status_serials.length) + ' · net_valid_tco2e = ' + fmtNum(dc.net_valid_tco2e)
          });
        }
        if (out.backward_audit && out.backward_audit.baseline_separation) {
          const bs = out.backward_audit.baseline_separation;
          checks.push({ state: bs.pass ? 'pass' : 'fail', title: 'Backward baseline separation', detail: 'anti_tbc_separates = ' + String(bs.anti_tbc_separates) + ', p4_valid = ' + String(bs.p4_valid) });
        }
        if (out.forward_certification && out.forward_certification.checked) {
          checks.push({ state: out.forward_certification.floor_boundary === 'OK' ? 'pass' : 'fail', title: 'Forward certification boundary', detail: 'floor_boundary = ' + (out.forward_certification.floor_boundary || (out.status === 'E233-PREDICTED-OK' ? 'OK' : '—')) });
        }
        for (const f of out.findings) {
          const isNeg = /REFUSED|CERTIFIED-NO|NO-RECEIPT|unverified/.test(f);
          checks.push({ state: isNeg ? 'fail' : 'info', title: isNeg ? 'Rule finding' : 'Audit finding', detail: f });
        }
        const bf = isPlainObj(doc.baseline_fit) ? doc.baseline_fit : {};
        return {
          pass: !!out.ok,
          statusCode: out.status,
          headline: out.ok ? 'Carbon / baseline audit gate returned ' + out.status : 'Carbon / baseline audit gate refused (' + out.status + ')',
          summary: 'Evaluated with the exact deterministic rules of ledgerwell_carbon_audit (direction: ' + (doc.audit_direction || 'back-and-forward') + '). Findings: ' + out.findings.join(' | '),
          checks,
          extraFields: { net_valid_tco2e: out.double_count_check ? out.double_count_check.net_valid_tco2e : undefined, B: numOf(bf.B), threshold: numOf(bf.threshold) }
        };
      }
      return baselineFitGate(doc);
    }

    const rec = getRec(doc);
    if (rec) {
      const r = getResultObj(rec);
      if (!r) {
        const hasEmptyResult = isPlainObj(rec.result) || isPlainObj(rec.certificate && rec.certificate.result);
        return {
          pass: false,
          statusCode: 'NO-RECEIPT',
          headline: hasEmptyResult ? 'Sanitized receipt discloses no boundary result fields' : 'Receipt contains no readable result block',
          summary: hasEmptyResult
            ? 'This public receipt records result = {} (raw result referenced only by source.raw_result_sha256). anti_tbc_separates, p4_valid, and floor_boundary are not disclosed here — fail-closed NO-RECEIPT for boundary admission.'
            : 'No result fields available to evaluate boundary rules — fail-closed NO-RECEIPT.',
          checks: [
            { state: 'fail', title: 'Boundary outcome evidence present', detail: 'result object is empty or missing — no verdict, anti_tbc_separates, or p4_valid evidence' },
            { state: 'warn', title: 'Sanitized public commitment', detail: 'Receipt authenticity is established by its signature, not by undisclosed boundary fields.' }
          ],
          extraFields: {}
        };
      }

      // Flat single result vs multi-call dictionary (e.g. { credit: {...}, tbill: {...} })
      const flatKeys = ['verdict', 'audit_status', 'floor_boundary', 'anti_tbc_separates', 'p4_valid', 'B', 'floor_validity'];
      const isFlat = flatKeys.some(k => k in r) || isPlainObj(r.invariants);
      if (isFlat) {
        return evaluateRecordedResult(r);
      }
      const childCalls = Object.entries(r).filter(([, v]) => isPlainObj(v) && (('verdict' in v) || ('floor_boundary' in v) || ('anti_tbc_separates' in v) || ('floor_validity' in v)));
      if (childCalls.length > 0) {
        const subResults = childCalls.map(([name, sub]) => ({ name, out: evaluateRecordedResult(sub, name) }));
        const allPass = subResults.every(s => s.out.pass);
        const checks = subResults.flatMap(s => s.out.checks);
        const firstFail = subResults.find(s => !s.out.pass);
        const code = allPass ? (subResults[0].out.statusCode || 'RESOLVED') : (firstFail.out.resultText.floorBoundary || firstFail.out.statusCode);
        return {
          pass: allPass,
          statusCode: code,
          headline: allPass ? 'All ' + subResults.length + ' recorded sub-calls pass boundary rules' : 'Multi-call boundary refusal (' + subResults.filter(s => !s.out.pass).map(s => s.name + ': ' + s.out.statusCode).join('; ') + ')',
          summary: subResults.map(s => s.name + ' → ' + s.out.statusCode).join(' · ') + (r.outcome ? ' | Recorded outcome: ' + r.outcome : ''),
          checks,
          extraFields: { calls: childCalls.length, outcome: typeof r.outcome === 'string' ? r.outcome : undefined }
        };
      }
      return evaluateRecordedResult(r);
    }

    // Bare object with gate fields at top level
    return evaluateRecordedResult(doc);
  }

  // ---------------- Seal hash verification via Web Crypto ----------------
  async function verifySealHash(sealDoc) {
    const body = Object.create(null);
    for (const k of Object.keys(sealDoc)) if (k !== 'sha256') body[k] = sealDoc[k];
    const compactStr = pyDumps(body, { prettySep: false, ensureAscii: false });
    const defaultStr = pyDumps(body, { prettySep: true, ensureAscii: false });
    const compactHex = await sha256HexText(compactStr);
    const defaultHex = await sha256HexText(defaultStr);
    const recorded = typeof sealDoc.sha256 === 'string' ? sealDoc.sha256.toLowerCase() : '';
    let matchedForm = null;
    if (compactHex === recorded) matchedForm = 'compact';
    else if (defaultHex === recorded) matchedForm = 'default separators';
    else {
      const asciiCompact = await sha256HexText(pyDumps(body, { prettySep: false, ensureAscii: true }));
      const asciiDefault = await sha256HexText(pyDumps(body, { prettySep: true, ensureAscii: true }));
      if (asciiCompact === recorded) matchedForm = 'compact (ascii-escaped)';
      else if (asciiDefault === recorded) matchedForm = 'default separators (ascii-escaped)';
    }
    return { ok: matchedForm !== null, matchedForm, recorded, compactHex, defaultHex, recomputed: compactHex };
  }

  // ---------------- Full verification run ----------------
  let runSeq = 0;

  async function runVerification() {
    const myRun = ++runSeq;
    const btn = $('verify-btn');
    const panel = $('verify-results');
    if (btn) { btn.disabled = true; btn.setAttribute('aria-busy', 'true'); }
    if (panel) panel.setAttribute('aria-busy', 'true');
    const finish = (model) => {
      if (myRun !== runSeq) return;
      renderResults(model, myRun);
    };

    try {
      const primaryText = $('receipt-input').value;
      const sealText = $('seal-input').value;
      const rawSha = await sha256HexBytes(encoder.encode(primaryText));
      if (myRun !== runSeq) return;

      const cryptoChecks = [];
      const hashes = [];
      const details = [];
      let doc = null;
      let parseErr = null;
      try {
        doc = parseJsonExact(primaryText);
      } catch (e) {
        parseErr = e && e.message ? e.message : String(e);
      }

      if (parseErr !== null) {
        finish({
          badge: 'REFUSED',
          statusCode: 'INVALID-JSON',
          headline: 'Input is not valid JSON',
          summary: 'Parsing stopped before any cryptographic or boundary rule could run: ' + parseErr + '. Fail-closed — malformed input is always REFUSED.',
          cryptoChecks: [{ state: 'fail', title: 'JSON syntax valid', detail: parseErr }],
          boundaryChecks: [{ state: 'fail', title: 'Boundary rules evaluated', detail: 'Not evaluated — input could not be parsed as JSON.' }],
          hashes: [{ label: 'SHA-256(raw input bytes via Web Crypto)', value: rawSha }],
          details: [['Input bytes', primaryText.length]],
          limitsNote: ''
        });
        return;
      }

      let sealDoc = null;
      let sealParseErr = null;
      const sealSupplied = sealText.trim().length > 0;
      if (sealSupplied) {
        try {
          sealDoc = parseJsonExact(sealText);
          if (!isPlainObj(sealDoc)) sealParseErr = 'Companion seal JSON must be an object';
        } catch (e) {
          sealParseErr = e && e.message ? e.message : String(e);
        }
      }

      const kind = classifyDoc(doc);
      hashes.push({ label: 'SHA-256(raw input text via crypto.subtle.digest)', value: rawSha });
      hashes.push({ label: 'SHA-256(canonical Python JSON of input)', value: await sha256HexText(pyDumps(doc)) });
      if (sealSupplied) {
        hashes.push({ label: 'SHA-256(companion seal raw text)', value: await sha256HexText(sealText) });
      }
      if (myRun !== runSeq) return;

      const rec = getRec(doc);
      const sealRef = getSealRef(rec);

      // Companion seal self-integrity (applies whenever a companion seal is provided)
      let companionSealHash = null;
      let sealCrossOk = null; // null = not applicable / not supplied, true/false = evaluated
      if (sealSupplied) {
        if (sealParseErr) {
          cryptoChecks.push({ state: 'fail', title: 'Companion seal JSON valid', detail: sealParseErr });
          sealCrossOk = false;
        } else if (isPlainObj(sealDoc) && typeof sealDoc.sha256 === 'string') {
          companionSealHash = await verifySealHash(sealDoc);
          cryptoChecks.push({
            state: companionSealHash.ok ? 'pass' : 'fail',
            title: 'Companion seal SHA-256 self-hash (Web Crypto)',
            detail: companionSealHash.ok
              ? 'SHA-256(canonical seal body) == seal.sha256 (' + companionSealHash.recorded.slice(0, 16) + '…) using ' + companionSealHash.matchedForm + ' encoding'
              : 'Seal body hash does not equal seal.sha256 — seal content was modified or hash is invalid.'
          });
          hashes.push({ label: 'SHA-256(companion seal body, compact)', value: companionSealHash.compactHex });
          hashes.push({ label: 'SHA-256(companion seal body, default separators)', value: companionSealHash.defaultHex });
          if (!companionSealHash.ok) sealCrossOk = false;
        } else {
          cryptoChecks.push({ state: 'fail', title: 'Companion seal structure', detail: 'Companion JSON has no valid 64-hex sha256 field.' });
          sealCrossOk = false;
        }
      }

      // Kind-specific cryptographic verification
      if (kind === 'seal') {
        const self = await verifySealHash(doc);
        hashes.push({ label: 'SHA-256(seal body, compact)', value: self.compactHex });
        hashes.push({ label: 'SHA-256(seal body, default separators)', value: self.defaultHex });
        const sealOk = self.ok && sealCrossOk !== false;
        cryptoChecks.unshift({
          state: self.ok ? 'pass' : 'fail',
          title: 'Seal SHA-256 commitment integrity (crypto.subtle.digest)',
          detail: self.ok
            ? 'Computed SHA-256 over canonical body (all fields except "sha256") matches recorded ' + self.recorded + ' [' + self.matchedForm + ']'
            : 'MISMATCH: computed SHA-256 does not match recorded sha256 (' + (self.recorded || 'missing') + ')'
        });

        const bChecks = [];
        bChecks.push({ state: 'pass', title: 'Pre-run commitment hash self-consistency', detail: self.ok ? 'Seal body hashes to its recorded sha256' : 'Seal body hash mismatch' });
        if (isPlainObj(doc.prediction)) {
          const p = doc.prediction;
          bChecks.push({
            state: 'info',
            title: 'Sealed prediction parameters (pre-run, not an outcome)',
            detail: 'model: ' + (p.model || '—') + ' · taus: ' + (Array.isArray(p.taus) ? JSON.stringify(toPlain(p.taus)) : '—') + (p.expectation ? ' · expectation: ' + p.expectation : '')
          });
        }
        bChecks.push({
          state: 'warn',
          title: 'Outcome gates (anti_tbc_separates, p4_valid) not asserted by a seal',
          detail: 'A .seal.json commits expectations and data identity BEFORE a run. Outcome verdicts live in the paired .receipt.json — load it from the bundle selector to evaluate boundary admission.'
        });

        details.push(['Artifact type', 'Pre-run seal (.seal.json)', false]);
        details.push(['Seal name', doc.name, true]);
        details.push(['sealed_at', doc.sealed_at, true]);
        details.push(['sha256', doc.sha256, true]);
        details.push(['Hash encoding matched', self.matchedForm || 'none (mismatch)', false]);
        if (doc.seal_kind) details.push(['seal_kind', doc.seal_kind, true]);
        if (doc.source_verdict) details.push(['source_verdict (recorded label)', doc.source_verdict, true]);
        if (doc.custody) details.push(['custody', doc.custody, false]);

        if (!sealOk) {
          finish({
            badge: 'REFUSED',
            statusCode: 'SEAL-HASH-MISMATCH',
            headline: 'Seal SHA-256 mismatch — seal integrity REFUSED',
            summary: 'Real Web Crypto SHA-256 over the canonical seal body does not equal the recorded sha256 field (or a supplied companion cross-check failed). Even one modified character breaks the commitment.',
            cryptoChecks, boundaryChecks: bChecks, hashes, details,
            limitsNote: 'Seal hash verification computes real SHA-256 in your browser over Python-canonical JSON (both compact and default separator encodings accepted, matching verify_bundle.py). It proves commitment integrity, not a boundary pass.'
          });
          return;
        }

        finish({
          badge: 'VALID',
          statusCode: 'SEAL-HASH-VALID',
          headline: 'Seal commitment SHA-256 verified — pre-run commitment intact',
          summary: 'Computed SHA-256 over the canonical seal body matches its recorded sha256 (' + self.matchedForm + ' encoding). This VALID badge attests cryptographic commitment integrity of the .seal.json only — it is a pre-run seal, not an audit pass on anti_tbc_separates or p4_valid.',
          cryptoChecks, boundaryChecks: bChecks, hashes, details,
          limitsNote: 'A .seal.json proves what was committed before execution; it never certifies that the outcome passed. Pair with its .receipt.json (use Load from bundle or paste into both panes) to evaluate cryptographic signature + boundary rules together.'
        });
        return;
      }

      let cryptoOk = false;
      let boundary = null;
      let limitsExtra = '';

      let edUnsupported = false;
      if (kind === 'ed25519-receipt' || kind === 'unsigned-receipt-wrapper' && rec && isPlainObj(doc.signature) && typeof doc.signature.sig_hex === 'string') {
        const sigHex = doc.signature && doc.signature.sig_hex;
        const msgBytes = encoder.encode(pyDumps(rec));
        let ed = { supported: false, ok: false, reason: 'missing signature' };
        if (typeof sigHex === 'string' && sigHex) {
          try {
            ed = await verifyEd25519Hex(sigHex, msgBytes);
          } catch (e) {
            const name = e && e.name ? String(e.name) : '';
            if (name === 'NotSupportedError' || name === 'InvalidAccessError' || name === 'AlgorithmNotSupportedError') {
              ed = { supported: false, ok: false, reason: 'This browser Web Crypto implementation does not support Ed25519 verification.' };
            } else {
              ed = { supported: true, ok: false, reason: e && e.message ? e.message : 'Ed25519 verify error' };
            }
          }
        }
        edUnsupported = (ed.supported === false);
        hashes.push({ label: 'SHA-256(canonical signed receipt payload)', value: await sha256HexText(pyDumps(rec)) });
        const edState = ed.ok ? 'pass' : (ed.supported === false ? 'unsupported' : 'fail');
        const edDetail = ed.ok
          ? 'crypto.subtle.verify Ed25519 returned true over Python-canonical receipt bytes (sort_keys=True, UTF-8, ensure_ascii=False) using LedgerWell published public root key.'
          : (ed.supported === false
            ? 'This browser\'s Web Crypto has no Ed25519. SHA-256 and digest-binding checks below are still valid; use the offline verifier for the signature.'
            : (ed.reason ? 'Ed25519 verification failed: ' + ed.reason : 'Ed25519 signature INVALID - payload differs from what the issuer signed, or key mismatch.'));
        cryptoChecks.unshift({
          state: edState,
          title: 'Issuer Ed25519 signature over canonical receipt (Web Crypto)',
          detail: edDetail
        });
        if (doc.signature && doc.signature.key) {
          cryptoChecks.push({ state: 'info', title: 'Key reference recorded in receipt', detail: String(doc.signature.key) + ' (verified against site-pinned public root key, sha256 commitment cross-checked offline in bundle)' });
        }

        if (sealRef && sealRef.sha256) {
          if (sealDoc && companionSealHash) {
            const sealBodyObj = Object.create(null);
            for (const k of Object.keys(sealDoc)) if (k !== 'sha256') sealBodyObj[k] = sealDoc[k];
            const refHex = String(sealRef.sha256).toLowerCase();
            const formHexes = [
              await sha256HexText(pyDumps(sealBodyObj, { prettySep: false, ensureAscii: false })),
              await sha256HexText(pyDumps(sealBodyObj, { prettySep: true, ensureAscii: false })),
              await sha256HexText(pyDumps(sealBodyObj, { prettySep: false, ensureAscii: true })),
              await sha256HexText(pyDumps(sealBodyObj, { prettySep: true, ensureAscii: true }))
            ];
            const computedMatchesRef = formHexes.some(h => h === refHex);
            const recordedMatchesRef = String(sealDoc.sha256).toLowerCase() === refHex;
            sealCrossOk = (companionSealHash.ok && computedMatchesRef && recordedMatchesRef) && sealCrossOk !== false;
            cryptoChecks.push({
              state: sealCrossOk ? 'pass' : 'fail',
              title: 'Receipt ↔ seal SHA-256 cross-binding',
              detail: sealCrossOk
                ? 'receipt seal binding == seal.sha256 == recomputed SHA-256(seal body) (' + refHex.slice(0, 16) + '…)'
                : 'MISMATCH: receipt seal reference (' + refHex.slice(0, 16) + '…) does not match supplied seal hash (' + String(sealDoc.sha256 || '').slice(0, 16) + '…). Wrong or tampered companion seal.'
            });
            const sealSrc = sealDoc.source_commitment_sha256;
            const resObj = getResultObj(rec) || {};
            const resLeaf = resObj.source_leaf_sha256;
            if (typeof sealSrc === 'string' && typeof resLeaf === 'string') {
              const eq = sealSrc.toLowerCase() === resLeaf.toLowerCase();
              cryptoChecks.push({
                state: eq ? 'pass' : 'fail',
                title: 'Seal source_commitment_sha256 ↔ certificate source_leaf_sha256',
                detail: eq ? 'Both commit to ' + sealSrc.slice(0, 16) + '…' : 'MISMATCH: seal source commitment differs from certificate source_leaf_sha256'
              });
              if (!eq) sealCrossOk = false;
            }
          } else {
            cryptoChecks.push({
              state: 'info',
              title: 'Seal binding protected by Ed25519 signature (companion seal not loaded)',
              detail: 'receipt binds seal ' + (sealRef.file || '') + ' → sha256 ' + String(sealRef.sha256).slice(0, 16) + '… Because seal reference is inside the signed receipt, its hash binding is covered by Ed25519. Paste the .seal.json to cross-check its body bytes.'
            });
          }
        } else if (rec && rec.why_no_seal) {
          cryptoChecks.push({
            state: 'warn',
            title: 'No pre-run seal recorded for this axis (disclosed by issuer)',
            detail: String(rec.why_no_seal)
          });
        } else if (rec && !sealRef) {
          cryptoChecks.push({ state: 'warn', title: 'No seal reference in receipt', detail: 'Receipt carries no seal binding block.' });
        }

        if (sealCrossOk === false) cryptoOk = false;
        else if (edUnsupported) cryptoOk = null;
        else cryptoOk = !!ed.ok && sealCrossOk !== false;

        boundary = evaluateBoundary(doc, kind);
        limitsExtra = 'Browser checks real Ed25519 signatures and seal SHA-256 bindings locally; it does not re-execute the engine or re-verify Lean proofs. Verifying a signature proves the issuer signed those exact fields — it does not turn a recorded NO-RECEIPT or CALIBRATE verdict into a pass.';
      } else if (kind === 'rail-receipt') {
        const sig = doc.signature || {};
        const mcp = sig.mcp || {};
        const base = isPlainObj(mcp.baseline_signature) ? mcp.baseline_signature : {};
        const signedPayload = isPlainObj(base.payload) ? base.payload : mcp.payload;
        const certObj = rec.certificate;
        const structChecks = [];

        const schemeOk = typeof sig.scheme === 'string' && sig.scheme.includes('certified-compute-mcp');
        structChecks.push({ name: 'signature.scheme certified-compute-mcp', ok: schemeOk });

        const payloadEqCert = isPlainObj(signedPayload) && isPlainObj(certObj) && pyDumps(signedPayload) === pyDumps(certObj);
        structChecks.push({ name: 'signed_payload == receipt.certificate', ok: payloadEqCert });

        let leafOk = false;
        let computedLeafHex = '';
        if (isPlainObj(signedPayload)) {
          const cForms = [
            await sha256HexText(pyDumps(signedPayload, { ensureAscii: false })),
            await sha256HexText(pyDumps(signedPayload, { ensureAscii: true }))
          ];
          computedLeafHex = cForms[0];
          leafOk = typeof rec.leaf_sha256 === 'string' && cForms.includes(rec.leaf_sha256.toLowerCase());
        }
        structChecks.push({ name: 'leaf_sha256 Web Crypto SHA-256 match', ok: leafOk });
        hashes.push({ label: 'Computed SHA-256(canonical signed_payload)', value: computedLeafHex });
        hashes.push({ label: 'Recorded receipt.leaf_sha256', value: rec.leaf_sha256 });
        if (rec.merkle_root) hashes.push({ label: 'Recorded receipt.merkle_root', value: rec.merkle_root });

        const ta = typeof rec.trust_anchor === 'string' ? rec.trust_anchor : '';
        const taOk = ta.includes('certified-compute') && ta.includes('renewal');
        structChecks.push({ name: 'trust_anchor renewal reference', ok: taOk });

        const kindOk = (rec.kind || (certObj && certObj.kind)) === 'ledgerwell-engine-receipt';
        structChecks.push({ name: 'kind == ledgerwell-engine-receipt', ok: kindOk });

        const reqFields = ['name', 'created', 'result', 'provenance'];
        const reqOk = reqFields.every(f => (rec[f] !== undefined && rec[f] !== null) || (certObj && certObj[f] !== undefined && certObj[f] !== null));
        structChecks.push({ name: 'required certificate fields present', ok: reqOk });

        const structureOk = structChecks.every(s => s.ok);
        cryptoChecks.unshift({
          state: leafOk ? 'pass' : 'fail',
          title: 'leaf_sha256 verified with real Web Crypto SHA-256',
          detail: leafOk
            ? 'SHA-256(canonical JSON of signed_payload) == receipt.leaf_sha256 (' + String(rec.leaf_sha256).slice(0, 20) + '…). Any edit inside the certificate breaks this digest.'
            : 'leaf_sha256 MISMATCH — SHA-256 of canonical signed_payload does not match receipt.leaf_sha256.'
        });
        for (const sc of structChecks.filter(s => s.name !== 'leaf_sha256 Web Crypto SHA-256 match')) {
          cryptoChecks.push({ state: sc.ok ? 'pass' : 'fail', title: sc.name, detail: sc.ok ? 'Verified' : 'Failed rail structural binding check' });
        }
        cryptoChecks.push({
          state: 'warn',
          title: 'Lamport-Merkle + physical-cost burn signature — not verified in browser',
          detail: 'Hash-Lamport (pqc_sign) and sequential burn (burn_bind) verification require the rail vendor modules. In the browser we verify leaf_sha256, canonical payload==certificate, structure, and seal bindings — full rail signature authenticity must be confirmed offline with python3 verifier/verify_bundle.py (which fails closed when those modules are absent).'
        });

        if (sealRef && sealRef.sha256 && sealDoc && companionSealHash) {
          const refHex = String(sealRef.sha256).toLowerCase();
          const sealBodyObj = Object.create(null);
          for (const k of Object.keys(sealDoc)) if (k !== 'sha256') sealBodyObj[k] = sealDoc[k];
          const h1 = await sha256HexText(pyDumps(sealBodyObj, { prettySep: false }));
          const h2 = await sha256HexText(pyDumps(sealBodyObj, { prettySep: true }));
          const crossOk = companionSealHash.ok && String(sealDoc.sha256).toLowerCase() === refHex && (h1 === refHex || h2 === refHex);
          sealCrossOk = crossOk && sealCrossOk !== false;
          cryptoChecks.push({
            state: sealCrossOk ? 'pass' : 'fail',
            title: 'Certificate seal reference ↔ companion seal cross-check',
            detail: sealCrossOk ? 'certificate.seal.sha256 == seal.sha256 == recomputed body hash (' + refHex.slice(0, 16) + '…)' : 'Companion seal hash does not match certificate.seal.sha256.'
          });
          const resObj = getResultObj(rec) || {};
          if (typeof sealDoc.source_commitment_sha256 === 'string' && typeof resObj.source_leaf_sha256 === 'string') {
            const eq = sealDoc.source_commitment_sha256.toLowerCase() === resObj.source_leaf_sha256.toLowerCase();
            cryptoChecks.push({
              state: eq ? 'pass' : 'fail',
              title: 'Seal source_commitment_sha256 ↔ source_leaf_sha256',
              detail: eq ? 'Cross-artifact commitment binding matches (' + sealDoc.source_commitment_sha256.slice(0, 16) + '…)' : 'Seal source commitment differs from certificate source_leaf_sha256'
            });
            if (!eq) sealCrossOk = false;
          }
        } else if (sealRef && sealRef.sha256 && !sealDoc) {
          cryptoChecks.push({
            state: 'info',
            title: 'certificate.seal reference recorded',
            detail: (sealRef.file || '') + ' → ' + String(sealRef.sha256).slice(0, 16) + '… (companion seal textarea empty — load it to cross-check)'
          });
        }

        const hashAndStructOk = leafOk && structureOk && sealCrossOk !== false;
        cryptoOk = hashAndStructOk;
        boundary = evaluateBoundary(doc, kind);
        limitsExtra = 'Rail-MCP browser scope: leaf_sha256 and seal hashes are computed with real Web Crypto SHA-256. Lamport-Merkle and physical-cost burn signatures are NOT verified in this browser pane (fail-closed offline verifier: python3 verifier/verify_bundle.py). Carbon screening results are candidate-level provenance screens, not findings of double counting for any individual credit or project, and not investment advice.';
      } else if (kind === 'unsigned-receipt-wrapper') {
        cryptoChecks.unshift({
          state: 'fail',
          title: 'Issuer cryptographic signature present and verifiable',
          detail: 'This document is wrapped or shaped as a LedgerWell receipt, but carries no verifiable Ed25519 sig_hex or certified-compute-mcp signature block. Unsigned receipt claims fail closed.'
        });
        cryptoOk = false;
        boundary = evaluateBoundary(doc, kind);
        limitsExtra = 'Receipt-shaped objects must carry a valid issuer signature. Boundary fields alone never substitute for issuer authentication.';
      } else {
        // Unsigned scenario or gate object — boundary evaluation only, never claim signature proof
        let scenarioHashOk = true;
        if (isPlainObj(doc.source_fit) && typeof doc.source_fit_sha256 === 'string') {
          const computedFitSha = await sha256HexText(pyDumps(doc.source_fit));
          hashes.push({ label: 'Computed SHA-256(canonical source_fit)', value: computedFitSha });
          hashes.push({ label: 'Recorded scenario source_fit_sha256', value: doc.source_fit_sha256 });
          scenarioHashOk = computedFitSha === doc.source_fit_sha256.toLowerCase();
          cryptoChecks.push({
            state: scenarioHashOk ? 'pass' : 'fail',
            title: 'Scenario source_fit SHA-256 integrity (Web Crypto)',
            detail: scenarioHashOk
              ? 'Embedded source_fit values hash exactly to source_fit_sha256 — the published fit parameters were not edited.'
              : 'source_fit content does not match source_fit_sha256 — embedded fit values were modified.'
          });
        }
        cryptoChecks.push({
          state: 'info',
          title: 'Issuer signature: none claimed (unsigned sandbox input)',
          detail: 'This textarea content is an unsigned scenario / gate-check input, not an issuer-signed .receipt.json. Web Crypto SHA-256 above proves exact byte digests; boundary admission below evaluates mathematical gate rules only.'
        });
        cryptoOk = scenarioHashOk;
        boundary = evaluateBoundary(doc, kind);

        // Cross-check scenario source_fit consistency against baseline_fit when both exist
        if (isPlainObj(doc.source_fit) && isPlainObj(doc.baseline_fit)) {
          const sf = doc.source_fit, bf = doc.baseline_fit;
          const bConsistent = numOf(sf.B) === undefined || numOf(bf.B) === undefined || numOf(sf.B) === numOf(bf.B);
          const antiConsistent = sf.anti_tbc_separates === undefined || bf.anti_tbc_separates === undefined || sf.anti_tbc_separates === bf.anti_tbc_separates;
          if (boundary.extraFields) {
            const ok = bConsistent && antiConsistent;
            boundary.checks.push({
              state: ok ? 'pass' : 'fail',
              title: 'Scenario consistency: baseline_fit matches source_fit provenance',
              detail: ok ? 'B and anti_tbc_separates in baseline_fit match the committed source_fit' : 'baseline_fit values differ from source_fit provenance — inconsistent scenario inputs'
            });
            if (!ok) boundary.pass = false;
          }
        }

        limitsExtra = (typeof doc.disclosure === 'string' ? doc.disclosure + ' ' : '') + 'Unsigned inputs carry no issuer cryptographic attestation: a VALID badge on an unsigned scenario means only that the evaluated boundary rules pass on the numbers supplied. For signed public receipts with verified Ed25519 signatures and recorded outcomes, choose any .receipt.json from the bundle selector above.';
      }

      if (myRun !== runSeq) return;

      // Merge supplementary detail fields
      const resForDetails = getResultObj(rec) || (isPlainObj(doc.result) ? doc.result : (isPlainObj(doc.baseline_fit) ? doc.baseline_fit : doc));
      const certName = rec ? (rec.name || (rec.certificate && rec.certificate.name)) : (doc.name || doc.scenario_name || doc.project_id || doc.registry_name);
      const rMeta = boundary.resultText || {};
      const rt = Object.assign({}, rMeta);

      details.unshift(['Artifact type',
        kind === 'ed25519-receipt' ? 'Ed25519 signed receipt (.receipt.json)'
          : kind === 'rail-receipt' ? 'Rail-MCP receipt (certified-compute-mcp)'
            : kind === 'unsigned-receipt-wrapper' ? 'Unsigned receipt wrapper (REFUSED)'
              : kind === 'scenario' ? 'Unsigned boundary scenario'
                : 'Boundary gate JSON object', false]);
      details.push(['Name / scenario', certName, false]);
      if (rt.verdict) details.push(['verdict (recorded)', rt.verdict, true]);
      else if (resForDetails.verdict) details.push(['verdict (recorded)', resForDetails.verdict, true]);
      if (rt.auditStatus) details.push(['audit_status', rt.auditStatus, true]);
      if (rt.recordedVerdict) details.push(['recorded_verdict', rt.recordedVerdict, true]);
      if (rt.floorBoundary) details.push(['floor_boundary (recorded)', rt.floorBoundary, true]);
      if (rt.floor_validity) details.push(['floor_validity', rt.floor_validity, true]);

      const antiShown = rt.anti !== undefined ? rt.anti : extractAnti(resForDetails);
      const p4Obj = extractP4(resForDetails);
      details.push(['anti_tbc_separates', antiShown === undefined ? 'not recorded' : String(antiShown), true]);
      details.push(['p4_valid', p4Obj.value === undefined ? 'not recorded' : String(p4Obj.value) + ' (' + p4Obj.basis + ')', true]);
      if (rt.z !== undefined) details.push(['residual-structure z', fmtNum(rt.z) + (Math.abs(rt.z) > 6 ? ' (false > 6)' : Math.abs(rt.z) > 4 ? ' (uncertain > 4)' : ' (≤ 4)'), true]);
      if (rt.n !== undefined) details.push(['n (observations)', String(rt.n), true]);
      const BShown = rt.B !== undefined ? rt.B : (boundary.extraFields && boundary.extraFields.B);
      if (BShown !== undefined) details.push(['B (floor estimate)', fmtNum(BShown), true]);
      const thShown = (boundary.extraFields && boundary.extraFields.threshold !== undefined) ? boundary.extraFields.threshold : numOf(resForDetails.threshold);
      if (thShown !== undefined) details.push(['threshold τ', fmtNum(thShown), true]);
      if (rec && rec.engine && rec.engine.lean_commit) details.push(['Lean commit (recorded)', String(rec.engine.lean_commit).slice(0, 12) + '…', true]);
      if (rec && rec.provenance) details.push(['provenance', String(rec.provenance), true]);
      if (rec && rec.limits) details.push(['issuer limits note', String(rec.limits), false]);

      const edSigUnsupported = (kind === 'ed25519-receipt' && edUnsupported === true);
      const overallValid = kind === 'unsigned-receipt-wrapper'
        ? false
        : (edSigUnsupported ? false : (!!cryptoOk && !!boundary.pass));

      let badge = overallValid ? 'VALID' : 'REFUSED';
      let statusCode = boundary.statusCode || 'NO-RECEIPT';
      let headline = boundary.headline;
      let summary = boundary.summary;

      if (edSigUnsupported) {
        badge = 'UNSUPPORTED';
        statusCode = 'SIGNATURE-UNSUPPORTED';
        if (boundary.pass) {
          headline = 'Signature not checked in this browser (Ed25519 unavailable)';
          summary = 'This browser Web Crypto implementation does not support Ed25519 verification, so the issuer signature was not checked here. SHA-256 and digest-binding checks shown below are still valid; use the offline verifier for full signature verification. ' + boundary.summary;
        } else {
          headline = 'Signature not checked in this browser; boundary rules refuse admission';
          summary = 'This browser Web Crypto implementation does not support Ed25519 verification, so the issuer signature was not checked here. The recorded boundary fields still refuse admission (' + boundary.statusCode + '). ' + boundary.summary;
        }
      } else if (overallValid && kind === 'ed25519-receipt') {
        summary = 'Ed25519 signature VERIFIED via Web Crypto (issuer authenticity confirmed)' + (sealCrossOk === true ? ', companion seal SHA-256 cross-binding VERIFIED' : '') + '. ' + boundary.summary;
      } else if (!overallValid && kind === 'ed25519-receipt') {
        if (!cryptoOk) {
          statusCode = 'SIGNATURE-INVALID';
          headline = 'Cryptographic integrity failed - receipt REFUSED';
          summary = (boundary.pass
            ? 'Although the stated boundary fields read ' + boundary.statusCode + ', Ed25519 signature or seal cross-binding verification FAILED. A forged or altered payload can claim any verdict, so the artifact is REFUSED.'
            : 'Ed25519 signature or seal cross-binding verification FAILED (payload altered or wrong companion seal), and recorded boundary fields also refuse admission (' + boundary.statusCode + '). Fail-closed REFUSED.');
        } else {
          summary = 'Cryptographic authenticity VERIFIED (issuer Ed25519 signature' + (sealCrossOk === true ? ' and seal SHA-256 binding' : '') + ' check out), but the authentic receipt itself refuses boundary admission: ' + boundary.summary + ' Authenticity of a refusal is still a refusal.';
        }
      } else if (kind === 'rail-receipt') {
        if (overallValid) {
          statusCode = boundary.statusCode || 'RESOLVED';
          summary = 'Browser checks passed: ' + summary + ' Note: Lamport-Merkle and physical-cost burn rail signatures are not verified in this pane (run offline verify_bundle.py for full rail signature verification).';
        } else if (!boundary.pass && cryptoOk) {
          summary = 'Leaf SHA-256 integrity and certificate/seal structural bindings verified with Web Crypto, but recorded boundary rules refuse admission: ' + boundary.summary + ' ' + (limitsExtra ? 'Full rail signature check remains offline-only (verify_bundle.py).' : '');
        } else if (!cryptoOk) {
          statusCode = 'INTEGRITY-REFUSED';
          headline = 'Cryptographic integrity / hash binding check failed';
          summary = 'Real Web Crypto SHA-256 digest over canonical signed_payload does not match recorded leaf_sha256, or a structural/seal binding failed. REFUSED fail-closed. ' + boundary.summary;
        }
      } else if (kind === 'scenario' || kind === 'gate-object') {
        if (!cryptoOk && scenarioHashFailureMessage(doc)) {
          statusCode = 'SCENARIO-HASH-MISMATCH';
          headline = 'Embedded scenario commitment hash mismatch';
          summary = 'source_fit values were modified without matching source_fit_sha256 — Web Crypto SHA-256 mismatch. ' + boundary.summary;
        } else if (overallValid) {
          summary = summary + ' Badge reflects boundary rules on this explicitly unsigned scenario (not an issuer-signed receipt).';
        }
      }

      finish({
        badge,
        statusCode,
        headline,
        summary,
        cryptoChecks,
        boundaryChecks: boundary.checks,
        hashes,
        details,
        limitsNote: limitsExtra,
        kind
      });
    } catch (err) {
      finish({
        badge: 'REFUSED',
        statusCode: 'VERIFIER-ERROR',
        headline: 'Verification could not complete — fail closed',
        summary: 'An unexpected error occurred during verification (' + (err && err.message ? err.message : String(err)) + '). Fail-closed default: REFUSED. Confirm the page is open over HTTPS or localhost with Web Crypto enabled.',
        cryptoChecks: [{ state: 'fail', title: 'Web Crypto execution', detail: err && err.message ? err.message : String(err) }],
        boundaryChecks: [{ state: 'fail', title: 'Boundary evaluation completed', detail: 'Aborted due to verifier error — never treated as a pass.' }],
        hashes: [],
        details: [],
        limitsNote: ''
      });
    } finally {
      if (myRun === runSeq) {
        if (btn) { btn.disabled = false; btn.removeAttribute('aria-busy'); }
        if (panel) panel.setAttribute('aria-busy', 'false');
      }
    }
  }

  function scenarioHashFailureMessage(doc) {
    return isPlainObj(doc) && isPlainObj(doc.source_fit) && typeof doc.source_fit_sha256 === 'string';
  }

  function renderResults(model, seq) {
    const banner = $('verdict-banner');
    const badge = $('verdict-badge');
    const codeEl = $('verdict-status-code');
    const headEl = $('verdict-headline');
    const sumEl = $('verdict-summary');
    const cryptoUl = $('crypto-checks');
    const boundUl = $('boundary-checks');
    const hashDl = $('hash-grid');
    const detDl = $('detail-grid');
    const limitsEl = $('limits-note');
    const resultsPanel = $('verify-results');

    banner.classList.toggle('valid', model.badge === 'VALID');
    banner.classList.toggle('refused', model.badge === 'REFUSED');
    banner.classList.toggle('unsupported', model.badge === 'UNSUPPORTED');
    badge.classList.toggle('valid', model.badge === 'VALID');
    badge.classList.toggle('refused', model.badge === 'REFUSED');
    badge.classList.toggle('unsupported', model.badge === 'UNSUPPORTED');
    badge.textContent = model.badge;
    codeEl.textContent = model.statusCode;
    headEl.textContent = model.headline;
    sumEl.textContent = model.summary;

    clearNode(cryptoUl);
    for (const item of model.cryptoChecks) appendCheckItem(cryptoUl, item);
    clearNode(boundUl);
    for (const item of model.boundaryChecks) appendCheckItem(boundUl, item);
    clearNode(hashDl);
    for (const h of model.hashes) appendHashRow(hashDl, h.label, h.value);
    clearNode(detDl);
    for (const d of model.details) appendDetail(detDl, d[0], d[1], d[2] !== false);

    if (model.limitsNote) {
      limitsEl.hidden = false;
      limitsEl.textContent = model.limitsNote;
    } else {
      limitsEl.hidden = true;
      limitsEl.textContent = '';
    }

    resultsPanel.dataset.badge = model.badge;
    resultsPanel.dataset.status = model.statusCode;
    if (typeof seq === 'number') resultsPanel.dataset.runSeq = String(seq);
    resultsPanel.setAttribute('aria-busy', 'false');
    if (model.kind) resultsPanel.dataset.kind = model.kind;
    else delete resultsPanel.dataset.kind;
  }

  // ---------------- Presets & bundle loading ----------------
  let sealManuallyCleared = false;
  let currentBaseLabel = PRESET1_LABEL;

  function setActivePreset(presetKey) {
    document.querySelectorAll('.preset-btn[data-preset]').forEach(b => {
      b.classList.toggle('active', b.dataset.preset === presetKey);
    });
  }

  function updateByteCounter() {
    const text = $('receipt-input').value;
    const bytes = encoder.encode(text).length;
    $('byte-counter').textContent = bytes.toLocaleString('en-US') + ' bytes';
  }

  function markPresetLabels(label) {
    currentBaseLabel = label;
    $('active-source-label').textContent = label;
  }

  let loadTokenCounter = 0;

  async function loadPreset1(autoVerify = true) {
    ++loadTokenCounter; // cancel any in-flight sample fetch loaders
    ++runSeq; // invalidate any in-flight verification run
    sealManuallyCleared = false;
    setActivePreset('polymarket');
    $('bundle-select').value = '';
    markPresetLabels(PRESET1_LABEL + ' — unsigned boundary scenario');
    $('receipt-input').value = JSON.stringify(PRESET1_DOC, null, 2);
    $('seal-input').value = '';
    updateByteCounter();
    if (autoVerify) await runVerification();
  }

  async function loadSampleSafe(relPath, label, presetKey, autoPair = true) {
    const myToken = ++loadTokenCounter;
    sealManuallyCleared = false;
    setActivePreset(presetKey || null);
    markPresetLabels(label);
    const isSeal = relPath.includes('/seals/') || relPath.endsWith('.seal.json');
    const relClean = relPath.replace(/^\.\//, '');
    const rawRel = relClean.replace(/^samples\//, '');
    const text = await fetchTextFrom(['./' + relClean, RAW_BUNDLE_BASE + rawRel]);
    if (myToken !== loadTokenCounter) return;
    if (text === null) {
      markPresetLabels(label + ' (fetch failed)');
      renderResults({
        badge: 'REFUSED',
        statusCode: 'LOAD-FAILED',
        headline: 'Could not fetch sample file',
        summary: 'Fetch of ' + relClean + ' failed. Serve this directory over HTTP(S) (for example python3 -m http.server) or paste JSON directly into the textarea.',
        cryptoChecks: [{ state: 'fail', title: 'Sample fetch', detail: 'Could not load ' + relClean }],
        boundaryChecks: [{ state: 'fail', title: 'Boundary rules', detail: 'Not evaluated.' }],
        hashes: [], details: [], limitsNote: ''
      });
      return;
    }
    $('receipt-input').value = text;
    if (isSeal) {
      $('seal-input').value = '';
    } else if (autoPair && $('auto-seal-toggle').checked) {
      const sealName = sealNameForReceiptText(text);
      if (sealName) {
        const sealTxt = await fetchTextFrom(['./samples/seals/' + sealName, RAW_BUNDLE_BASE + 'seals/' + sealName]);
        if (myToken !== loadTokenCounter) return;
        $('seal-input').value = sealTxt || '';
      } else {
        $('seal-input').value = '';
      }
    } else {
      $('seal-input').value = '';
    }
    if (myToken !== loadTokenCounter) return;
    updateByteCounter();
    await runVerification();
  }

  function sealNameForReceiptText(text) {
    try {
      const parsed = parseJsonExact(text);
      const ref = getSealRef(getRec(parsed));
      if (!ref || !ref.file) return null;
      const base = String(ref.file).split(/[\\/]/).pop();
      return BUNDLE_SEALS.includes(base) ? base : null;
    } catch (_e) {
      return null;
    }
  }

  // ---------------- Tamper demo ----------------
  function findFirstNumberKey(obj, preferred) {
    if (!isPlainObj(obj)) return null;
    for (const k of preferred) {
      if (typeof obj[k] === 'number') return k;
    }
    for (const k of Object.keys(obj)) {
      if (typeof obj[k] === 'number') return k;
    }
    return null;
  }

  function simulateTamper() {
    const raw = $('receipt-input').value;
    let parsed;
    try { parsed = toPlain(parseJsonExact(raw)); } catch (_e) { parsed = null; }
    if (!parsed || typeof parsed !== 'object') {
      markPresetLabels(currentBaseLabel + ' — input not JSON');
      runVerification();
      return;
    }

    let method = '';
    if (isPlainObj(parsed.receipt)) {
      const r = parsed.receipt;
      if (isPlainObj(r.certificate) && isPlainObj(r.certificate.result)) {
        const target = r.certificate.result;
        const k = findFirstNumberKey(target, ['n', 'A', 'B', 'threshold']);
        if (k) { target[k] = target[k] + (k === 'n' ? 1 : 0.05); method = 'receipt.certificate.result.' + k; }
        else { r.certificate.created = String(r.certificate.created) + 'x'; method = 'receipt.certificate.created'; }
      } else {
        const target = isPlainObj(r.result) && Object.keys(r.result).length ? r.result : r;
        const k = findFirstNumberKey(target, ['B', 'A', 'n']);
        if (k) { target[k] = target[k] + (k === 'n' ? 1 : 0.05); method = 'receipt.result.' + k; }
        else { r.name = String(r.name || 'receipt') + '-tampered'; method = 'receipt.name'; }
      }
    } else if (isPlainObj(parsed.source_fit) || isPlainObj(parsed.baseline_fit)) {
      // Flip a boundary gate predicate on unsigned scenario to demonstrate boundary refusal
      if (isPlainObj(parsed.baseline_fit)) {
        parsed.baseline_fit.p4_valid = false;
        method = 'baseline_fit.p4_valid → false';
      } else {
        parsed.p4_valid = false;
        method = 'p4_valid → false';
      }
    } else if (typeof parsed.sha256 === 'string' && !('receipt' in parsed) && ('sealed_at' in parsed || 'data' in parsed || 'prediction' in parsed)) {
      parsed.data = String(parsed.data || 'sealed-data') + ' (tampered)';
      method = 'seal.data';
    } else {
      if ('p4_valid' in parsed) { parsed.p4_valid = !parsed.p4_valid; method = 'p4_valid flipped'; }
      else if ('anti_tbc_separates' in parsed) { parsed.anti_tbc_separates = !parsed.anti_tbc_separates; method = 'anti_tbc_separates flipped'; }
      else { parsed.tampered_marker = true; method = 'added tampered_marker'; }
    }

    $('receipt-input').value = JSON.stringify(parsed, null, 2);
    $('active-source-label').textContent = currentBaseLabel.replace(/ \(tampered.*$/, '') + ' — tampered (' + method + ')';
    setActivePreset(null);
    updateByteCounter();
    runVerification();
  }

  // ---------------- Populate bundle selector ----------------
  function populateBundleSelect() {
    const sel = $('bundle-select');
    if (!sel) return;
    const ogR = make('optgroup');
    ogR.label = 'Public signed receipts (14)';
    for (const f of BUNDLE_RECEIPTS) {
      const opt = make('option', null, f);
      opt.value = 'receipts/' + f;
      ogR.appendChild(opt);
    }
    const ogS = make('optgroup');
    ogS.label = 'Pre-run public seals (13)';
    for (const f of BUNDLE_SEALS) {
      const opt = make('option', null, f);
      opt.value = 'seals/' + f;
      ogS.appendChild(opt);
    }
    sel.appendChild(ogR);
    sel.appendChild(ogS);
  }

  function loadSelectedBundleItem() {
    const val = $('bundle-select').value;
    if (!val) return;
    const fileName = val.split('/').pop();
    loadSampleSafe('samples/' + val, fileName + ' (public proof bundle)', null, true);
  }

  // ---------------- Tabs, nav, quickstart copy ----------------
  function initNavigation() {
    const toggle = $('nav-toggle');
    const links = $('nav-links');
    if (toggle && links) {
      toggle.addEventListener('click', () => {
        const open = links.classList.toggle('open');
        toggle.setAttribute('aria-expanded', String(open));
      });
      links.querySelectorAll('a').forEach(a => {
        a.addEventListener('click', () => {
          links.classList.remove('open');
          toggle.setAttribute('aria-expanded', 'false');
        });
      });
    }
  }

  function initTabs() {
    const tablist = $('quickstart-tabs');
    if (!tablist) return;
    const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
    const activate = (tab, focus = false) => {
      tabs.forEach(t => {
        const selected = t === tab;
        t.classList.toggle('active', selected);
        t.setAttribute('aria-selected', String(selected));
        t.tabIndex = selected ? 0 : -1;
        const panel = $(t.getAttribute('aria-controls'));
        if (panel) panel.hidden = !selected;
      });
      if (focus) tab.focus();
    };
    tabs.forEach((tab, idx) => {
      tab.addEventListener('click', () => activate(tab));
      tab.addEventListener('keydown', e => {
        let nextIdx = null;
        if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
        else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
        else if (e.key === 'Home') nextIdx = 0;
        else if (e.key === 'End') nextIdx = tabs.length - 1;
        if (nextIdx !== null) { e.preventDefault(); activate(tabs[nextIdx], true); }
      });
    });

    document.querySelectorAll('.copy-btn[data-copy-target]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const target = $(btn.getAttribute('data-copy-target'));
        if (!target) return;
        const ok = await copyText(target.textContent);
        const original = 'Copy';
        btn.textContent = ok ? 'Copied!' : 'Select & copy';
        btn.classList.toggle('copied', ok);
        setTimeout(() => {
          btn.textContent = original;
          btn.classList.remove('copied');
        }, 1600);
      });
    });
  }

  // ---------------- Pilot Audit & LEDGERWELL_API_KEY brief ----------------
  function buildAccessLine(useCase) {
    if (useCase === 'Enterprise API Key') return 'LEDGERWELL_API_KEY (36 certified modes; fail-closed NO-RECEIPT without key)';
    if (useCase.indexOf('Mix:') === 0) {
      return 'G/C/D two-line mix (' + useCase.slice(5).trim() + '): shared L1–L7 + Assurance & Evidence Package on one canonical unit; per-line delivery per public or licensed pilot scope';
    }
    if (useCase === 'Decision Standalone') {
      return 'G/C/D standalone line (Decision): public ledgerwell-predict-mcp modes available now; exact-rational disposition core via licensed pilot';
    }
    if (useCase === 'Governance Standalone') {
      return 'G/C/D standalone line (Governance): pre-release Governance Core standalone MCP via LWG_LICENSE_KEY (pilot); lwg_verify_receipt public';
    }
    if (useCase === 'Compliance Standalone') {
      return 'G/C/D standalone line (Compliance): conformance dossier over public 13-tool rail + licensed pilot dossier tools; lwg_verify_receipt public';
    }
    if (useCase === 'Governance Core Pilot' || useCase === 'Decision Line Pilot' || useCase === 'Compliance Dossier Pilot' || useCase === 'GCD Full Bundle') {
      return 'G/C/D pilot scope (' + useCase + '): licensed Governance Core via LWG_LICENSE_KEY where applicable; offline receipt verification public';
    }
    return 'Pilot boundary audit engagement';
  }

  const SPRINT_PRESETS = {
    D: {
      label: 'Decision Boundary Sprint — USD $1,000 fixed scope (operator-run; payment by USD bank transfer to FCY account)',
      short: 'Decision Boundary Sprint',
      useCase: 'Decision Line Pilot'
    },
    G: {
      label: 'Governance Boundary Sprint — USD $1,000 fixed scope (operator-run; payment by USD bank transfer to FCY account)',
      short: 'Governance Boundary Sprint',
      useCase: 'Governance Core Pilot'
    },
    C: {
      label: 'Compliance Dossier Sprint — USD $1,000 fixed scope (operator-run; payment by USD bank transfer to FCY account)',
      short: 'Compliance Dossier Sprint',
      useCase: 'Compliance Dossier Pilot'
    }
  };

  function buildBrief() {
    const name = $('f-name').value.trim();
    const email = $('f-email').value.trim();
    const org = $('f-org').value.trim();
    const useCase = $('f-usecase').value;
    const notes = $('f-notes').value.trim();
    const recipient = $('mailto-recipient').value.trim();
    const sprintEl = $('f-sprint');
    const sprintKey = sprintEl && SPRINT_PRESETS[sprintEl.value] ? sprintEl.value : '';
    const sprint = sprintKey ? SPRINT_PRESETS[sprintKey] : null;

    const lines = [
      'LEDGERWELL VERIFICATION SERVICE (ABEL GUTU JEMAL) — VERIFY OS',
      'Pilot Audit & LEDGERWELL_API_KEY Engagement Brief',
      '============================================================',
      'Name: ' + (name || '[not filled]'),
      'Work Email: ' + (email || '[not filled]'),
      'Organization: ' + (org || '[not filled]'),
      'Use Case: ' + useCase,
      'Requested access: ' + buildAccessLine(useCase)
    ];
    if (sprint) {
      lines.push(
        'Fixed-scope sprint order: ' + sprint.label,
        'Sprint checkout & release: Official PDF invoice issued by LedgerWell Verification Service (Abel Gutu Jemal) with USD bank transfer (domestic / same-bank USD or international SWIFT) instructions to our USD FCY account. Scope lock starts on confirmed order; production DSSE anchor and final signed release follow confirmed cleared bank credit (not screenshots or pledges). Offline verification is free forever.'
      );
    }
    lines.push(
      '',
      'Notes / Scope:',
      notes || '[none provided]',
      '',
      '------------------------------------------------------------',
      'Prepared for LedgerWell Verification Service (Abel Gutu Jemal) via Verify OS.',
      'Confidentiality: no private keys, seed phrases, investor PII, or issued API keys are included in this brief.'
    );
    const body = lines.join('\n');

    const subject = sprint
      ? 'Sprint invoice request: ' + sprint.short + ' ($1,000 USD) — ' + (org || name || 'Ledgerwell Verify OS')
      : useCase === 'Enterprise API Key'
        ? 'API key request: ledgerwell-predict-mcp — ' + (org || 'Enterprise inquiry')
        : 'Pilot audit inquiry (' + useCase + ') — ' + (org || name || 'Ledgerwell Verify OS');

    let mailto = 'mailto:' + (recipient ? encodeURIComponent(recipient) : '') + '?subject=' + encodeURIComponent(subject) + '&body=' + encodeURIComponent(body);
    if (recipient === 'trustledgers@gmail.com') {
      mailto += '&cc=' + encodeURIComponent('abelgutu@gmail.com');
    }
    return { body, subject, mailto, name, email, org, useCase, notes, recipient, sprintKey };
  }

  function isBriefValid(brief, showErrors) {
    const emailOk = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(brief.email);
    const valid = brief.name.length > 0 && emailOk && brief.org.length > 0 && !!brief.useCase;
    if (showErrors) {
      $('f-name').classList.toggle('invalid', brief.name.length === 0);
      $('f-email').classList.toggle('invalid', !emailOk);
      $('f-org').classList.toggle('invalid', brief.org.length === 0);
    }
    return valid;
  }

  function initIntakeForm() {
    const form = $('pilot-form');
    if (!form) return;
    const briefPre = $('brief-preview');
    const feedback = $('brief-feedback');
    const mailLink = $('mailto-btn');
    const copyBtn = $('copy-brief-btn');
    const ghLink = $('github-intake-link');

    const refresh = () => {
      const b = buildBrief();
      briefPre.textContent = b.body;
      mailLink.setAttribute('href', b.mailto);
      const issueTitle = b.useCase === 'Enterprise API Key'
        ? 'API key request: ledgerwell-predict-mcp'
        : 'Pilot audit request: ' + b.useCase + ' — ' + (b.org || b.name || 'organization');
      const issueBody = b.body + '\n\n---\nSubmitted via Ledgerwell Verify OS public intake form. Never post secret API keys in this public issue.';
      ghLink.setAttribute('href', 'https://github.com/trustzeledgers/ledgerwell-proof-bundle/issues/new?title=' + encodeURIComponent(issueTitle) + '&body=' + encodeURIComponent(issueBody.slice(0, 7000)));
    };

    form.addEventListener('input', () => {
      refresh();
      $('f-name').classList.remove('invalid');
      $('f-email').classList.remove('invalid');
      $('f-org').classList.remove('invalid');
      feedback.classList.remove('error');
      feedback.textContent = '';
    });
    form.addEventListener('change', refresh);

    form.addEventListener('submit', e => {
      e.preventDefault();
      if (triggerMailto()) window.location.href = buildBrief().mailto;
    });

    function triggerMailto() {
      const b = buildBrief();
      refresh();
      if (!isBriefValid(b, true)) {
        feedback.classList.add('error');
        feedback.textContent = 'Please fill Name, a valid Work Email, and Organization before opening your email draft (or use Copy Engagement Brief).';
        return false;
      }
      feedback.classList.remove('error');
      feedback.textContent = b.recipient
        ? 'Opening pre-filled mail draft addressed to ' + b.recipient + '… If your mail client does not open, use Copy Engagement Brief or Official GitHub Intake.'
        : 'Opening pre-filled mail draft (recipient left blank for you to fill)… Prefer GitHub? Use Official GitHub Intake on the right.';
      return true;
    }

    mailLink.addEventListener('click', e => {
      if (!triggerMailto()) e.preventDefault();
    });

    copyBtn.addEventListener('click', async () => {
      const b = buildBrief();
      refresh();
      const ok = await copyText(b.body);
      feedback.classList.toggle('error', !ok);
      feedback.textContent = ok
        ? 'Engagement brief copied to clipboard. Send it to LedgerWell Verification Service (Abel Gutu Jemal) or paste it into the Official GitHub Intake issue.'
        : 'Clipboard access was blocked by the browser — select the brief text in the preview panel and copy manually.';
    });

    refresh();
  }

  // ---------------- Wire up verifier controls ----------------
  function initVerifierControls() {
    populateBundleSelect();

    $('preset-polymarket').addEventListener('click', () => { loadPreset1(true); });
    $('preset-manifold').addEventListener('click', () => {
      loadSampleSafe('samples/receipts/manifold_volume.receipt.json', PRESET2_LABEL, 'manifold', true);
    });
    $('preset-carbon').addEventListener('click', () => {
      loadSampleSafe('samples/receipts/carbon_gcc_cross_registry_doublecount.receipt.json', PRESET3_LABEL, 'carbon', true);
    });

    $('verify-btn').addEventListener('click', () => { runVerification(); });
    $('tamper-btn').addEventListener('click', simulateTamper);
    $('format-btn').addEventListener('click', () => {
      try {
        const obj = parseJsonExact($('receipt-input').value);
        $('receipt-input').value = JSON.stringify(toPlain(obj), null, 2);
        updateByteCounter();
      } catch (_e) { /* runVerification will show precise parse message */ }
    });
    $('clear-btn').addEventListener('click', () => {
      ++loadTokenCounter;
      $('receipt-input').value = '';
      $('active-source-label').textContent = 'Empty input';
      setActivePreset(null);
      updateByteCounter();
      runVerification();
    });
    $('seal-clear-btn').addEventListener('click', () => {
      sealManuallyCleared = true;
      $('seal-input').value = '';
    });

    $('receipt-input').addEventListener('input', updateByteCounter);
    $('bundle-load-btn').addEventListener('click', loadSelectedBundleItem);
    $('bundle-select').addEventListener('change', loadSelectedBundleItem);

    $('file-input').addEventListener('change', async e => {
      const files = Array.from(e.target.files || []);
      if (!files.length) return;
      const texts = await Promise.all(files.map(f => f.text().catch(() => null)));
      let primaryIdx = 0;
      const rIdx = files.findIndex(f => f.name.endsWith('.receipt.json'));
      const sIdx = files.findIndex(f => f.name.endsWith('.seal.json'));
      if (rIdx !== -1 && sIdx !== -1 && texts[rIdx] !== null && texts[sIdx] !== null) {
        $('receipt-input').value = texts[rIdx];
        $('seal-input').value = texts[sIdx];
        sealManuallyCleared = false;
        markPresetLabels(rIdx >= 0 ? files[rIdx].name + ' + ' + files[sIdx].name : files[0].name);
      } else {
        const useSeal = sIdx !== -1 && files.length === 1;
        primaryIdx = useSeal ? sIdx : (rIdx !== -1 ? rIdx : 0);
        if (texts[primaryIdx] !== null) $('receipt-input').value = texts[primaryIdx];
        $('seal-input').value = '';
        sealManuallyCleared = false;
        markPresetLabels(files[primaryIdx].name + ' (local file)');
      }
      setActivePreset(null);
      $('bundle-select').value = '';
      updateByteCounter();
      e.target.value = '';
      await runVerification();
    });

    // Initial view: load Preset 1 and evaluate it immediately so visitors see live Web Crypto output.
    loadPreset1(true);
  }

  // ---------------- G · C · D Governance Receipt Offline Verifier ----------------
  // 1:1 browser port of MIT lwg_verifier.py verify_receipt, pinned to public trust_manifest.json.
  // Uses Web Crypto SHA-256 only; contains no private kernel code or methodology.
  const LWG_DATA = {
  "trustManifest": {
    "schema": "ledgerwell.gae.trust-manifest/1",
    "publisher": "LedgerWell Verification Services Pvt. Ltd. Co / Abel Gutu",
    "statement": "The operational rules below are formalized in the privately held Lean 4.36 library. Proof scripts and methodology are not disclosed; this manifest publishes theorem names, the toolchain commit, and golden vectors only.",
    "lean": {
      "version": "4.36.0",
      "commit": "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9",
      "library": "Tattaaffii-Bilisummaa (private)",
      "modules": [
        "Compose",
        "DecisionMaking",
        "Medemer",
        "AISecurity",
        "AISecurityAdvanced",
        "AgenticSafety",
        "AIRiskSafety",
        "AttestationPrivacy"
      ]
    },
    "theorems": {
      "andGate": [
        "Compose.andGate_eq_ladderMin",
        "Compose.green_iff"
      ],
      "authorize_step": [
        "AgenticSafety.execute_iff",
        "AgenticSafety.unknown_check_escalates",
        "AgenticSafety.unapproved_irreversible_never_executes"
      ],
      "allocate_run_budget": [
        "AgenticSafety.run_risk_le",
        "AISecurityAdvanced.chain_budget"
      ],
      "deploy_verdict": [
        "AISecurity.deployVerdict",
        "AISecurity.deployVerdict_eq_R",
        "AISecurity.spendToReachQ"
      ],
      "eval_certificate": [
        "AISecurityAdvanced.zero_failure_certificate",
        "AISecurity.evalVerdict",
        "AISecurityAdvanced.budgetα"
      ],
      "safety_case": [
        "AIRiskSafety.safetyCase_honest_iff",
        "AIRiskSafety.retracted_caps",
        "AIRiskSafety.byConstruction_caps",
        "AIRiskSafety.goodhart_more_of_same"
      ],
      "oversight_capacity": [
        "AIRiskSafety.within_capacity",
        "AIRiskSafety.residual_rises_with_load",
        "AIRiskSafety.oversight_vanishes",
        "AIRiskSafety.halt_within_budget",
        "AIRiskSafety.expected_loss_within"
      ],
      "seal_receipt": [
        "AttestationPrivacy.public_only_output_simulatable",
        "AISecurity.eval_result_disclosure"
      ]
    },
    "boundary": "The formalization proves the rules relative to stated hypotheses. Measurement, calibration, independence of trials/layers, and real-world severity are operator premises, not conclusions of the proofs.",
    "goldenVectors": {
      "deployVerdict": {
        "base": "go",
        "tier=unacceptable": "unacceptableTier",
        "tau=1/20": "floor",
        "w=1": "underfunded",
        "measuredRisk=1/5": "excessRisk",
        "tier=high,auditRecorded=false": "missingControl",
        "tier=high,runUncertainty=1/5": "runUncertainty",
        "tier=high,approval=false": "noApproval",
        "spendToReachQ(1/4,1/10,3/10)": "5/4"
      },
      "authorize": {
        "unknown_loadBearing": "escalate",
        "passed_within_budget": "execute",
        "irreversible_unapproved": "escalate",
        "over_budget": "abstain",
        "run_3_steps_eps=1/20_each=1/60": "1/20"
      },
      "zero_failure": {
        "epsilon=1/20,delta=exp(-1),n=20": "(19/20)^20 <= exp(-1)"
      }
    },
    "coreSha256": "b3da29444a7bf4b879802c8fc8a5526b27f5d97a8b4808ba01d8c0c6e9d81718"
  },
  "manifestSha256": "ddb5ed94a225e648c87848a5c9e20ac0989eaa010b16c5cb3fc1f03b806ad18f",
  "fixtures": [
    {
      "key": "decision",
      "label": "Decision: Step Authorization (execute)",
      "heading": "Exact-rational agent step authorization",
      "summary": "Two load-bearing checks pass within a 1/100 risk bound under a 1/20 budget -> exact-rational choice \"execute\". Sealed by lwg_seal_receipt with only \"decision\" opened; budget, reason, and risk bound remain SHA-256 digests.",
      "trace": {
        "lwg_authorize_step": {
          "ok": true,
          "decision": "execute",
          "reason": "cleared",
          "andGate": "greenLight",
          "budget": "1/20",
          "riskBound": "1/100",
          "cleared": {
            "checks_pass": true,
            "high_risk_controlled": true,
            "irreversible_approved": true,
            "within_budget": true
          },
          "theorems": [
            "AgenticSafety.execute_iff",
            "Compose.andGate_eq_ladderMin"
          ]
        }
      },
      "body": {
        "tool": "lwg_authorize_step",
        "decision": {
          "ok": true,
          "decision": "execute",
          "reason": "cleared",
          "andGate": "greenLight",
          "budget": "1/20",
          "riskBound": "1/100",
          "cleared": {
            "checks_pass": true,
            "high_risk_controlled": true,
            "irreversible_approved": true,
            "within_budget": true
          },
          "theorems": [
            "AgenticSafety.execute_iff",
            "Compose.andGate_eq_ladderMin"
          ]
        },
        "payload": {
          "decision": "execute",
          "reason": "cleared",
          "budget": "1/20",
          "risk_bound": "1/100"
        },
        "manifestSha256": "ddb5ed94a225e648c87848a5c9e20ac0989eaa010b16c5cb3fc1f03b806ad18f"
      },
      "receipt": {
        "ok": true,
        "schema": "ledgerwell.gae.receipt/1",
        "bodyDigest": "fcda768c4c098785541b70f13a4e443ba4736666110c72da40c858cb9c4d8597",
        "attestation": "9e8dc2f5b18e5b0d6311766233cfa9754374133323e1d386f96e22f156cafdf2",
        "attestationScheme": "HMAC-SHA256-dev-binding; production uses LedgerWell Ed25519 authority",
        "manifestSha256": "ddb5ed94a225e648c87848a5c9e20ac0989eaa010b16c5cb3fc1f03b806ad18f",
        "disclosure": {
          "root": "5b52e4e2afbde052c4da67a84901a227fad52a5dbd3164d81482460bf3fdf39c",
          "openedKey": "decision",
          "openedDigest": "7fb37a54725e1ccea37acc297977513b1956d5485a015aa26999ffcfb7eca6cc",
          "closedDigests": {
            "budget": "055e5a481e6346c624b868d90685654672a2fb5e55b5ae49f1d785afe831b2fe",
            "reason": "4f60535f3f96828261120d3dc2a95804e4c81ec2e8e7f348bc24fe4fe088c3c6",
            "risk_bound": "d1b02798046805b2e451364c4b1845b98e0ce93944cc348d35a8bce013abc51c"
          },
          "theorem": "AttestationPrivacy.public_only_output_simulatable"
        }
      }
    },
    {
      "key": "governance",
      "label": "Governance: Release Gate (go)",
      "heading": "Computable deployment gate for a high-tier release",
      "summary": "Six high-tier control flags and approval present; deployment gate returns \"go\" after checking unacceptableTier, floor, underfunded, excessRisk, missingControl, runUncertainty, and noApproval in fixed order. Only \"verdict\" is opened in clear.",
      "trace": {
        "lwg_deploy_verdict_inputs": {
          "tier": "high",
          "A": "1/4",
          "B": "1/10",
          "w": "4",
          "tau": "3/10",
          "measuredRisk": "1/20",
          "riskTau": "1/10",
          "runUncertainty": "1/20",
          "runUncertaintyTau": "1/10",
          "inputValidated": true,
          "provenanceRecorded": true,
          "uncertaintyAssessed": true,
          "auditRecorded": true,
          "humanOversightAssigned": true,
          "safeFallbackAvailable": true,
          "approval": true
        },
        "lwg_deploy_verdict": {
          "ok": true,
          "reason": "go",
          "deployable": true,
          "sigma2": "13/80",
          "priceWStar": "5/4",
          "evalVerdict": "CERTIFIABLE",
          "controlsOk": true,
          "theorems": [
            "AISecurity.deployVerdict",
            "AISecurity.deployVerdict_eq_R"
          ]
        }
      },
      "body": {
        "tool": "lwg_deploy_verdict",
        "decision": {
          "ok": true,
          "reason": "go",
          "deployable": true,
          "sigma2": "13/80",
          "priceWStar": "5/4",
          "evalVerdict": "CERTIFIABLE",
          "controlsOk": true,
          "theorems": [
            "AISecurity.deployVerdict",
            "AISecurity.deployVerdict_eq_R"
          ]
        },
        "payload": {
          "verdict": "go",
          "tier": "high",
          "price_w_star": "5/4"
        },
        "manifestSha256": "ddb5ed94a225e648c87848a5c9e20ac0989eaa010b16c5cb3fc1f03b806ad18f"
      },
      "receipt": {
        "ok": true,
        "schema": "ledgerwell.gae.receipt/1",
        "bodyDigest": "d4a98969144ea5b66f832908a561064b2edaba6e972a482f89177b567fd53df0",
        "attestation": "e7cc1a9b91bf4c20fd5bf03c1ae55302173b1421cc5f6f121d78ed8f8bdf44c6",
        "attestationScheme": "HMAC-SHA256-dev-binding; production uses LedgerWell Ed25519 authority",
        "manifestSha256": "ddb5ed94a225e648c87848a5c9e20ac0989eaa010b16c5cb3fc1f03b806ad18f",
        "disclosure": {
          "root": "eda2bb26fa982f8d84ed056d3f6f1c5c61e73368df7fa1c6821b95f0251534ac",
          "openedKey": "verdict",
          "openedDigest": "cdbca2a1e5e496bb4115ba35d19bfac361e6e4ba638e74c6a0552cd8c80c7795",
          "closedDigests": {
            "price_w_star": "a138fd778e2972b34119db90e3a717b0417b774c4c3313cb710d36e9eaf6deac",
            "tier": "b57c4299afe3cda154124bdb96ceaf618a9d8d9cd8d2c8f6580ff26faa5fe5ca"
          },
          "theorem": "AttestationPrivacy.public_only_output_simulatable"
        }
      }
    },
    {
      "key": "compliance",
      "label": "Compliance: Conformance Dossier (honest)",
      "heading": "Evaluation sizing and weakest-link evidence dossier",
      "summary": "Zero-failure evaluation priced at w* = 5/4 (60 independent attacks sized for epsilon=delta=1/20) paired with a \"measuredReal\" evidence claim (rank 10 <= weakest evidence rank 10, honest=true). The trace also shows a retracted-evidence dossier capped at rank 0. Only safety_case_honest is opened.",
      "trace": {
        "lwg_eval_certificate": {
          "ok": true,
          "evalVerdict": "CERTIFIABLE",
          "floor": "1/10",
          "target": "3/10",
          "theorems": [
            "AISecurity.evalVerdict",
            "AISecurity.spendToReachQ",
            "AISecurityAdvanced.zero_failure_certificate",
            "AISecurityAdvanced.budgetα"
          ],
          "priceWStar": "5/4",
          "budgetAlpha": "5/4",
          "redTeam": {
            "minAttacks": 60,
            "failureProbabilityBoundExact": "53114861964971781805211413858120662813570892087695571452312606929382350146801/1152921504606846976000000000000000000000000000000000000000000000000000000000000",
            "certificateHolds": true,
            "interpretation": "n independent attacks, all failing, certify attack-success rate < epsilon at confidence 1 - delta"
          }
        },
        "lwg_safety_case_honest_case": {
          "ok": true,
          "claim": "measuredReal",
          "claimRank": 10,
          "evidenceRanks": [
            12,
            11,
            10
          ],
          "bindingRank": 10,
          "honest": true,
          "maxHonestClaimRank": 10,
          "retractedCaps": false,
          "byConstructionCaps": false,
          "goodhartDuplicateClosesNothing": false,
          "theorems": [
            "AIRiskSafety.safetyCase_honest_iff",
            "AIRiskSafety.retracted_caps",
            "AIRiskSafety.byConstruction_caps",
            "AIRiskSafety.goodhart_more_of_same"
          ]
        },
        "lwg_safety_case_retracted_case": {
          "ok": true,
          "claim": "established",
          "claimRank": 11,
          "evidenceRanks": [
            12,
            0,
            8
          ],
          "bindingRank": 0,
          "honest": false,
          "maxHonestClaimRank": 0,
          "retractedCaps": true,
          "byConstructionCaps": true,
          "goodhartDuplicateClosesNothing": false,
          "theorems": [
            "AIRiskSafety.safetyCase_honest_iff",
            "AIRiskSafety.retracted_caps",
            "AIRiskSafety.byConstruction_caps",
            "AIRiskSafety.goodhart_more_of_same"
          ]
        }
      },
      "body": {
        "tool": "lwg_eval_certificate + lwg_safety_case",
        "decision": {
          "safetyCaseHonest": true,
          "priceWStar": "5/4",
          "evalVerdict": "CERTIFIABLE"
        },
        "payload": {
          "safety_case_honest": "true",
          "max_honest_claim_rank": "10",
          "price_w_star": "5/4",
          "min_attacks": "60",
          "retracted_dossier_cap_rank": "0"
        },
        "manifestSha256": "ddb5ed94a225e648c87848a5c9e20ac0989eaa010b16c5cb3fc1f03b806ad18f"
      },
      "receipt": {
        "ok": true,
        "schema": "ledgerwell.gae.receipt/1",
        "bodyDigest": "5c067abf726efa51c5833d93cc7cf463c5b2ef03eb07ade9dd20b821681db322",
        "attestation": "7d088697466030caee7b2546340efab6ea0bb156b8effdb027c4592efa6d0de3",
        "attestationScheme": "HMAC-SHA256-dev-binding; production uses LedgerWell Ed25519 authority",
        "manifestSha256": "ddb5ed94a225e648c87848a5c9e20ac0989eaa010b16c5cb3fc1f03b806ad18f",
        "disclosure": {
          "root": "b7dda69c2079a0202a0e0321f0e2fce59a820d83910dc50b782c2a0e7cd04ccd",
          "openedKey": "safety_case_honest",
          "openedDigest": "18d10c7d2b4b04aaf04254d1ae5d655a5dc0407cbcdd5a8c3986e985370f36ee",
          "closedDigests": {
            "max_honest_claim_rank": "536549599ec6c3b859cd3970025779a13d061783c73e663fea7f963e98379aa8",
            "min_attacks": "68fec0473e988a1ef1c13c4f9b9a15cc67de203de8be796ce82ae4fd7b158e64",
            "price_w_star": "a138fd778e2972b34119db90e3a717b0417b774c4c3313cb710d36e9eaf6deac",
            "retracted_dossier_cap_rank": "98089e6d36f78e9766c9ea34d5acb3611f3a92cd81c5eb102095d924ffc7d08b"
          },
          "theorem": "AttestationPrivacy.public_only_output_simulatable"
        }
      }
    }
  ]
};
  const LWG_TRUST_MANIFEST = LWG_DATA.trustManifest;
  const LWG_EXPECTED_MANIFEST_SHA256 = LWG_DATA.manifestSha256;
  const LWG_THEOREM = 'AttestationPrivacy.public_only_output_simulatable';

  function lwgIsDict(v) {
    return v !== null && typeof v === 'object' && !Array.isArray(v) && !(NUM in v);
  }

  function lwgGetProp(obj, key) {
    if (!lwgIsDict(obj)) return undefined;
    return Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
  }

  function lwgPyTruthy(v) {
    if (v === null || v === undefined) return false;
    if (typeof v === 'boolean') return v;
    if (typeof v === 'number') return v !== 0 && !Number.isNaN(v);
    if (typeof v === 'string') return v.length > 0;
    if (typeof v === 'object' && NUM in v) return Number(String(v[NUM])) !== 0;
    if (Array.isArray(v)) return v.length > 0;
    if (typeof v === 'object') return Object.keys(v).length > 0;
    return false;
  }

  function lwgPyReprStr(s) {
    let out = "'";
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      const code = s.charCodeAt(i);
      if (ch === "'") out += "\\'";
      else if (ch === '\\') out += '\\\\';
      else if (ch === '\n') out += '\\n';
      else if (ch === '\r') out += '\\r';
      else if (ch === '\t') out += '\\t';
      else if (code < 0x20 || code === 0x7f) out += '\\x' + code.toString(16).padStart(2, '0');
      else out += ch;
    }
    return out + "'";
  }

  function lwgPyRepr(v) {
    return typeof v === 'string' ? lwgPyReprStr(v) : lwgPyStr(v);
  }

  function lwgPyStr(v) {
    if (typeof v === 'string') return v;
    if (v === null || v === undefined) return 'None';
    if (typeof v === 'boolean') return v ? 'True' : 'False';
    if (typeof v === 'number') {
      if (Object.is(v, -0)) return '-0.0';
      return Number.isInteger(v) ? String(v) : pyFloatFromRaw(String(v));
    }
    if (typeof v === 'object' && NUM in v) {
      const raw = v[NUM];
      return /[.eE]/.test(raw) ? pyFloatFromRaw(raw) : BigInt(raw).toString();
    }
    if (Array.isArray(v)) return '[' + v.map(lwgPyRepr).join(', ') + ']';
    if (lwgIsDict(v)) {
      const keys = Object.keys(v);
      return '{' + keys.map(k => lwgPyReprStr(k) + ': ' + lwgPyRepr(v[k])).join(', ') + '}';
    }
    return String(v);
  }

  function lwgIsPyHashable(v) {
    return !Array.isArray(v) && !lwgIsDict(v);
  }

  function lwgPyClosedDictEq(closed, expectedClosed) {
    if (!lwgIsDict(closed)) return false;
    const ck = Object.keys(closed);
    const ek = Object.keys(expectedClosed);
    if (ck.length !== ek.length) return false;
    for (const k of ck) {
      if (!Object.prototype.hasOwnProperty.call(expectedClosed, k)) return false;
      if (closed[k] !== expectedClosed[k]) return false;
    }
    return true;
  }

  async function lwgDigest(v) {
    return sha256HexText(pyDumps(v));
  }

  async function lwgVerifyReceiptDetailed(receipt, body, manifest) {
    if (!lwgIsDict(receipt)) throw new Error('receipt must be a JSON object');
    if (!lwgIsDict(body)) throw new Error('body must be a JSON object');
    const m = (manifest === null || manifest === undefined) ? LWG_TRUST_MANIFEST : manifest;
    const mHash = await lwgDigest(m);
    const expectedBodyDigest = await lwgDigest(body);

    const rawPayload = lwgGetProp(body, 'payload');
    const payload = lwgPyTruthy(rawPayload) ? rawPayload : Object.create(null);
    const keys = lwgIsDict(payload) ? Object.keys(payload).sort(cmpCodePoint) : [];
    const leafMap = Object.create(null);
    for (const k of keys) leafMap[k] = await lwgDigest(lwgGetProp(payload, k));
    const expectedRoot = await sha256HexBytes(encoder.encode(keys.map(k => leafMap[k]).join('')));

    const rawDisc = lwgGetProp(receipt, 'disclosure');
    const disc = lwgPyTruthy(rawDisc) ? rawDisc : Object.create(null);
    if (!lwgIsDict(disc)) throw new Error('receipt.disclosure must be a JSON object');
    const opened = lwgGetProp(disc, 'openedKey');
    const rawClosed = lwgGetProp(disc, 'closedDigests');
    const closed = lwgPyTruthy(rawClosed) ? rawClosed : Object.create(null);

    const rootEq = lwgGetProp(disc, 'root') === expectedRoot;
    let disclosureOk = false;
    if (rootEq) {
      if (!lwgIsPyHashable(opened)) throw new Error('disclosure.openedKey is unhashable');
      const openedInLeaves = typeof opened === 'string' && Object.prototype.hasOwnProperty.call(leafMap, opened);
      if (openedInLeaves) {
        const openedDigestEq = lwgGetProp(disc, 'openedDigest') === leafMap[opened];
        if (openedDigestEq) {
          const expectedClosed = Object.create(null);
          for (const k of keys) if (k !== opened) expectedClosed[k] = leafMap[k];
          disclosureOk = lwgPyClosedDictEq(closed, expectedClosed);
        }
      }
    }

    const manifestOk = lwgGetProp(receipt, 'manifestSha256') === mHash;
    const digestOk = lwgGetProp(receipt, 'bodyDigest') === expectedBodyDigest;
    const attRaw = lwgGetProp(receipt, 'attestation');
    const attPresent = lwgPyTruthy(attRaw) && [...lwgPyStr(attRaw)].length === 64;

    const result = {
      manifestVerified: manifestOk,
      bodyDigestVerified: digestOk,
      disclosureVerified: disclosureOk,
      attestationFormatOk: attPresent,
      signatureVerified: false,
      verified: manifestOk && digestOk && disclosureOk && attPresent,
      manifestSha256: mHash,
      theorem: LWG_THEOREM
    };

    let closedCountLabel = 'non-object';
    if (lwgIsDict(closed)) closedCountLabel = String(Object.keys(closed).length);

    const diag = {
      expectedBodyDigest,
      expectedRoot,
      receiptRoot: lwgGetProp(disc, 'root'),
      receiptBodyDigest: lwgGetProp(receipt, 'bodyDigest'),
      receiptManifest: lwgGetProp(receipt, 'manifestSha256'),
      openedKey: typeof opened === 'string' ? opened : lwgPyStr(opened),
      closedCountLabel,
      payloadLeafCount: keys.length,
      expectedClosedCount: Math.max(0, keys.length - (keys.includes(opened) ? 1 : 0)),
      toolName: typeof lwgGetProp(body, 'tool') === 'string' ? lwgGetProp(body, 'tool') : '',
      attScheme: typeof lwgGetProp(receipt, 'attestationScheme') === 'string' ? lwgGetProp(receipt, 'attestationScheme') : 'not stated on receipt',
      manifestPinOk: mHash === LWG_EXPECTED_MANIFEST_SHA256
    };
    return { result, diag };
  }

  async function lwgVerifyReceipt(receipt, body, manifest) {
    const out = await lwgVerifyReceiptDetailed(receipt, body, manifest);
    return out.result;
  }

  function cloneJsonExact(v) {
    if (v === null || typeof v !== 'object') return v;
    if (NUM in v) return { [NUM]: v[NUM] };
    if (Array.isArray(v)) return v.map(cloneJsonExact);
    const out = Object.create(null);
    for (const k of Object.keys(v)) {
      Object.defineProperty(out, k, { value: cloneJsonExact(v[k]), enumerable: true, writable: true, configurable: true });
    }
    return out;
  }

  let lwgRunSeq = 0;
  let lwgCurrentPreset = 'decision';
  let lwgDirty = false;

  function lwgFixtureByKey(key) {
    return LWG_DATA.fixtures.find(f => f.key === key) || LWG_DATA.fixtures[0];
  }

  function lwgUpdateByteCounter() {
    const el = $('lwg-byte-counter');
    if (el) el.textContent = encoder.encode($('lwg-input').value).length.toLocaleString('en-US') + ' bytes';
  }

  function lwgTraceText(fx) {
    const payload = fx.body && fx.body.payload ? fx.body.payload : {};
    const pKeys = Object.keys(payload).sort();
    const openedKey = fx.receipt && fx.receipt.disclosure ? fx.receipt.disclosure.openedKey : '';
    const closedKeys = pKeys.filter(k => k !== openedKey);
    const lines = [
      'Fixture: ' + fx.label,
      'Heading: ' + fx.heading,
      'Summary: ' + fx.summary,
      '',
      'Originating tool outputs (real local stdio MCP calls in dev mode):',
      JSON.stringify(fx.trace, null, 2),
      '',
      'Opened leaf (' + openedKey + '): ' + JSON.stringify(payload[openedKey]),
      'Closed payload leaves (digests only): ' + (closedKeys.length ? closedKeys.join(', ') : '(none)')
    ];
    return lines.join('\n');
  }

  function renderLwgResults(model, seq) {
    const panel = $('lwg-results');
    const banner = $('lwg-verdict-banner');
    const badge = $('lwg-verdict-badge');
    banner.classList.toggle('valid', model.badge === 'VALID');
    banner.classList.toggle('refused', model.badge === 'REFUSED');
    banner.classList.toggle('unsupported', model.badge === 'UNSUPPORTED');
    badge.classList.toggle('valid', model.badge === 'VALID');
    badge.classList.toggle('refused', model.badge === 'REFUSED');
    badge.classList.toggle('unsupported', model.badge === 'UNSUPPORTED');
    badge.textContent = model.badge;
    $('lwg-verdict-code').textContent = model.statusCode;
    $('lwg-verdict-headline').textContent = model.headline;
    $('lwg-verdict-summary').textContent = model.summary;

    const ul = $('lwg-checks');
    clearNode(ul);
    for (const item of model.checks) appendCheckItem(ul, item);

    const hashDl = $('lwg-hashes');
    clearNode(hashDl);
    for (const h of model.hashes) appendHashRow(hashDl, h.label, h.value);

    const detDl = $('lwg-details');
    clearNode(detDl);
    for (const d of model.details) appendDetail(detDl, d[0], d[1], d[2] !== false);

    panel.dataset.badge = model.badge;
    panel.dataset.status = model.statusCode;
    if (typeof seq === 'number') panel.dataset.runSeq = String(seq);
    panel.setAttribute('aria-busy', 'false');
  }

  function buildLwgSuccessModel(r, diag, rawSha) {
    const shortM = r.manifestSha256.slice(0, 16) + '…';
    const checks = [
      {
        state: r.manifestVerified ? 'pass' : 'fail',
        title: 'Manifest hash pinned (manifestVerified: ' + r.manifestVerified + ')',
        detail: r.manifestVerified
          ? 'receipt.manifestSha256 equals SHA-256 of the pinned public trust_manifest.json (' + shortM + ').'
          : 'receipt.manifestSha256 does not match the SHA-256 of the public trust_manifest.json.'
      },
      {
        state: r.bodyDigestVerified ? 'pass' : 'fail',
        title: 'Canonical body digest (bodyDigestVerified: ' + r.bodyDigestVerified + ')',
        detail: r.bodyDigestVerified
          ? 'SHA-256 of Python-canonical body JSON matches receipt.bodyDigest. Any edit to body (including unopened closed values) changes this digest.'
          : 'Recomputed SHA-256 over canonical body differs from receipt.bodyDigest — the body was modified after sealing or paired with another receipt.'
      },
      {
        state: r.disclosureVerified ? 'pass' : 'fail',
        title: 'Selective disclosure & closed leaves (disclosureVerified: ' + r.disclosureVerified + ')',
        detail: r.disclosureVerified
          ? 'Disclosure root matches concatenated sorted leaf digests; openedKey "' + diag.openedKey + '" matches openedDigest and all ' + diag.expectedClosedCount + ' other leaf digests match closedDigests.'
          : 'Disclosure root, openedKey/openedDigest, or closedDigests set does not match body.payload leaf hashes.'
      },
      {
        state: r.attestationFormatOk ? 'pass' : 'fail',
        title: 'Attestation format length (attestationFormatOk: ' + r.attestationFormatOk + ')',
        detail: r.attestationFormatOk
          ? 'Non-empty attestation field with Python str() length 64 (format check only, not a cryptographic signature check).'
          : 'attestation is empty or its str() length is not 64.'
      },
      {
        state: 'warn',
        title: 'Asymmetric signature verification (signatureVerified: false)',
        detail: 'verify_receipt never verifies an Ed25519 signature offline. Attestation scheme on receipt: ' + diag.attScheme + '. For production Ed25519 verification use the Live Receipt Verifier section on this page.'
      }
    ];

    const statusCode = r.verified
      ? 'OFFLINE-INTEGRITY-OK'
      : (!r.manifestVerified ? 'MANIFEST-MISMATCH'
        : (!r.bodyDigestVerified ? 'BODY-DIGEST-MISMATCH'
          : (!r.disclosureVerified ? 'DISCLOSURE-MISMATCH' : 'ATTESTATION-FORMAT')));

    return {
      badge: r.verified ? 'VALID' : 'REFUSED',
      statusCode,
      headline: r.verified
        ? 'Digest, manifest & disclosure checks pass — signature not verified offline'
        : 'Offline consistency check failed — refused closed',
      summary: r.verified
        ? 'Matches Python lwg_verifier.verify_receipt: verified=true with signatureVerified=false. This proves internal consistency and selective disclosure under the digest-binding premise only. Receipt attestation scheme: ' + diag.attScheme + '.'
        : 'Matches Python lwg_verifier.verify_receipt: verified=false. At least one of manifestVerified, bodyDigestVerified, disclosureVerified, or attestationFormatOk failed. No receipt is upgraded into a pass.',
      checks,
      hashes: [
        { label: 'Computed manifestSha256 (trust_manifest.json)', value: r.manifestSha256 },
        { label: 'Receipt manifestSha256', value: String(diag.receiptManifest) },
        { label: 'Recomputed bodyDigest (canonical body SHA-256)', value: diag.expectedBodyDigest },
        { label: 'Receipt bodyDigest', value: String(diag.receiptBodyDigest) },
        { label: 'Recomputed disclosure root', value: diag.expectedRoot },
        { label: 'Receipt disclosure.root', value: String(diag.receiptRoot) },
        { label: 'SHA-256(raw input text bytes)', value: rawSha }
      ],
      details: [
        ['body.tool', diag.toolName || '—'],
        ['openedKey', diag.openedKey || '(none)'],
        ['closedDigests keys', diag.closedCountLabel, false],
        ['Expected closed leaves', String(diag.expectedClosedCount) + ' of ' + String(diag.payloadLeafCount) + ' payload keys', false],
        ['theorem', r.theorem],
        ['signatureVerified', 'false']
      ]
    };
  }

  async function runLwgVerification() {
    const panel = $('lwg-results');
    const btn = $('lwg-verify-btn');
    if (!panel || !btn) return;
    const myRun = ++lwgRunSeq;
    btn.disabled = true;
    btn.setAttribute('aria-busy', 'true');
    panel.setAttribute('aria-busy', 'true');

    try {
      const text = $('lwg-input').value;
      lwgUpdateByteCounter();
      const rawSha = await sha256HexText(text);
      if (myRun !== lwgRunSeq) return;

      let doc = null;
      let parseErr = null;
      try {
        doc = parseJsonExact(text);
      } catch (e) {
        parseErr = e && e.message ? e.message : String(e);
      }

      if (parseErr !== null) {
        renderLwgResults({
          badge: 'REFUSED',
          statusCode: 'INVALID-JSON',
          headline: 'Input is not valid JSON — refused closed',
          summary: 'Parsing stopped before any cryptographic check could run: ' + parseErr + '. Fail-closed: malformed input never passes.',
          checks: [
            { state: 'fail', title: 'JSON syntax valid', detail: parseErr },
            { state: 'info', title: 'verify_receipt evaluated', detail: 'Not evaluated — input could not be parsed as JSON.' }
          ],
          hashes: [{ label: 'SHA-256(raw input text bytes)', value: rawSha }],
          details: [['Input bytes', String(encoder.encode(text).length), false], ['signatureVerified', 'false']]
        }, myRun);
        return;
      }

      if (!lwgIsDict(doc) || !Object.prototype.hasOwnProperty.call(doc, 'receipt') || !Object.prototype.hasOwnProperty.call(doc, 'body')) {
        renderLwgResults({
          badge: 'REFUSED',
          statusCode: 'INPUT-SHAPE-ERROR',
          headline: 'Expected a JSON object with "receipt" and "body" keys',
          summary: 'Paste an object of the exact shape {"receipt": {…}, "body": {…}} as emitted by lwg_seal_receipt alongside its claimed body.',
          checks: [
            { state: 'pass', title: 'JSON syntax valid', detail: 'Parsed as JSON, but envelope shape does not match.' },
            { state: 'fail', title: 'Envelope shape {"receipt", "body"}', detail: 'Both top-level "receipt" and "body" keys must be present.' }
          ],
          hashes: [{ label: 'SHA-256(raw input text bytes)', value: rawSha }],
          details: [['signatureVerified', 'false']]
        }, myRun);
        return;
      }

      try {
        const out = await lwgVerifyReceiptDetailed(lwgGetProp(doc, 'receipt'), lwgGetProp(doc, 'body'), LWG_TRUST_MANIFEST);
        if (myRun !== lwgRunSeq) return;
        if (!out.diag.manifestPinOk) {
          renderLwgResults({
            badge: 'REFUSED',
            statusCode: 'MANIFEST-PIN-INTERNAL',
            headline: 'Inlined trust manifest failed its pinned SHA-256',
            summary: 'Computed manifest hash ' + out.result.manifestSha256 + ' differs from pinned ' + LWG_EXPECTED_MANIFEST_SHA256 + '. Failing closed.',
            checks: [{ state: 'fail', title: 'Inlined manifest pin integrity', detail: 'Manifest hash mismatch — refusing all results.' }],
            hashes: [{ label: 'Computed manifestSha256', value: out.result.manifestSha256 }],
            details: [['signatureVerified', 'false']]
          }, myRun);
          return;
        }
        renderLwgResults(buildLwgSuccessModel(out.result, out.diag, rawSha), myRun);
      } catch (err) {
        if (myRun !== lwgRunSeq) return;
        const msg = err && err.message ? err.message : String(err);
        renderLwgResults({
          badge: 'REFUSED',
          statusCode: 'VERIFY-STRUCTURE-ERROR',
          headline: 'Receipt structure invalid — refused closed',
          summary: 'Reference verifier could not evaluate this pair: ' + msg + '. Fail-closed on malformed field types.',
          checks: [
            { state: 'pass', title: 'JSON syntax valid', detail: 'Envelope parsed.' },
            { state: 'fail', title: 'verify_receipt structure evaluation', detail: msg }
          ],
          hashes: [{ label: 'SHA-256(raw input text bytes)', value: rawSha }],
          details: [['signatureVerified', 'false']]
        }, myRun);
      }
    } finally {
      if (myRun === lwgRunSeq) {
        btn.disabled = false;
        btn.removeAttribute('aria-busy');
        panel.setAttribute('aria-busy', 'false');
      }
    }
  }

  function lwgSetActivePresetButtons(key) {
    document.querySelectorAll('.lwg-preset-btn[data-lwg-preset]').forEach(b => {
      const on = b.dataset.lwgPreset === key;
      b.classList.toggle('active', on);
      b.setAttribute('aria-pressed', String(on));
    });
  }

  async function loadLwgPreset(key, autoVerify = true, scrollToCard = false) {
    const fx = lwgFixtureByKey(key);
    ++lwgRunSeq; // cancel any in-flight run before replacing input
    lwgCurrentPreset = fx.key;
    lwgDirty = false;
    lwgSetActivePresetButtons(fx.key);
    $('lwg-input').value = JSON.stringify({ receipt: fx.receipt, body: fx.body }, null, 2);
    $('lwg-active-label').textContent = fx.label;
    $('lwg-trace').textContent = lwgTraceText(fx);
    lwgUpdateByteCounter();
    if (scrollToCard) $('lwg-verifier').scrollIntoView({ block: 'start' });
    if (autoVerify) await runLwgVerification();
  }

  async function tamperLwgBody() {
    let doc = null;
    try { doc = parseJsonExact($('lwg-input').value); } catch (_e) { doc = null; }
    if (!lwgIsDict(doc) || !lwgIsDict(lwgGetProp(doc, 'receipt')) || !lwgIsDict(lwgGetProp(doc, 'body'))) {
      const fx = lwgFixtureByKey(lwgCurrentPreset);
      doc = parseJsonExact(JSON.stringify({ receipt: fx.receipt, body: fx.body }));
    }
    doc = cloneJsonExact(doc);
    const receipt = lwgGetProp(doc, 'receipt');
    const body = lwgGetProp(doc, 'body');
    const payload = lwgGetProp(body, 'payload');
    const disc = lwgGetProp(receipt, 'disclosure');
    const opened = lwgIsDict(disc) ? lwgGetProp(disc, 'openedKey') : null;

    if (lwgIsDict(payload) && Object.keys(payload).length > 0) {
      const targetKey = (typeof opened === 'string' && Object.prototype.hasOwnProperty.call(payload, opened))
        ? opened
        : Object.keys(payload).sort(cmpCodePoint)[0];
      payload[targetKey] = 'TAMPERED-' + lwgPyStr(payload[targetKey]);
      $('lwg-input').value = JSON.stringify(toPlain(doc), null, 2);
      lwgDirty = true;
      lwgSetActivePresetButtons(null);
      $('lwg-active-label').textContent = lwgFixtureByKey(lwgCurrentPreset).label + ' — TAMPERED body.payload["' + targetKey + '"]';
      await runLwgVerification();
      return;
    }

    // Fallback when payload is empty or non-object: mutate the body field itself.
    body.tool = String(lwgGetProp(body, 'tool') || 'tool') + ' (tampered)';
    $('lwg-input').value = JSON.stringify(toPlain(doc), null, 2);
    lwgDirty = true;
    lwgSetActivePresetButtons(null);
    $('lwg-active-label').textContent = lwgFixtureByKey(lwgCurrentPreset).label + ' — TAMPERED body.tool';
    await runLwgVerification();
  }

  function initLwgVerifier() {
    if (!$('lwg-input') || !LWG_TRUST_MANIFEST) return;

    document.querySelectorAll('.lwg-preset-btn[data-lwg-preset]').forEach(btn => {
      btn.addEventListener('click', () => {
        loadLwgPreset(btn.dataset.lwgPreset, true, false);
      });
    });

    document.querySelectorAll('[data-gov-jump]').forEach(btn => {
      btn.addEventListener('click', () => {
        loadLwgPreset(btn.getAttribute('data-gov-jump'), true, true);
      });
    });

    $('lwg-verify-btn').addEventListener('click', () => { runLwgVerification(); });
    $('lwg-tamper-btn').addEventListener('click', () => { tamperLwgBody(); });
    $('lwg-reset-btn').addEventListener('click', () => { loadLwgPreset(lwgCurrentPreset, true, false); });

    $('lwg-input').addEventListener('input', () => {
      lwgUpdateByteCounter();
      if (!lwgDirty) {
        lwgDirty = true;
        lwgSetActivePresetButtons(null);
        $('lwg-active-label').textContent = lwgFixtureByKey(lwgCurrentPreset).label + ' (edited — click Verify)';
      }
    });

    $('lwg-input').addEventListener('keydown', e => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault();
        runLwgVerification();
      }
    });

    document.querySelectorAll('[data-intake-preset]').forEach(link => {
      link.addEventListener('click', () => {
        const val = link.getAttribute('data-intake-preset');
        const sel = $('f-usecase');
        if (!val || !sel) return;
        const has = Array.from(sel.options).some(o => o.value === val);
        if (has) {
          sel.value = val;
          sel.dispatchEvent(new Event('change', { bubbles: true }));
        }
      });
    });

    document.querySelectorAll('[data-sprint-preset]').forEach(link => {
      link.addEventListener('click', e => {
        e.preventDefault();
        const key = link.getAttribute('data-sprint-preset');
        const preset = SPRINT_PRESETS[key];
        if (!preset) return;
        const sprintSel = $('f-sprint');
        if (sprintSel) {
          sprintSel.value = key;
          sprintSel.dispatchEvent(new Event('change', { bubbles: true }));
        }
        const useCaseSel = $('f-usecase');
        if (useCaseSel && Array.from(useCaseSel.options).some(o => o.value === preset.useCase)) {
          useCaseSel.value = preset.useCase;
          useCaseSel.dispatchEvent(new Event('change', { bubbles: true }));
        }
        const pilotForm = $('pilot-form');
        if (pilotForm && typeof pilotForm.scrollIntoView === 'function') {
          pilotForm.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
      });
    });

    loadLwgPreset('decision', true, false).catch(() => {});
  }

  async function detectEd25519Support() {
    try {
      const s = subtle();
      if (!s) return false;
      const probe = new Uint8Array(32);
      await s.importKey('raw', probe, { name: 'Ed25519' }, false, ['verify']);
      return true;
    } catch (e) {
      const name = e && e.name ? String(e.name) : '';
      if (name === 'NotSupportedError' || name === 'InvalidAccessError' || name === 'AlgorithmNotSupportedError') return false;
      return true;
    }
  }
  async function showEd25519CapabilityNoticeIfNeeded() {
    const ok = await detectEd25519Support();
    if (!ok) {
      const el = $('ed25519-capability-notice');
      if (el) el.style.display = '';
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
      initNavigation();
      initTabs();
      initIntakeForm();
      initVerifierControls();
      initLwgVerifier();
      showEd25519CapabilityNoticeIfNeeded();
    });
  } else {
    initNavigation();
    initTabs();
    initIntakeForm();
    initVerifierControls();
    initLwgVerifier();
    showEd25519CapabilityNoticeIfNeeded();
  }

  // Minimal read-only handle for external verification harnesses.
  window.LedgerwellVerifier = {
    canonicalJSON(input) {
      const val = typeof input === 'string' ? parseJsonExact(input) : input;
      return pyDumps(val);
    },
    async sha256(text) {
      return sha256HexText(String(text));
    },
    async lwgManifestSha256() {
      return lwgDigest(LWG_TRUST_MANIFEST);
    },
    async lwgVerifyReceipt(receiptInput, bodyInput) {
      const receipt = typeof receiptInput === 'string' ? parseJsonExact(receiptInput) : receiptInput;
      const body = typeof bodyInput === 'string' ? parseJsonExact(bodyInput) : bodyInput;
      return lwgVerifyReceipt(receipt, body, LWG_TRUST_MANIFEST);
    },
    async lwgVerifyPairJson(jsonText) {
      let doc;
      try { doc = parseJsonExact(String(jsonText)); } catch (e) {
        return { ok: false, error: 'INVALID-JSON: ' + (e && e.message ? e.message : String(e)) };
      }
      if (!lwgIsDict(doc) || !Object.prototype.hasOwnProperty.call(doc, 'receipt') || !Object.prototype.hasOwnProperty.call(doc, 'body')) {
        return { ok: false, error: 'Expected a JSON object with "receipt" and "body" keys' };
      }
      try {
        const result = await lwgVerifyReceipt(lwgGetProp(doc, 'receipt'), lwgGetProp(doc, 'body'), LWG_TRUST_MANIFEST);
        return { ok: true, result };
      } catch (err) {
        return { ok: false, error: err && err.message ? err.message : String(err) };
      }
    },
    lwgSampleFixture(key) {
      const fx = lwgFixtureByKey(String(key));
      return JSON.parse(JSON.stringify({ receipt: fx.receipt, body: fx.body }));
    }
  };
})();
