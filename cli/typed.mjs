// EIP-712 typed data for `csign stage typed-data`. Checks the file strictly, writes every value in one form
// (numbers as decimal strings, addresses in checksum form, bytes in lower-case hex), and computes the domain hash,
// the message hash and the signed hash. Written apart from the verifier's code on purpose; keccak256 is `cast`'s.
import { execFileSync } from 'node:child_process';

const cast = (...a) => execFileSync('cast', a, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
const memo = new Map();
const keccak = (hex) => { if (!memo.has(hex)) memo.set(hex, cast('keccak', hex)); return memo.get(hex); };
const checksum = (a) => { const k = 'sum:' + a.toLowerCase(); if (!memo.has(k)) memo.set(k, cast('to-check-sum-address', a)); return memo.get(k); };
const fail = (m) => { throw new Error('typed data: ' + m); };
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k); // a type named "constructor" must not find Object's
const plain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const ID = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
// The domain's fields and their order are fixed: signers build the domain type in this order whatever the file says.
const DOMAIN = [['name', 'string'], ['version', 'string'], ['chainId', 'uint256'], ['verifyingContract', 'address'], ['salt', 'bytes32']];
const MAX_VALUES = 4096, MAX_DEPTH = 16;

// Returns the size for bytesN/uintN/intN, true for the other atomic types, false for a struct name. Refuses look-alikes.
function atomic(t) {
  if (['bool', 'address', 'string', 'bytes'].includes(t)) return true;
  if (/^u?int$/.test(t)) fail(`"${t}" has no size: write ${t}256`);
  let m = /^bytes([0-9]+)$/.exec(t);
  if (m) { const n = Number(m[1]); if (String(n) !== m[1] || n < 1 || n > 32) fail(`"${t}" is not a type: bytes1 to bytes32`); return n; }
  m = /^u?int([0-9]+)$/.exec(t);
  if (m) { const n = Number(m[1]); if (String(n) !== m[1] || n < 8 || n > 256 || n % 8) fail(`"${t}" is not a type: sizes run from 8 to 256 in steps of 8`); return n; }
  return false;
}
const arrayOf = (t) => /^(.*)\[([1-9][0-9]*)?\]$/.exec(t); // [whole, element type, fixed length or undefined]
const baseOf = (t) => t.replace(/(\[[0-9]*\])+$/, '');
function checkTypes(types) {
  if (!plain(types)) fail('"types" is not an object');
  for (const [name, fields] of Object.entries(types)) {
    if (!ID.test(name) || atomic(name)) fail(`"${name}" cannot be a type name`);
    if (!Array.isArray(fields) || !fields.length) fail(`type ${name} has no fields`);
    const seen = new Set();
    for (const f of fields) {
      if (!plain(f) || Object.keys(f).length !== 2 || typeof f.name !== 'string' || typeof f.type !== 'string') fail(`type ${name}: every field is exactly {"name", "type"}`);
      if (!ID.test(f.name) || seen.has(f.name)) fail(`type ${name}: field name "${f.name}" is not a name or is used twice`);
      seen.add(f.name);
      if (!/^[A-Za-z_$][A-Za-z0-9_$]*(\[([1-9][0-9]*)?\])*$/.test(f.type)) fail(`type ${name}: "${f.type}" is not a type`);
      const b = baseOf(f.type); if (!atomic(b) && !own(types, b)) fail(`type ${name}: "${b}" is not defined`);
      if (b === 'EIP712Domain') fail(`type ${name}: EIP712Domain cannot be used inside a message`);
    }
  }
}
function deps(name, types, acc = new Set()) {
  if (acc.has(name)) return acc; acc.add(name);
  for (const f of types[name]) { const b = baseOf(f.type); if (own(types, b) && !atomic(b)) deps(b, types, acc); }
  return acc;
}
const bigOf = (v, path) => {
  if (typeof v === 'number') { if (!Number.isSafeInteger(v)) fail(`${path}: ${v} is too large to be exact in JSON; write it as a decimal string`); return BigInt(v); }
  if (typeof v === 'string' && /^-?(0|[1-9][0-9]*)$/.test(v)) return BigInt(v);
  if (typeof v === 'string' && /^0x[0-9a-fA-F]+$/.test(v)) return BigInt(v);
  fail(`${path}: "${v}" is not a whole number (decimal without leading zeros, or 0x hex)`);
};
// One value of a declared type, in its single written form.
function norm(type, v, types, path, budget, depth) {
  if (depth > MAX_DEPTH) fail(`${path}: nested more than ${MAX_DEPTH} levels`);
  if (++budget.n > MAX_VALUES) fail(`more than ${MAX_VALUES} values`);
  const arr = arrayOf(type);
  if (arr) {
    if (!Array.isArray(v)) fail(`${path} should be a list (${type})`);
    if (arr[2] && v.length !== Number(arr[2])) fail(`${path} should have ${arr[2]} entries, has ${v.length}`);
    return v.map((x, i) => norm(arr[1], x, types, `${path}[${i}]`, budget, depth + 1));
  }
  const size = atomic(type);
  if (size === false) {
    if (!plain(v)) fail(`${path} should be an object (${type})`);
    const names = types[type].map((f) => f.name);
    for (const k of Object.keys(v)) if (!names.includes(k)) fail(`${path} has a field ${type} does not define: ${k}`);
    for (const k of names) if (!own(v, k)) fail(`${path} is missing ${k}`);
    return Object.fromEntries(types[type].map((f) => [f.name, norm(f.type, v[f.name], types, `${path}.${f.name}`, budget, depth + 1)]));
  }
  if (type === 'bool') { if (typeof v !== 'boolean') fail(`${path} should be true or false`); return v; }
  if (type === 'string') { if (typeof v !== 'string') fail(`${path} should be text`); try { encodeURIComponent(v); } catch { fail(`${path} is not valid text`); } return v; }
  if (type === 'address') {
    if (typeof v !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(v)) fail(`${path} is not an address`);
    const c = checksum(v); if (v !== c && v !== v.toLowerCase() && v.slice(2) !== v.slice(2).toUpperCase()) fail(`${path} is not in checksum form: ${v}`);
    return c;
  }
  if (type === 'bytes') { if (typeof v !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(v)) fail(`${path} is not hex bytes`); return v.toLowerCase(); }
  if (type.startsWith('bytes')) { if (typeof v !== 'string' || !new RegExp(`^0x[0-9a-fA-F]{${size * 2}}$`).test(v)) fail(`${path} should be exactly ${size} bytes of hex`); return v.toLowerCase(); }
  const n = bigOf(v, path); const signed = type.startsWith('int');
  const lo = signed ? -(1n << BigInt(size - 1)) : 0n, hi = signed ? (1n << BigInt(size - 1)) : 1n << BigInt(size);
  if (typeof v === 'string' && v.startsWith('0x') && signed) fail(`${path}: write a signed number in decimal`);
  if (n < lo || n >= hi) fail(`${path}: ${n} does not fit ${type}`);
  return n.toString();
}

// The file as eth_signTypedData_v4 takes it: {types, primaryType, domain, message}. Returns it in canonical form.
export function normalizeTyped(j) {
  if (!plain(j)) fail('the file is not a JSON object');
  for (const k of Object.keys(j)) if (!['types', 'primaryType', 'domain', 'message'].includes(k)) fail(`unexpected field "${k}"; the file holds only types, primaryType, domain and message`);
  checkTypes(j.types); const types = j.types;
  const dt = types.EIP712Domain; if (!own(types, 'EIP712Domain')) fail('types has no EIP712Domain');
  let at = 0;
  for (const f of dt) {
    const i = DOMAIN.findIndex(([n]) => n === f.name);
    if (i < 0) fail(`EIP712Domain field "${f.name}" is not one of ${DOMAIN.map(([n]) => n).join(', ')}`);
    if (DOMAIN[i][1] !== f.type) fail(`EIP712Domain field ${f.name} must be ${DOMAIN[i][1]}`);
    if (i < at) fail(`EIP712Domain fields must be in the order ${DOMAIN.map(([n]) => n).join(', ')}`);
    at = i + 1;
  }
  if (typeof j.primaryType !== 'string' || !own(types, j.primaryType) || j.primaryType === 'EIP712Domain') fail('primaryType must name a type defined in types, other than EIP712Domain');
  // A type that contains itself, directly or through others, is valid EIP-712 but cast refuses to sign it.
  for (const name of Object.keys(types)) for (const f of types[name]) { const b = baseOf(f.type); if (!atomic(b) && deps(b, types).has(name)) fail(`type ${name} contains itself; the signing program does not take such types`); }
  const used = deps(j.primaryType, types); used.add('EIP712Domain');
  for (const name of Object.keys(types)) if (!used.has(name)) fail(`type ${name} is defined but not used`);
  const budget = { n: 0 };
  const out = { types: Object.fromEntries(Object.entries(types).map(([n, fs]) => [n, fs.map((f) => ({ name: f.name, type: f.type }))])), primaryType: j.primaryType,
    domain: norm('EIP712Domain', j.domain, types, 'domain', budget, 0), message: norm(j.primaryType, j.message, types, 'message', budget, 0) };
  if (JSON.stringify(out).length > 100000) fail('over 100,000 characters: too long to show as QR codes');
  return out;
}

// ---------- hashing, as EIP-712 defines it ----------
const strip = (h) => h.slice(2);
const word = (n) => n.toString(16).padStart(64, '0');
export function encodeType(name, types) {
  const [first, ...rest] = [...deps(name, types)];
  return [first, ...rest.sort()].map((n) => `${n}(${types[n].map((f) => `${f.type} ${f.name}`).join(',')})`).join('');
}
function enc(type, v, types) { // the 32-byte word for one value, as 64 hex digits
  const arr = arrayOf(type);
  if (arr) return strip(keccak('0x' + v.map((x) => enc(arr[1], x, types)).join('')));
  if (atomic(type) === false) return strip(hashStruct(type, v, types));
  if (type === 'string') return strip(keccak('0x' + Buffer.from(v, 'utf8').toString('hex')));
  if (type === 'bytes') return strip(keccak(v));
  if (type === 'bool') return word(v ? 1n : 0n);
  if (type === 'address') return v.slice(2).toLowerCase().padStart(64, '0');
  if (type.startsWith('bytes')) return v.slice(2).padEnd(64, '0');
  const n = BigInt(v); return word(n < 0n ? (1n << 256n) + n : n); // intN: two's complement over 256 bits
}
export function hashStruct(name, v, types) {
  return keccak('0x' + strip(keccak('0x' + Buffer.from(encodeType(name, types), 'utf8').toString('hex'))) + types[name].map((f) => enc(f.type, v[f.name], types)).join(''));
}
export function typedHashes(t) {
  const domainHash = hashStruct('EIP712Domain', t.domain, t.types), messageHash = hashStruct(t.primaryType, t.message, t.types);
  return { domainHash, messageHash, digest: keccak('0x1901' + strip(domainHash) + strip(messageHash)) };
}

// Safe's service registers a delegate when the delegator signs {delegateAddress, totp} for its domain, where totp is
// the hour (unix seconds / 3600). Returns the delegate and the hour, or null for any other shape.
export function safeDelegate(t) {
  const is = (fs, want) => fs && fs.length === want.length && fs.every((f, i) => f.name === want[i][0] && f.type === want[i][1]);
  if (Object.keys(t.types).length !== 2 || t.primaryType !== 'Delegate' || !is(t.types.EIP712Domain, DOMAIN.slice(0, 3)) || !is(t.types.Delegate, [['delegateAddress', 'address'], ['totp', 'uint256']])) return null;
  if (t.domain.name !== 'Safe Transaction Service' || t.domain.version !== '1.0') return null;
  const totp = Number(t.message.totp); if (!Number.isSafeInteger(totp * 3600)) return null;
  return { delegate: t.message.delegateAddress, chainId: Number(t.domain.chainId), totp, from: new Date(totp * 3600e3), to: new Date((totp + 1) * 3600e3 - 1000) };
}

// ---------- messages (EIP-191) and Safe messages ----------
// personal_sign: keccak256("\x19Ethereum Signed Message:\n" + length + bytes). The bytes always travel as hex.
export const eip191Hash = (hex) => keccak('0x' + Buffer.from(`\x19Ethereum Signed Message:\n${(hex.length - 2) / 2}`, 'utf8').toString('hex') + hex.slice(2));
// UTF-8 text, or null: what Safe's service can carry, since it takes a message as a string.
export const utf8Text = (hex) => { try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(Buffer.from(hex.slice(2), 'hex')); } catch { return null; } };
// The owner of a Safe signs SafeMessage(bytes message) under the Safe's domain; message is the inner hash.
export const safeMessageTyped = (chainId, safe, inner) => ({ types: { EIP712Domain: [{ name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }], SafeMessage: [{ name: 'message', type: 'bytes' }] },
  primaryType: 'SafeMessage', domain: { chainId: String(chainId), verifyingContract: safe }, message: { message: inner } });

// ---------- permits: who may move which token, for the summary on this machine ----------
const PERMIT2 = '0x000000000022D473030F116dDEE9F6B43aC78BA3';
const sig = (t, n) => (t.types[n] || []).map((f) => `${f.type} ${f.name}`).join(',');
export function permitSummary(t) {
  const m = t.message; const p2 = t.domain.verifyingContract === PERMIT2 && t.domain.name === 'Permit2';
  if (t.primaryType === 'Permit' && sig(t, 'Permit') === 'address owner,address spender,uint256 value,uint256 nonce,uint256 deadline' && t.domain.verifyingContract)
    return { what: 'ERC-2612 permit', spender: m.spender, items: [{ token: t.domain.verifyingContract, amount: m.value }], until: m.deadline };
  if (t.primaryType === 'Permit' && sig(t, 'Permit') === 'address holder,address spender,uint256 nonce,uint256 expiry,bool allowed' && t.domain.verifyingContract)
    return { what: 'DAI-style permit', spender: m.spender, items: [{ token: t.domain.verifyingContract, amount: m.allowed ? 'unlimited' : '0' }], until: m.expiry };
  if (p2 && ['PermitSingle', 'PermitBatch'].includes(t.primaryType) && sig(t, 'PermitDetails') === 'address token,uint160 amount,uint48 expiration,uint48 nonce')
    return { what: 'Permit2 allowance', spender: m.spender, items: [].concat(m.details).map((d) => ({ token: d.token, amount: d.amount, expiration: d.expiration })), until: m.sigDeadline };
  if (p2 && ['PermitTransferFrom', 'PermitBatchTransferFrom'].includes(t.primaryType) && sig(t, 'TokenPermissions') === 'address token,uint256 amount')
    return { what: 'Permit2 one-time transfer', spender: m.spender, items: [].concat(m.permitted).map((d) => ({ token: d.token, amount: d.amount })), until: m.deadline };
  return null;
}
