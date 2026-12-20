// Countersign verifier core. Pure functions: no DOM, no storage. Runs in the phone page and in the node tests.
// Everything here is derived from the raw transaction fields only. Nothing the staging machine says about
// the transaction (labels, descriptions, expected hashes) is accepted as input.
import { keccak_256 } from '@noble/hashes/sha3';
import { sha256 } from '@noble/hashes/sha256';
import { decodeFunctionData, parseAbiItem, getAddress, recoverAddress } from 'viem';

// ---------- bytes ----------
export const strip = (h) => (h.startsWith('0x') ? h.slice(2) : h);
export function hexToBytes(h) {
  h = strip(h);
  if (h.length % 2) throw new Error('odd-length hex');
  if (!/^[0-9a-fA-F]*$/.test(h)) throw new Error('not hex');
  const b = new Uint8Array(h.length / 2);
  for (let i = 0; i < b.length; i++) b[i] = parseInt(h.substr(i * 2, 2), 16);
  return b;
}
export const bytesToHex = (b) => '0x' + Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export const keccak = (x) => bytesToHex(keccak_256(typeof x === 'string' ? hexToBytes(x) : x));
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const utf8 = (s) => new TextEncoder().encode(s);
function uintBytes(v) { // minimal big-endian, zero = empty (RLP integer rule)
  let n = BigInt(v);
  if (n < 0n) throw new Error('negative integer');
  let h = n.toString(16);
  if (n === 0n) return new Uint8Array(0);
  if (h.length % 2) h = '0' + h;
  return hexToBytes(h);
}
const pad32 = (h) => strip(h).toLowerCase().padStart(64, '0');
const word = (v) => BigInt(v).toString(16).padStart(64, '0');

// ---------- RLP ----------
function rlpLen(len, offset) {
  if (len < 56) return Uint8Array.of(offset + len);
  const lb = uintBytes(len);
  return concat(Uint8Array.of(offset + 55 + lb.length), lb);
}
export function rlp(item) {
  if (Array.isArray(item)) {
    const body = concat(...item.map(rlp));
    return concat(rlpLen(body.length, 0xc0), body);
  }
  if (item.length === 1 && item[0] < 0x80) return item;
  return concat(rlpLen(item.length, 0x80), item);
}

// ---------- bundle ----------
const ADDR = /^0x[0-9a-fA-F]{40}$/;
const DEC = /^(0|[1-9][0-9]*)$/;
const HEX = /^0x([0-9a-fA-F]{2})*$/;
function need(cond, msg) { if (!cond) throw new Error('bundle: ' + msg); }
export function validateBundle(b) {
  need(b && typeof b === 'object', 'not an object');
  need(b.v === 1, 'unknown version');
  const allowed = { tx: ['v', 'kind', 'chainId', 'from', 'to', 'value', 'data', 'nonce', 'gasLimit', 'maxFeePerGas', 'maxPriorityFeePerGas', 'type', 'gasPrice', 'accessList', 'authorizationList'],
    'safe-sign': ['v', 'kind', 'chainId', 'safe', 'signer', 'safeTx'], 'typed-data': ['v', 'kind', 'signer', 'typed'], message: ['v', 'kind', 'signer', 'message'],
    'safe-message': ['v', 'kind', 'chainId', 'safe', 'signer', b.typed === undefined ? 'message' : 'typed'] }[b.kind];
  need(allowed, 'unknown kind');
  // Unknown fields are refused, so no free text can ride along with the transaction.
  for (const k of Object.keys(b)) need(allowed.includes(k), 'unexpected field ' + k);
  // Typed data names its chain inside its domain, if at all.
  if (b.kind === 'typed-data') { need(ADDR.test(b.signer), 'signer'); validateTyped(b.typed); return b; }
  // A message is carried as hex, whatever it holds, so what is signed is exact to the byte.
  const msgOk = (m) => need(typeof m === 'string' && HEX.test(m) && m.length > 2 && m.length <= 2 + 2 * 16384, 'message: non-empty hex, at most 16384 bytes');
  if (b.kind === 'message') { need(ADDR.test(b.signer), 'signer'); msgOk(b.message); return b; }
  need(Number.isSafeInteger(b.chainId) && b.chainId > 0, 'chainId');
  if (b.kind === 'safe-message') { // exactly one inner message: text as hex, or typed data
    need(ADDR.test(b.safe) && ADDR.test(b.signer), 'safe/signer');
    if (b.typed === undefined) msgOk(b.message); else validateTyped(b.typed);
    return b;
  }
  if (b.kind === 'tx') {
    // to === null is a contract creation: no recipient, the data is the code to deploy.
    need(ADDR.test(b.from) && (b.to === null || ADDR.test(b.to)), 'from/to');
    for (const k of ['value', 'nonce', 'gasLimit']) need(typeof b[k] === 'string' && DEC.test(b[k]), k);
    validateTxType(b);
    need(typeof b.data === 'string' && HEX.test(b.data), 'data');
    if (b.to === null) need(b.data.length > 2, 'a contract creation needs code');
  } else {
    need(ADDR.test(b.safe) && ADDR.test(b.signer), 'safe/signer');
    const s = b.safeTx; need(s && typeof s === 'object', 'safeTx');
    const sk = ['to', 'value', 'data', 'operation', 'safeTxGas', 'baseGas', 'gasPrice', 'gasToken', 'refundReceiver', 'nonce'];
    for (const k of Object.keys(s)) need(sk.includes(k), 'unexpected safeTx field ' + k);
    need(ADDR.test(s.to) && ADDR.test(s.gasToken) && ADDR.test(s.refundReceiver), 'safeTx addresses');
    for (const k of ['value', 'safeTxGas', 'baseGas', 'gasPrice', 'nonce']) need(typeof s[k] === 'string' && DEC.test(s[k]), 'safeTx.' + k);
    need(s.operation === 0 || s.operation === 1, 'safeTx.operation');
    need(typeof s.data === 'string' && HEX.test(s.data), 'safeTx.data');
  }
  return b;
}

// Transaction types. A bundle without `type` is EIP-1559 (type 2), as every bundle was before types were added.
// 0: legacy with the chain id in the signature (EIP-155); 1: access list (EIP-2930); 4: set code (EIP-7702).
const TX_FEES = { 0: ['gasPrice'], 1: ['gasPrice'], 2: ['maxFeePerGas', 'maxPriorityFeePerGas'], 4: ['maxFeePerGas', 'maxPriorityFeePerGas'] };
export const txType = (b) => (b.type === undefined ? 2 : b.type);
export const feeCap = (b) => b.maxFeePerGas ?? b.gasPrice; // the most a unit of gas can cost
const W32 = /^0x[0-9a-fA-F]{64}$/;
const exactly = (o, keys) => o && typeof o === 'object' && !Array.isArray(o) && Object.keys(o).length === keys.length && keys.every((k) => k in o);
function validateTxType(b) {
  const t = txType(b); need([0, 1, 2, 4].includes(t), 'unknown transaction type');
  for (const k of ['gasPrice', 'maxFeePerGas', 'maxPriorityFeePerGas']) need(TX_FEES[t].includes(k) === (k in b), `${k} does not fit type ${t}`);
  for (const k of TX_FEES[t]) need(typeof b[k] === 'string' && DEC.test(b[k]), k);
  need(t === 0 ? !('accessList' in b) : t === 1 ? 'accessList' in b : true, `accessList does not fit type ${t}`);
  if ('accessList' in b) need(Array.isArray(b.accessList) && b.accessList.length <= 1000 && b.accessList.every((e) => exactly(e, ['address', 'storageKeys']) && ADDR.test(e.address) &&
    Array.isArray(e.storageKeys) && e.storageKeys.length <= 1000 && e.storageKeys.every((k) => typeof k === 'string' && W32.test(k))), 'accessList');
  need((t === 4) === ('authorizationList' in b), `authorizationList does not fit type ${t}`);
  if (t === 4) {
    need(b.to !== null, 'a set-code transaction cannot create a contract');
    need(Array.isArray(b.authorizationList) && b.authorizationList.length >= 1 && b.authorizationList.length <= 100 && b.authorizationList.every((a) => exactly(a, ['chainId', 'address', 'nonce', 'yParity', 'r', 's']) &&
      typeof a.chainId === 'string' && DEC.test(a.chainId) && typeof a.nonce === 'string' && DEC.test(a.nonce) && ADDR.test(a.address) && (a.yParity === 0 || a.yParity === 1) &&
      typeof a.r === 'string' && W32.test(a.r) && typeof a.s === 'string' && W32.test(a.s)), 'authorizationList');
  }
}

// ---------- hashes ----------
const accessListRlp = (l) => (l || []).map((e) => [hexToBytes(e.address), e.storageKeys.map(hexToBytes)]);
const authRlp = (a) => [uintBytes(a.chainId), hexToBytes(a.address), uintBytes(a.nonce)];
// Signing hash of a type 0, 1 or 4 transaction, or a type 2 one with an access list.
function typedSigningHash(b, t) {
  const to = b.to === null ? new Uint8Array(0) : hexToBytes(b.to);
  const tail = [uintBytes(b.gasLimit), to, uintBytes(b.value), hexToBytes(b.data)];
  if (t === 0) return keccak(rlp([uintBytes(b.nonce), uintBytes(b.gasPrice), ...tail, uintBytes(b.chainId), new Uint8Array(0), new Uint8Array(0)]));
  if (t === 1) return keccak(concat(Uint8Array.of(1), rlp([uintBytes(b.chainId), uintBytes(b.nonce), uintBytes(b.gasPrice), ...tail, accessListRlp(b.accessList)])));
  const fields = [uintBytes(b.chainId), uintBytes(b.nonce), uintBytes(b.maxPriorityFeePerGas), uintBytes(b.maxFeePerGas), ...tail, accessListRlp(b.accessList)];
  if (t === 4) fields.push(b.authorizationList.map((a) => [...authRlp(a), uintBytes(a.yParity), uintBytes(a.r), uintBytes(a.s)]));
  return keccak(concat(Uint8Array.of(t), rlp(fields)));
}
// EIP-7702: who signed each authorization, recovered from keccak256(0x05 || rlp([chainId, address, nonce])), and what
// the chain will make of it. An authorization the chain skips changes nothing, but it still says what its signer meant.
const HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
export async function authorities(b) {
  const out = [];
  for (const a of b.authorizationList || []) {
    const x = { chainId: a.chainId, delegate: getAddress(a.address), nonce: a.nonce, authority: null, notes: [] };
    if (BigInt(a.s) > HALF_N) x.notes.push('Its signature is not in the form the chain accepts (high s): the chain skips it.');
    else try { x.authority = await recoverAddress({ hash: keccak(concat(Uint8Array.of(5), rlp(authRlp(a)))), signature: { r: a.r, s: a.s, yParity: a.yParity } }); }
    catch { x.notes.push('No signer can be recovered from it: the chain skips it.'); }
    if (BigInt(a.nonce) >= 2n ** 64n) x.notes.push('Its nonce is too large: the chain skips it.');
    if (a.chainId === '0') x.notes.push('Valid on every chain, not only this one.');
    else if (a.chainId !== String(b.chainId)) x.notes.push(`Made for chain ${a.chainId}, not this one: the chain skips it here.`);
    if (/^0x0{40}$/.test(a.address)) x.notes.push('The delegate is the zero address: this removes the account\'s code and makes it a plain account again.');
    if (x.authority && x.authority === getAddress(b.from) && BigInt(a.nonce) !== BigInt(b.nonce) + 1n) x.notes.push(`The authority is the sender, so its nonce must be ${BigInt(b.nonce) + 1n}: the chain skips it.`);
    out.push(x);
  }
  return out;
}
// EIP-1559 signing hash: keccak256(0x02 || rlp([chainId, nonce, tip, maxFee, gas, to, value, data, accessList]))
export function txSigningHash(b) {
  const t = txType(b); if (t !== 2 || (b.accessList && b.accessList.length)) return typedSigningHash(b, t);
  const body = rlp([uintBytes(b.chainId), uintBytes(b.nonce), uintBytes(b.maxPriorityFeePerGas), uintBytes(b.maxFeePerGas),
    uintBytes(b.gasLimit), b.to === null ? new Uint8Array(0) : hexToBytes(b.to), uintBytes(b.value), hexToBytes(b.data), []]);
  return keccak(concat(Uint8Array.of(2), body));
}
// Address a plain creation deploys to: the last 20 bytes of keccak256(rlp([sender, nonce])).
export const createdAddress = (from, nonce) => getAddress('0x' + keccak(rlp([hexToBytes(from), uintBytes(nonce)])).slice(26));
// What can be said about creation data without the source: its size, its fingerprint, and the 32-byte values after
// the Solidity compiler's end marker (…64736f6c6343 <version> 0033), which is where constructor arguments sit.
// args is null when no marker is found or what follows is not whole 32-byte values.
export const addressOf = (word) => getAddress('0x' + word.slice(24)); // low 20 bytes of a 32-byte value
export const checksum = (a) => getAddress(a);
export function creationInfo(data) {
  const h = strip(data).toLowerCase(); const info = { size: h.length / 2, codeHash: keccak(data), args: null };
  const m = [...h.matchAll(/64736f6c6343[0-9a-f]{6}0033/g)].pop();
  if (m) { const tail = h.slice(m.index + m[0].length); if (tail.length % 64 === 0) info.args = tail.match(/.{64}/g) || []; }
  return info;
}
const DOMAIN_TYPEHASH = keccak(utf8('EIP712Domain(uint256 chainId,address verifyingContract)'));
const SAFE_TX_TYPEHASH = keccak(utf8('SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)'));
export function safeHashes(chainId, safe, s) {
  const domainHash = keccak('0x' + pad32(DOMAIN_TYPEHASH) + word(chainId) + pad32(safe));
  const messageHash = keccak('0x' + pad32(SAFE_TX_TYPEHASH) + pad32(s.to) + word(s.value) + pad32(keccak(s.data)) + word(s.operation) +
    word(s.safeTxGas) + word(s.baseGas) + word(s.gasPrice) + pad32(s.gasToken) + pad32(s.refundReceiver) + word(s.nonce));
  const safeTxHash = keccak('0x1901' + strip(domainHash) + strip(messageHash));
  return { domainHash, messageHash, safeTxHash };
}
// ---------- EIP-712 typed data ----------
// The bundle carries {types, primaryType, domain, message} in the one form the staging side writes: numbers as
// decimal strings, bytes as hex. Anything else, and any type, field or value the hash does not use, is refused.
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k); // so a type named "constructor" finds nothing inherited
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const NAME = /^[A-Za-z_$][\w$]*$/;
export const DOMAIN_FIELDS = [['name', 'string'], ['version', 'string'], ['chainId', 'uint256'], ['verifyingContract', 'address'], ['salt', 'bytes32']];
// For an atomic type: its size (bytesN, uintN, intN) or 0; for a struct name: -1. Throws on a near miss such as uint7.
function atomSize(t) {
  if (['bool', 'address', 'string', 'bytes'].includes(t)) return 0;
  const m = /^(bytes|u?int)(\d*)$/.exec(t); if (!m) return -1;
  const n = +m[2]; const ok = m[2] === String(n) && (m[1] === 'bytes' ? n >= 1 && n <= 32 : n >= 8 && n <= 256 && n % 8 === 0);
  need(ok, `typed data: ${t} is not a type`); return n;
}
const arrayOf = (t) => /^(.*)\[([1-9]\d*)?\]$/.exec(t);
const baseType = (t) => t.replace(/(\[\d*\])+$/, '');
function typeDeps(name, types, acc = new Set()) {
  if (!acc.has(name)) { acc.add(name); for (const f of types[name]) { const b = baseType(f.type); if (atomSize(b) < 0) typeDeps(b, types, acc); } }
  return acc;
}
export function validateTyped(t) {
  need(isObj(t) && Object.keys(t).length === 4 && ['types', 'primaryType', 'domain', 'message'].every((k) => own(t, k)), 'typed data: exactly types, primaryType, domain, message');
  const { types } = t; need(isObj(types) && own(types, 'EIP712Domain'), 'typed data: types with EIP712Domain');
  for (const [name, fs] of Object.entries(types)) {
    need(NAME.test(name) && atomSize(name) < 0 && Array.isArray(fs) && fs.length, 'typed data: type ' + name);
    const names = new Set();
    for (const f of fs) {
      need(isObj(f) && Object.keys(f).length === 2 && typeof f.name === 'string' && typeof f.type === 'string' && NAME.test(f.name) && !names.has(f.name), `typed data: a field of ${name}`);
      names.add(f.name);
      need(/^[A-Za-z_$][\w$]*(\[([1-9]\d*)?\])*$/.test(f.type), `typed data: field type ${f.type}`);
      const b = baseType(f.type); need(atomSize(b) >= 0 || (own(types, b) && b !== 'EIP712Domain'), `typed data: ${b} is not defined`);
    }
  }
  // The domain type in the standard order: signers build it in that order, whatever the bundle says.
  let at = 0;
  for (const f of types.EIP712Domain) { const i = DOMAIN_FIELDS.findIndex(([n, ty]) => n === f.name && ty === f.type); need(i >= at, 'typed data: EIP712Domain fields'); at = i + 1; }
  need(typeof t.primaryType === 'string' && own(types, t.primaryType) && t.primaryType !== 'EIP712Domain', 'typed data: primaryType');
  for (const [name, fs] of Object.entries(types)) for (const f of fs) { const b = baseType(f.type); need(atomSize(b) >= 0 || !typeDeps(b, types).has(name), `typed data: ${name} contains itself`); }
  const used = typeDeps(t.primaryType, types); used.add('EIP712Domain');
  for (const n of Object.keys(types)) need(used.has(n), `typed data: type ${n} is not used`);
  let count = 0;
  const check = (type, v, depth) => {
    need(depth <= 16 && ++count <= 4096, 'typed data: too deep or too many values');
    const arr = arrayOf(type);
    if (arr) { need(Array.isArray(v) && (!arr[2] || v.length === +arr[2]), 'typed data: list length for ' + type); v.forEach((x) => check(arr[1], x, depth + 1)); return; }
    const n = atomSize(type);
    if (n < 0) {
      need(isObj(v) && Object.keys(v).length === types[type].length, 'typed data: fields of ' + type);
      for (const f of types[type]) { need(own(v, f.name), `typed data: ${type}.${f.name} missing`); check(f.type, v[f.name], depth + 1); }
    } else if (type === 'bool') need(typeof v === 'boolean', 'typed data: bool');
    else if (type === 'string') { need(typeof v === 'string', 'typed data: string'); try { encodeURIComponent(v); } catch { need(false, 'typed data: broken text'); } }
    else if (type === 'address') need(typeof v === 'string' && ADDR.test(v), 'typed data: address');
    else if (type === 'bytes') need(typeof v === 'string' && HEX.test(v), 'typed data: bytes');
    else if (type.startsWith('bytes')) need(typeof v === 'string' && new RegExp(`^0x[0-9a-fA-F]{${n * 2}}$`).test(v), 'typed data: ' + type);
    else {
      const signed = type[0] === 'i'; need(typeof v === 'string' && (signed ? /^(0|-?[1-9]\d*)$/ : DEC).test(v), 'typed data: ' + type);
      const x = BigInt(v), lim = 1n << BigInt(signed ? n - 1 : n); need(x < lim && x >= (signed ? -lim : 0n), `typed data: ${v} does not fit ${type}`);
    }
  };
  check('EIP712Domain', t.domain, 0); check(t.primaryType, t.message, 0);
  return t;
}
export function encodeType(name, types) {
  const [p, ...rest] = typeDeps(name, types);
  return [p, ...rest.sort()].map((n) => `${n}(${types[n].map((f) => f.type + ' ' + f.name).join(',')})`).join('');
}
function encodeValue(type, v, types) { // one 32-byte word, as 64 hex digits
  const arr = arrayOf(type);
  if (arr) return strip(keccak(concat(...v.map((x) => hexToBytes(encodeValue(arr[1], x, types))))));
  const n = atomSize(type);
  if (n < 0) return strip(hashStruct(type, v, types));
  if (type === 'string') return strip(keccak(utf8(v)));
  if (type === 'bytes') return strip(keccak(v));
  if (type === 'bool') return word(v ? 1 : 0);
  if (type === 'address') return pad32(v);
  if (type.startsWith('bytes')) return strip(v).toLowerCase().padEnd(64, '0');
  const x = BigInt(v); return word(x < 0n ? (1n << 256n) + x : x); // intN: two's complement over 256 bits
}
export const hashStruct = (name, v, types) => keccak('0x' + strip(keccak(utf8(encodeType(name, types)))) + types[name].map((f) => encodeValue(f.type, v[f.name], types)).join(''));
// What a Ledger shows for typed data (the domain hash and the message hash), and the hash the signature is over.
export function typedHashes(t) {
  const domainHash = hashStruct('EIP712Domain', t.domain, t.types), messageHash = hashStruct(t.primaryType, t.message, t.types);
  return { domainHash, messageHash, digest: keccak('0x1901' + strip(domainHash) + strip(messageHash)) };
}
// Safe's service takes a delegate when the delegator signs {delegateAddress, totp} under its own domain; totp is the
// hour, unix seconds / 3600. The same signature also serves to remove that delegate. null for any other shape.
export function safeDelegate(t) {
  const is = (fs, want) => Array.isArray(fs) && fs.length === want.length && fs.every((f, i) => f.name === want[i][0] && f.type === want[i][1]);
  if (Object.keys(t.types).length !== 2 || t.primaryType !== 'Delegate' || !is(t.types.EIP712Domain, DOMAIN_FIELDS.slice(0, 3)) ||
    !is(t.types.Delegate, [['delegateAddress', 'address'], ['totp', 'uint256']]) || t.domain.name !== 'Safe Transaction Service' || t.domain.version !== '1.0') return null;
  const hour = Number(t.message.totp) * 3600e3; if (!Number.isSafeInteger(hour)) return null;
  return { delegate: getAddress(t.message.delegateAddress), chainId: Number(t.domain.chainId), from: new Date(hour), to: new Date(hour + 3599e3) };
}

// ---------- messages (EIP-191) and Safe messages ----------
// What personal_sign signs: keccak256("\x19Ethereum Signed Message:\n" + length in decimal + the bytes).
export const eip191Hash = (hex) => { const m = hexToBytes(hex); return keccak(concat(utf8('\x19Ethereum Signed Message:\n' + m.length), m)); };
// Text when the bytes are UTF-8 with nothing hidden: no control characters other than line breaks and tabs, no
// characters that reorder or hide text. Otherwise null, and the page shows hex.
export function messageText(hex) {
  let s; try { s = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(hexToBytes(hex)); } catch { return null; }
  return /[^\P{Cc}\n\t]|[\p{Cf}\p{Zl}\p{Zp}]/u.test(s) ? null : s;
}
// A Safe message: the owner signs SafeMessage(bytes message) under the Safe's domain, where message is the inner
// hash (EIP-191 of the text, or the EIP-712 signed hash of typed data). As Safe's CompatibilityFallbackHandler.
export const safeMessageTyped = (chainId, safe, inner) => ({ types: { EIP712Domain: [{ name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }], SafeMessage: [{ name: 'message', type: 'bytes' }] },
  primaryType: 'SafeMessage', domain: { chainId: String(chainId), verifyingContract: safe }, message: { message: inner } });
export function safeMessageHashes(b) {
  const inner = b.typed ? typedHashes(b.typed).digest : eip191Hash(b.message);
  return { inner, ...typedHashes(safeMessageTyped(b.chainId, b.safe, inner)) };
}
// A Safe transaction that does nothing, sent to the Safe itself: how the Safe app rejects (replaces) a queued one.
export const isRejection = (safe, s) => !!s && getAddress(s.to) === getAddress(safe) && String(s.value) === '0' && strip(s.data || '0x') === '' && Number(s.operation) === 0;

// ---------- permits ----------
// Typed data that gives a spender the right to move tokens. Recognised only by exact shape; Permit2 also by its
// contract address. Returns null for anything else, or { lookalike } for a Permit2 shape under another domain.
export const PERMIT2 = '0x000000000022D473030F116dDEE9F6B43aC78BA3';
const MAX160 = (1n << 160n) - 1n, MAX256 = (1n << 256n) - 1n;
const shape = (fs, want) => Array.isArray(fs) && fs.length === want.length && fs.every((f, i) => `${f.type} ${f.name}` === want[i]);
const PERMIT2_TYPES = {
  PermitSingle: { PermitSingle: ['PermitDetails details', 'address spender', 'uint256 sigDeadline'], PermitDetails: ['address token', 'uint160 amount', 'uint48 expiration', 'uint48 nonce'] },
  PermitBatch: { PermitBatch: ['PermitDetails[] details', 'address spender', 'uint256 sigDeadline'], PermitDetails: ['address token', 'uint160 amount', 'uint48 expiration', 'uint48 nonce'] },
  PermitTransferFrom: { PermitTransferFrom: ['TokenPermissions permitted', 'address spender', 'uint256 nonce', 'uint256 deadline'], TokenPermissions: ['address token', 'uint256 amount'] },
  PermitBatchTransferFrom: { PermitBatchTransferFrom: ['TokenPermissions[] permitted', 'address spender', 'uint256 nonce', 'uint256 deadline'], TokenPermissions: ['address token', 'uint256 amount'] },
};
export function permitOf(t) {
  const types = t.types; const m = t.message; const names = Object.keys(types).filter((n) => n !== 'EIP712Domain');
  const amt = (v, max) => ({ amount: v, unlimited: BigInt(v) === max });
  if (names.length === 1 && t.primaryType === 'Permit' && t.domain.verifyingContract) {
    if (shape(types.Permit, ['address owner', 'address spender', 'uint256 value', 'uint256 nonce', 'uint256 deadline']))
      return { kind: 'erc2612', token: getAddress(t.domain.verifyingContract), owner: getAddress(m.owner), spender: getAddress(m.spender), ...amt(m.value, MAX256), deadline: m.deadline };
    if (shape(types.Permit, ['address holder', 'address spender', 'uint256 nonce', 'uint256 expiry', 'bool allowed'])) // DAI's own permit
      return { kind: 'dai', token: getAddress(t.domain.verifyingContract), owner: getAddress(m.holder), spender: getAddress(m.spender), allowed: m.allowed, expiry: m.expiry };
  }
  const want = PERMIT2_TYPES[t.primaryType];
  if (!want || names.length !== 2 || !Object.entries(want).every(([n, fs]) => shape(types[n], fs))) return null;
  const d = t.domain;
  if (!(shape(types.EIP712Domain, ['string name', 'uint256 chainId', 'address verifyingContract']) && d.name === 'Permit2' && getAddress(d.verifyingContract) === PERMIT2)) return { lookalike: true };
  if (t.primaryType.startsWith('PermitBatchT') || t.primaryType === 'PermitTransferFrom') {
    const ps = Array.isArray(m.permitted) ? m.permitted : [m.permitted];
    return { kind: 'permit2-transfer', spender: getAddress(m.spender), deadline: m.deadline, items: ps.map((p) => ({ token: getAddress(p.token), ...amt(p.amount, MAX256) })) };
  }
  const ds = Array.isArray(m.details) ? m.details : [m.details];
  return { kind: 'permit2-allowance', spender: getAddress(m.spender), deadline: m.sigDeadline, items: ds.map((x) => ({ token: getAddress(x.token), ...amt(x.amount, MAX160), expiration: x.expiration })) };
}

// The calldata digest of ERC-8213: keccak256(data length as 32 bytes, then the data). Trezor Safe 5 and 7 show it under
// "View data and hash" (trezor-firmware core/src/apps/ethereum/helpers.py).
export const calldataDigest = (data) => keccak('0x' + word((data.length - 2) / 2) + strip(data));

// Six digits the person types back into the signing tool. It proves the verifier was used, nothing more.
export function confirmCode(hash) {
  const d = keccak_256(concat(utf8('countersign-code:'), hexToBytes(hash)));
  const n = ((d[0] << 24) | (d[1] << 16) | (d[2] << 8) | d[3]) >>> 0;
  return String(n % 1000000).padStart(6, '0');
}
export const group4 = (h) => strip(h).match(/.{1,4}/g).join(' ');

// ---------- transport: CS1:<id>:<index>:<count>:<chunk>, payload = base64url(deflate-raw(JSON)) ----------
const b64uToBytes = (s) => {
  s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '=';
  const bin = atob(s); const b = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
  return b;
};
export class Collector {
  constructor() { this.id = null; this.count = 0; this.parts = new Map(); }
  // returns {added, have, count, done}
  add(text) {
    const m = /^CS1:([0-9a-f]{8}):(\d+):(\d+):([A-Za-z0-9_-]+)$/.exec(text.trim());
    if (!m) return { added: false, have: this.parts.size, count: this.count, done: false, foreign: true };
    const [, id, i, n, chunk] = m; const idx = +i, cnt = +n;
    if (cnt < 1 || cnt > 2000 || idx < 1 || idx > cnt) return { added: false, have: this.parts.size, count: this.count, done: false, foreign: true };
    if (this.id !== id) { this.id = id; this.count = cnt; this.parts = new Map(); }
    const added = !this.parts.has(idx); this.parts.set(idx, chunk);
    return { added, have: this.parts.size, count: this.count, done: this.parts.size === this.count };
  }
  payload() {
    let s = ''; for (let i = 1; i <= this.count; i++) s += this.parts.get(i);
    const got = bytesToHex(sha256(utf8(s))).slice(2, 10);
    if (got !== this.id) throw new Error('transfer check failed: frames do not belong together');
    return s;
  }
}
export async function inflatePayload(b64u, inflateRaw) {
  const raw = await inflateRaw(b64uToBytes(b64u));
  const txt = new TextDecoder('utf-8', { fatal: true }).decode(raw);
  return validateBundle(JSON.parse(txt));
}
export async function browserInflateRaw(bytes) {
  const ds = new DecompressionStream('deflate-raw');
  const buf = await new Response(new Blob([bytes]).stream().pipeThrough(ds)).arrayBuffer();
  return new Uint8Array(buf);
}

// ---------- decoding ----------
export const CHAINS = {
  1: { name: 'Ethereum', coin: 'ETH', rpc: ['https://ethereum-rpc.publicnode.com', 'https://eth-mainnet.public.blastapi.io'] },
  8453: { name: 'Base', coin: 'ETH', rpc: ['https://mainnet.base.org', 'https://base-rpc.publicnode.com'] },
  56: { name: 'BNB Chain', coin: 'BNB', rpc: ['https://bsc-dataseed.binance.org', 'https://bsc-rpc.publicnode.com'] },
  196: { name: 'X Layer', coin: 'OKB', rpc: ['https://rpc.xlayer.tech', 'https://xlayerrpc.okx.com'] },
  42424242: { name: 'GenLayer chain', coin: 'GEN', rpc: ['https://rpc.chain.genlayer.com'] },
  42161: { name: 'Arbitrum One', coin: 'ETH', rpc: ['https://arb1.arbitrum.io/rpc', 'https://arbitrum-one-rpc.publicnode.com'] },
  10: { name: 'OP Mainnet', coin: 'ETH', rpc: ['https://mainnet.optimism.io', 'https://optimism-rpc.publicnode.com'] },
  137: { name: 'Polygon', coin: 'POL', rpc: ['https://polygon-bor-rpc.publicnode.com', 'https://polygon.drpc.org'] },
  100: { name: 'Gnosis', coin: 'xDAI', rpc: ['https://rpc.gnosischain.com', 'https://gnosis-rpc.publicnode.com'] },
  43114: { name: 'Avalanche C-Chain', coin: 'AVAX', rpc: ['https://api.avax.network/ext/bc/C/rpc', 'https://avalanche-c-chain-rpc.publicnode.com'] },
  59144: { name: 'Linea', coin: 'ETH', rpc: ['https://rpc.linea.build', 'https://linea-rpc.publicnode.com'] },
  534352: { name: 'Scroll', coin: 'ETH', rpc: ['https://rpc.scroll.io', 'https://scroll-rpc.publicnode.com'] },
  324: { name: 'zkSync Era', coin: 'ETH', rpc: ['https://mainnet.era.zksync.io', 'https://zksync.drpc.org'] },
  42220: { name: 'Celo', coin: 'CELO', rpc: ['https://forno.celo.org', 'https://celo-rpc.publicnode.com'] },
  5000: { name: 'Mantle', coin: 'MNT', rpc: ['https://rpc.mantle.xyz', 'https://mantle-rpc.publicnode.com'] },
  146: { name: 'Sonic', coin: 'S', rpc: ['https://rpc.soniclabs.com', 'https://sonic-rpc.publicnode.com'] },
  130: { name: 'Unichain', coin: 'ETH', rpc: ['https://mainnet.unichain.org', 'https://unichain-rpc.publicnode.com'] },
  480: { name: 'World Chain', coin: 'ETH', rpc: ['https://worldchain-mainnet.g.alchemy.com/public', 'https://worldchain.drpc.org'] },
  80094: { name: 'Berachain', coin: 'BERA', rpc: ['https://rpc.berachain.com', 'https://berachain-rpc.publicnode.com'] },
  57073: { name: 'Ink', coin: 'ETH', rpc: ['https://rpc-gel.inkonchain.com', 'https://ink-rpc.publicnode.com'] },
  143: { name: 'Monad', coin: 'MON', rpc: ['https://rpc.monad.xyz', 'https://monad.drpc.org'] },
  // Testnets carry the word in their name, so every heading and line that names the chain says it.
  11155111: { name: 'Ethereum Sepolia (testnet)', coin: 'Sepolia ETH', rpc: ['https://ethereum-sepolia-rpc.publicnode.com', 'https://sepolia.gateway.tenderly.co'] },
  84532: { name: 'Base Sepolia (testnet)', coin: 'Sepolia ETH', rpc: ['https://sepolia.base.org', 'https://base-sepolia-rpc.publicnode.com'] },
};
// Signatures this page knows without asking anyone. Selector collisions are possible in principle, so the
// source of every decode is shown next to it.
const BUILTIN = [
  'function transfer(address to, uint256 amount)',
  'function approve(address spender, uint256 amount)',
  'function transferFrom(address from, address to, uint256 amount)',
  'function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures)',
  'function approveHash(bytes32 hashToApprove)',
  // Safe deployment: the factory call, and the setup call it carries
  'function createProxyWithNonce(address _singleton, bytes initializer, uint256 saltNonce)',
  'function setup(address[] _owners, uint256 _threshold, address to, bytes data, address fallbackHandler, address paymentToken, uint256 payment, address paymentReceiver)',
  'function multiSend(bytes transactions)',
  'function addOwnerWithThreshold(address owner, uint256 _threshold)',
  'function removeOwner(address prevOwner, address owner, uint256 _threshold)',
  'function swapOwner(address prevOwner, address oldOwner, address newOwner)',
  'function changeThreshold(uint256 _threshold)',
  'function enableModule(address module)',
  'function disableModule(address prevModule, address module)',
  'function setGuard(address guard)',
  'function setFallbackHandler(address handler)',
  'function depositERC20(address _l1Token, address _l2Token, uint256 _amount, uint32 _minGasLimit, bytes _extraData)',
  'function depositERC20To(address _l1Token, address _l2Token, address _to, uint256 _amount, uint32 _minGasLimit, bytes _extraData)',
  'function upgradeTo(address newImplementation)',
  'function upgradeToAndCall(address newImplementation, bytes data)',
  'function transferOwnership(address newOwner)',
  // LayerZero OFT: move tokens to another chain
  'function send((uint32 dstEid, bytes32 to, uint256 amountLD, uint256 minAmountLD, bytes extraOptions, bytes composeMsg, bytes oftCmd) _sendParam, (uint256 nativeFee, uint256 lzTokenFee) _fee, address _refundAddress)',
].map((sig) => parseAbiItem(sig));
const selectorOf = (item) => keccak(utf8(`${item.name}(${item.inputs.map(canonType).join(',')})`)).slice(0, 10);
function canonType(inp) {
  if (inp.type.startsWith('tuple')) return `(${inp.components.map(canonType).join(',')})${inp.type.slice(5)}`;
  return inp.type;
}
const BUILTIN_BY_SEL = new Map(BUILTIN.map((it) => [selectorOf(it), it]));
export const EXEC_SELECTOR = '0x6a761202';
const MULTISEND_SELECTOR = '0x8d80ff0a';

// packed multiSend: operation(1) to(20) value(32) dataLength(32) data
export function parseMultiSend(hex) {
  const b = hexToBytes(hex); const out = []; let o = 0;
  while (o < b.length) {
    if (o + 85 > b.length) throw new Error('multiSend: truncated entry');
    const operation = b[o]; const to = getAddress(bytesToHex(b.slice(o + 1, o + 21)));
    const value = BigInt(bytesToHex(b.slice(o + 21, o + 53))).toString();
    const len = Number(BigInt(bytesToHex(b.slice(o + 53, o + 85))));
    if (o + 85 + len > b.length) throw new Error('multiSend: data runs past the end');
    out.push({ operation, to, value, data: bytesToHex(b.slice(o + 85, o + 85 + len)) }); o += 85 + len;
  }
  return out;
}

function flattenArgs(inputs, values, prefix = '') {
  const rows = [];
  inputs.forEach((inp, i) => {
    const name = prefix + (inp.name || `arg${i}`); const v = values[i];
    if (inp.type === 'tuple') rows.push(...flattenArgs(inp.components, inp.components.map((c, j) => (Array.isArray(v) ? v[j] : v[c.name])), name + '.'));
    else if (inp.type.endsWith(']')) rows.push({ name, type: inp.type, value: JSON.stringify(v, (_, x) => (typeof x === 'bigint' ? x.toString() : x)) });
    else rows.push({ name, type: inp.type, value: typeof v === 'bigint' ? v.toString() : String(v) });
  });
  return rows;
}

// sources: { abiFor(chainId, address) -> abi[]|null, signatureFor(selector) -> string|null }. Both optional (offline).
export async function decodeCall(chainId, to, data, sources = {}, depth = 0) {
  const node = { to: getAddress(to), data, selector: null, name: null, args: [], source: 'none', children: [], notes: [] };
  if (strip(data).length === 0) { node.name = '(no data: plain transfer of the native coin)'; node.source = 'n/a'; return node; }
  if (strip(data).length < 8) { node.notes.push('data shorter than a function selector'); return node; }
  node.selector = data.slice(0, 10).toLowerCase();
  let item = null;
  if (BUILTIN_BY_SEL.has(node.selector)) { item = BUILTIN_BY_SEL.get(node.selector); node.source = 'built in'; }
  if (!item && sources.abiFor) {
    try {
      const abi = await sources.abiFor(chainId, node.to);
      const hit = abi && abi.find((it) => it.type === 'function' && selectorOf(it) === node.selector);
      if (hit) { item = hit; node.source = `verified source of this contract (${abi.from || 'Sourcify'})`; }
    } catch (e) { node.notes.push('ABI lookup failed: ' + e.message); }
  }
  if (!item && sources.signatureFor) {
    try {
      const sig = await sources.signatureFor(node.selector);
      if (sig) { item = parseAbiItem('function ' + sig); node.source = 'public signature database (a guess by selector, argument names unknown)'; }
    } catch (e) { node.notes.push('signature lookup failed: ' + e.message); }
  }
  if (!item) { node.notes.push('unknown function: showing raw data only'); return node; }
  try {
    const { args } = decodeFunctionData({ abi: [item], data });
    node.name = item.name; node.args = flattenArgs(item.inputs, args || []);
  } catch (e) { node.notes.push('could not decode with that signature: ' + e.message); node.source = 'none'; return node; }
  if (depth > 6) return node;
  const arg = (n) => node.args.find((a) => a.name === n)?.value;
  if (node.selector === EXEC_SELECTOR && node.source === 'built in') {
    node.inner = { to: getAddress(arg('to')), value: arg('value'), data: arg('data'), operation: Number(arg('operation')), safeTxGas: arg('safeTxGas'),
      baseGas: arg('baseGas'), gasPrice: arg('gasPrice'), gasToken: getAddress(arg('gasToken')), refundReceiver: getAddress(arg('refundReceiver')) };
    node.signatures = arg('signatures');
    node.children.push(await decodeCall(chainId, node.inner.to, node.inner.data, sources, depth + 1));
  } else if (node.name === 'createProxyWithNonce' && node.source === 'built in') {
    // The new Safe is set up by running this data on it, with the code at _singleton.
    if (strip(arg('initializer')).length) node.children.push(await decodeCall(chainId, getAddress(arg('_singleton')), arg('initializer'), sources, depth + 1));
  } else if (node.selector === MULTISEND_SELECTOR && node.source === 'built in') {
    const calls = parseMultiSend(arg('transactions'));
    for (const c of calls) {
      const child = await decodeCall(chainId, c.to, c.data, sources, depth + 1);
      child.value = c.value; child.operation = c.operation; node.children.push(child);
    }
  }
  return node;
}

// Signers of a Safe transaction, recovered from the packed signatures once the hash is known.
export async function recoverSafeSigners(safeTxHash, signatures) {
  const b = hexToBytes(signatures); const out = [];
  for (let o = 0; o + 65 <= b.length && out.length < 20; o += 65) {
    const r = bytesToHex(b.slice(o, o + 32)), s = bytesToHex(b.slice(o + 32, o + 64)); const v = b[o + 64];
    if (v === 27 || v === 28) out.push({ kind: 'signature', owner: await recoverAddress({ hash: safeTxHash, signature: { r, s, yParity: v - 27 } }) });
    else if (v === 31 || v === 32) {
      const h = keccak(concat(utf8('\x19Ethereum Signed Message:\n32'), hexToBytes(safeTxHash)));
      out.push({ kind: 'signature (eth_sign)', owner: await recoverAddress({ hash: h, signature: { r, s, yParity: v - 31 } }) });
    } else if (v === 1) out.push({ kind: 'approved on chain', owner: getAddress('0x' + strip(r).slice(24)) });
    else if (v === 0) { out.push({ kind: 'contract signature', owner: getAddress('0x' + strip(r).slice(24)) }); break; }
    else out.push({ kind: 'unknown type ' + v, owner: null });
  }
  return out;
}

// every address a reader should look at: targets and address-typed arguments, in order of appearance
export function collectAddresses(node, acc = []) {
  const push = (role, a) => { if (!acc.some((x) => x.address === a && x.role === role)) acc.push({ role, address: a }); };
  push('target', node.to);
  for (const a of node.args) if (a.type === 'address') push(`${node.name}.${a.name}`, getAddress(a.value));
  node.children.forEach((c) => collectAddresses(c, acc));
  return acc;
}

// ---------- online sources (the phone's own, never the staging machine's) ----------
export const BLOCKSCOUT = { 1: 'eth.blockscout.com', 8453: 'base.blockscout.com', 10: 'optimism.blockscout.com', 42161: 'arbitrum.blockscout.com' };
// How long one lookup may take. A request that never answers must not hold the page.
export const LOOKUP_MS = 8000;
// An older browser has no such signal: there the request simply has no limit, as before.
export const limit = () => (AbortSignal.timeout ? AbortSignal.timeout(LOOKUP_MS) : undefined);
const hurry = (e) => (e && e.name === 'TimeoutError' ? `no answer in ${LOOKUP_MS / 1000} seconds` : 'could not be reached');
// One set of sources serves one transaction. A source that fails, refuses or does not cover the chain is not
// asked again for the rest of that transaction, so a batch of many contracts cannot repeat the same dead request.
export function onlineSources(fetchFn, cache = new Map()) {
  const off = new Map(); // source name -> why it is no longer asked
  const miss = new Map(); // "nothing there" answers, kept only while this page is open: a contract may be verified later
  // The answer as JSON, null for "not there", undefined when the source is switched off. Throws when it fails.
  const ask = async (name, chainId, url) => {
    if (off.has(name) || off.has(name + ':' + chainId)) return undefined;
    let r; try { r = await fetchFn(url, { signal: limit() }); }
    catch (e) { off.set(name, hurry(e)); throw new Error(`${name} ${off.get(name)}`); }
    if (r.status === 404) return null;
    if (r.status === 400) { // Sourcify answers this for a chain it does not cover: an ordinary answer, asked once
      let j = null; try { j = await r.json(); } catch { /* no body */ }
      if (j?.customCode === 'unsupported_chain') off.set(name + ':' + chainId, 'does not cover this chain');
      return null;
    }
    if (r.status === 429) { off.set(name, 'is refusing more requests for now'); throw new Error(`${name} ${off.get(name)}`); }
    if (!r.ok) throw new Error(`${name} HTTP ${r.status}`);
    return r.json();
  };
  return {
    // Sources that stopped answering during this transaction, for one line on the page. A chain a source does
    // not cover is not listed: that is an ordinary answer.
    stopped: () => [...off].filter(([k]) => !k.includes(':')).map(([name, why]) => ({ name, why })),
    // Verified ABI of the contract, and of its implementation when it is a proxy. Sourcify first, then Blockscout.
    async abiFor(chainId, address) {
      const key = `abi:${chainId}:${address.toLowerCase()}`;
      const kept = cache.has(key) ? cache.get(key) : null;
      if (kept && Array.isArray(kept.abi)) return Object.assign(kept.abi, { from: kept.from });
      if (miss.has(key)) return null;
      const errors = []; let out = null; let asked = 0;
      try {
        const base = 'https://sourcify.dev/server/v2/contract/';
        const j = await ask('Sourcify', chainId, `${base}${chainId}/${address}?fields=abi,proxyResolution`);
        if (j !== undefined) asked++;
        let abi = Array.isArray(j?.abi) ? j.abi : [];
        const impl = j?.proxyResolution?.isProxy && j.proxyResolution.implementations?.[0]?.address;
        if (impl) { const k = await ask('Sourcify', chainId, `${base}${chainId}/${impl}?fields=abi`); if (Array.isArray(k?.abi)) abi = abi.concat(k.abi); }
        if (abi.length) { out = abi; out.from = 'Sourcify'; }
      } catch (e) { errors.push(e.message); }
      const host = BLOCKSCOUT[chainId];
      if (!out && host) try {
        const j = await ask('Blockscout', chainId, `https://${host}/api/v2/smart-contracts/${address}`);
        if (j !== undefined) asked++;
        let abi = Array.isArray(j?.abi) ? j.abi : [];
        for (const im of (j?.implementations || []).slice(0, 2)) {
          const a = im.address_hash || im.address; if (!a) continue;
          const k = await ask('Blockscout', chainId, `https://${host}/api/v2/smart-contracts/${a}`); if (Array.isArray(k?.abi)) abi = abi.concat(k.abi);
        }
        if (abi.length) { out = abi; out.from = 'Blockscout'; }
      } catch (e) { errors.push(e.message); }
      if (!out && errors.length) throw new Error(errors.join('; '));
      // Only a real answer is remembered: "not verified" from every source that was asked, or a found ABI.
      if (out) cache.set(key, { abi: out, from: out.from }); else if (asked) miss.set(key, null);
      return out;
    },
    async signatureFor(selector) {
      const key = 'sig:' + selector;
      const kept = cache.has(key) ? cache.get(key) : null; if (typeof kept === 'string') return kept;
      if (miss.has(key)) return null;
      const j = await ask('OpenChain', 0, 'https://api.openchain.xyz/signature-database/v1/lookup?function=' + selector);
      if (j === undefined) return null;
      if (j === null) { miss.set(key, null); return null; }
      const list = j?.result?.function?.[selector] || [];
      const pick = list.find((x) => !x.filtered) || null; const out = pick ? pick.name : null;
      if (out) cache.set(key, out); else miss.set(key, null);
      return out;
    },
  };
}
// ---------- tokens ----------
// For the standard token calls the page asks the token contract itself for its symbol, name and decimals.
// These are the contract's own words: anyone can deploy a contract that calls itself USDT. They make the amount
// readable; they never identify the token. The text is cut to plain characters and a short length.
const TOKEN_SELS = new Set(['0xa9059cbb', '0x095ea7b3', '0x23b872dd']); // transfer, approve, transferFrom
export const isTokenCall = (node) => node.name !== null && TOKEN_SELS.has(node.selector);
export const cleanText = (s) => String(s ?? '').replace(/[^\x21-\x7e ]/g, '').trim().slice(0, 40) || null;
const clean = (bytes) => cleanText(new TextDecoder().decode(bytes));
// Tokens this page knows by address. Part of the page, so covered by the page hash and usable offline.
// [symbol, name, decimals]. The tests check every entry against the chain.
export const KNOWN_TOKENS = {
  1: { '0xdAC17F958D2ee523a2206206994597C13D831ec7': ['USDT', 'Tether USD', 6], '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48': ['USDC', 'USD Coin', 6],
    '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2': ['WETH', 'Wrapped Ether', 18], '0x4242424228C275C5b44E24C53f081E9246025a2f': ['GEN', 'GenLayer', 18] },
  8453: { '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913': ['USDC', 'USD Coin', 6], '0x4200000000000000000000000000000000000006': ['WETH', 'Wrapped Ether', 18],
    '0xDcDd3A0425770Fea7f4D90FD8810e08FDe6b2CA9': ['GEN', 'GenLayer', 18] },
  56: { '0x55d398326f99059fF775485246999027B3197955': ['USDT', 'Tether USD', 18], '0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d': ['USDC', 'USD Coin', 18],
    '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c': ['WBNB', 'Wrapped BNB', 18], '0x4968bc2ff0332215Cc7e476547226891ea9Fa7B3': ['GEN', 'GenLayer', 18] },
  196: { '0xAA88273B0BF2Aefa6d93CDe00296556EF5ff0888': ['GEN', 'GenLayer', 18] },
  42161: { '0xaf88d065e77c8cC2239327C5EDb3A432268e5831': ['USDC', 'USD Coin', 6], '0x82aF49447D8a07e3bd95BD0d56f35241523fBab1': ['WETH', 'Wrapped Ether', 18] },
  10: { '0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85': ['USDC', 'USD Coin', 6], '0x4200000000000000000000000000000000000006': ['WETH', 'Wrapped Ether', 18] },
};
export const knownToken = (chainId, address) => { const t = KNOWN_TOKENS[chainId]?.[getAddress(address)]; return t ? { symbol: t[0], name: t[1], decimals: t[2] } : null; };
// CoinGecko's public token list per chain (https://tokens.coingecko.com/<slug>/all.json), fetched by the phone.
export const TOKEN_LISTS = { 1: 'ethereum', 8453: 'base', 56: 'binance-smart-chain', 196: 'x-layer', 42161: 'arbitrum-one', 10: 'optimistic-ethereum' };
// Where a token stands. list: the tokens array of the chain's list, or null when none was read. symbol: what the contract calls itself, if read.
// state: builtin | listed | elsewhere (same symbol is known or listed at other addresses, not this one) | unlisted | unchecked
export function tokenStanding(chainId, address, symbol, list) {
  const addr = getAddress(address); const sym = (symbol || '').toLowerCase();
  const own = knownToken(chainId, addr); if (own) return { state: 'builtin', ...own };
  const others = sym ? Object.entries(KNOWN_TOKENS[chainId] || {}).filter(([, t]) => t[0].toLowerCase() === sym).map(([a]) => a) : [];
  if (others.length) return { state: 'elsewhere', by: 'this page', others };
  if (!Array.isArray(list)) return { state: 'unchecked' };
  const ok = (t) => t && typeof t.address === 'string' && ADDR.test(t.address);
  const hit = list.find((t) => ok(t) && t.address.toLowerCase() === addr.toLowerCase());
  if (hit) return { state: 'listed', symbol: cleanText(hit.symbol), name: cleanText(hit.name) };
  const same = sym ? list.filter((t) => ok(t) && String(t.symbol).toLowerCase() === sym).map((t) => getAddress(t.address)) : [];
  return same.length ? { state: 'elsewhere', by: "CoinGecko's token list", others: same } : { state: 'unlisted' };
}
export function decodeAbiText(hex) { // an ABI string, or the bytes32 some older tokens return
  try {
    const h = strip(hex); if (!h || h.length % 64) return null;
    if (h.length === 64) return clean(hexToBytes(h));
    const off = Number(BigInt('0x' + h.slice(0, 64))) * 2; const len = Number(BigInt('0x' + h.slice(off, off + 64)));
    if (!(len <= 256) || off + 64 + len * 2 > h.length) return null;
    return clean(hexToBytes(h.slice(off + 64, off + 64 + len * 2)));
  } catch { return null; }
}
export async function tokenInfo(fetchFn, chainId, address) {
  const read = async (sel) => { try { return (await ethCall(fetchFn, chainId, address, sel)).result; } catch { return null; } };
  const [d, s, n] = await Promise.all([read('0x313ce567'), read('0x95d89b41'), read('0x06fdde03')]); // decimals(), symbol(), name()
  if (!d || strip(d).length !== 64 || BigInt(d) > 36n) return null;
  const symbol = s && decodeAbiText(s); if (!symbol) return null;
  return { decimals: Number(BigInt(d)), symbol, name: (n && decodeAbiText(n)) || null };
}
export async function ethCall(fetchFn, chainId, to, data) {
  const urls = CHAINS[chainId]?.rpc || []; const results = [];
  for (const url of urls) {
    try {
      const r = await fetchFn(url, { method: 'POST', headers: { 'content-type': 'application/json' }, signal: limit(),
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [{ to, data }, 'latest'] }) });
      const j = await r.json(); if (j.result) results.push(j.result);
    } catch { /* next node */ }
  }
  if (!results.length) throw new Error('no node answered');
  if (results.some((x) => x !== results[0])) throw new Error('nodes disagree');
  return { result: results[0], nodes: results.length };
}
