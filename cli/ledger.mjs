// Talks to a Ledger's Ethereum app directly over USB, so the device can be given Ledger's own signed
// description of a token before it is asked to sign. With that description the device shows the
// token, the amount and the recipient itself. cast cannot do this: it sends only the transaction.
//
// Message formats: https://github.com/LedgerHQ/app-ethereum/blob/master/doc/apdu.md
// Nothing here is trusted by the device: a token description is checked on the device against
// Ledger's key, and the signature that comes back is checked by the caller against the staged fields.
import { readFileSync, writeFileSync, statSync } from 'node:fs';

const LEDGER_VENDOR = 0x2c97;
const CHANNEL = 0x0101, TAG_APDU = 0x05, PACKET = 64;
const TOKEN_CALLS = ['a9059cbb', '095ea7b3']; // transfer, approve: the calls the app's token handler reads
export const TOKEN_LIST_URL = (chainId) => `https://cdn.live.ledger.com/cryptoassets/evm/${chainId}/erc20-signatures.json`;

const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (h) => Buffer.from(h.replace(/^0x/, ''), 'hex');

// ---------- pure encoding (covered by the tests) ----------
export function pathBytes(path) {
  const parts = String(path).replace(/^m\//, '').split('/');
  if (!parts.length || parts.length > 10 || parts.some((p) => !/^\d+'?$/.test(p))) throw new Error('not a derivation path: ' + path);
  const out = Buffer.alloc(1 + 4 * parts.length); out[0] = parts.length;
  parts.forEach((p, i) => { const n = Number(p.replace("'", '')); if (n >= 0x80000000) throw new Error('path index too large'); out.writeUInt32BE(p.endsWith("'") ? (n | 0x80000000) >>> 0 : n, 1 + 4 * i); });
  return out;
}
export function apdu(ins, p1, p2, data = Buffer.alloc(0)) {
  if (data.length > 255) throw new Error('message too long for one command');
  return Buffer.concat([Buffer.from([0xe0, ins, p1, p2, data.length]), data]);
}
// The transaction goes in pieces of at most 150 bytes, the first one carrying the path (as Ledger's own library does).
// A legacy transaction ends in chain id, 0, 0 (EIP-155). Like Ledger's library, the piece that reaches those three goes
// on to the end, so no piece stops just before them and leaves the device to take the transaction as complete.
export function signApdus(path, rawUnsigned) {
  const tx = unhex(rawUnsigned); const pb = pathBytes(path); const out = []; let at = 0;
  if (tx[0] !== 0x02 && tx[0] < 0xc0) throw new Error('only EIP-1559 and legacy transactions are handled');
  const tail = tx[0] >= 0xc0 ? rlpItems(tx)[6].start : tx.length;
  while (at < tx.length) {
    const room = at === 0 ? 150 - pb.length : 150; const piece = tx.subarray(at, at + room >= tail ? tx.length : at + room);
    out.push(apdu(0x04, at === 0 ? 0x00 : 0x80, 0x00, at === 0 ? Buffer.concat([pb, piece]) : piece)); at += piece.length;
  }
  return out;
}
// USB framing: 64-byte packets, each with channel, tag and sequence number; the first also has the total length.
export function frame(message) {
  const body = Buffer.concat([Buffer.from([message.length >> 8, message.length & 0xff]), message]); const out = [];
  for (let seq = 0, at = 0; at < body.length; seq++, at += PACKET - 5) {
    const p = Buffer.alloc(PACKET); p.writeUInt16BE(CHANNEL, 0); p[2] = TAG_APDU; p.writeUInt16BE(seq, 3); body.copy(p, 5, at, at + PACKET - 5); out.push(p);
  }
  return out;
}
export function unframe(packets) {
  let total = null; const parts = [];
  packets.forEach((p, seq) => {
    p = Buffer.from(p);
    if (p.readUInt16BE(0) !== CHANNEL || p[2] !== TAG_APDU || p.readUInt16BE(3) !== seq) throw new Error('unexpected packet from the device: ' + p.subarray(0, 12).toString('hex'));
    if (seq === 0) { total = p.readUInt16BE(5); parts.push(p.subarray(7)); } else parts.push(p.subarray(5));
  });
  const all = Buffer.concat(parts); return total === null || all.length < total ? null : all.subarray(0, total);
}
// Ledger's list: base64 of entries, each a 4-byte length followed by
// ticker length, ticker, 20-byte address, 4-byte decimals, 4-byte chain id, signature.
// The entry is sent to the device unchanged.
export function findToken(listBase64, chainId, address) {
  const buf = Buffer.from(listBase64, 'base64'); const want = unhex(address);
  for (let i = 0; i + 4 <= buf.length;) {
    const len = buf.readUInt32BE(i); const item = buf.subarray(i + 4, i + 4 + len); i += 4 + len;
    const t = item[0]; if (item.length < 1 + t + 28) continue;
    if (item.subarray(1 + t, 21 + t).equals(want) && item.readUInt32BE(25 + t) === Number(chainId))
      return { ticker: item.subarray(1, 1 + t).toString('ascii'), decimals: item.readUInt32BE(21 + t), data: Buffer.from(item), signature: Buffer.from(item.subarray(29 + t)) };
  }
  return null;
}
export const isTokenCall = (to, data) => to !== null && TOKEN_CALLS.includes(String(data).slice(2, 10).toLowerCase()) && String(data).length === 138;

// The top-level items of an RLP list: where each starts and ends (header included).
export function rlpItems(buf) {
  const head = (at) => { const b = buf[at]; if (b === undefined) throw new Error('the transaction is malformed');
    if (b < 0x80) return [0, 1]; if (b < 0xb8) return [1, b - 0x80]; if (b < 0xc0) { const k = b - 0xb7; return [1 + k, Number(BigInt('0x' + hex(buf.subarray(at + 1, at + 1 + k))))]; }
    if (b < 0xf8) return [1, b - 0xc0]; const k = b - 0xf7; return [1 + k, Number(BigInt('0x' + hex(buf.subarray(at + 1, at + 1 + k))))]; };
  if (buf[0] < 0xc0) throw new Error('not a list');
  const [h, len] = head(0); if (h + len !== buf.length) throw new Error('the transaction is malformed');
  const out = []; for (let at = h; at < buf.length;) { const [ih, il] = head(at); out.push({ start: at, end: at + ih + il, body: buf.subarray(at + ih, at + ih + il) }); at += ih + il; }
  if (out.length && out[out.length - 1].end !== buf.length) throw new Error('the transaction is malformed');
  return out;
}
const rlpInt = (b) => { let x = Buffer.from(b); while (x.length && x[0] === 0) x = x.subarray(1); return x.length === 1 && x[0] < 0x80 ? x : x.length === 0 ? Buffer.from([0x80]) : Buffer.concat([Buffer.from([0x80 + x.length]), x]); };
const rlpList = (body) => { let n = body.length.toString(16); if (n.length % 2) n = '0' + n; const nb = unhex(n); return Buffer.concat([body.length < 56 ? Buffer.from([0xc0 + body.length]) : Buffer.concat([Buffer.from([0xf7 + nb.length]), nb]), body]); };
// A legacy (EIP-155) transaction: rlp([six fields, chainId, 0, 0]) becomes rlp([six fields, v, r, s]) with
// v = chainId * 2 + 35 + parity. The app answers v in one byte, worked out from at most the first four bytes of the
// chain id, so the parity is read back the same way and v is then computed in full here.
export function withLegacySignature(rawUnsigned, vByte, r, s) {
  const tx = unhex(rawUnsigned); const items = rlpItems(tx);
  if (items.length !== 9 || items[7].body.length || items[8].body.length || !items[6].body.length) throw new Error('not an unsigned EIP-155 transaction');
  const id = items[6].body; const chainId = BigInt('0x' + hex(id)); const top = BigInt('0x' + hex(id.subarray(0, 4)));
  const parity = (vByte - Number((top * 2n + 35n) % 256n) + 256) % 256;
  if (parity !== 0 && parity !== 1) throw new Error('unexpected signature value from the device: ' + vByte);
  const v = chainId * 2n + 35n + BigInt(parity); let vh = v.toString(16); if (vh.length % 2) vh = '0' + vh;
  return '0x' + hex(rlpList(Buffer.concat([tx.subarray(items[0].start, items[5].end), rlpInt(unhex(vh)), rlpInt(r), rlpInt(s)])));
}
// Appends the signature to the unsigned transaction: 0x02 || rlp([nine fields]) becomes 0x02 || rlp([nine fields, parity, r, s]).
export function withSignature(rawUnsigned, v, r, s) {
  if (unhex(rawUnsigned)[0] >= 0xc0) return withLegacySignature(rawUnsigned, v, r, s);
  const tx = unhex(rawUnsigned); if (tx[0] !== 0x02) throw new Error('only EIP-1559 transactions are handled');
  const head = tx[1]; if (head < 0xc0) throw new Error('not a list');
  const lenOfLen = head > 0xf7 ? head - 0xf7 : 0; const start = 2 + lenOfLen;
  const declared = lenOfLen ? Number(BigInt('0x' + hex(tx.subarray(2, start)))) : head - 0xc0;
  if (start + declared !== tx.length) throw new Error('the unsigned transaction is malformed');
  const int = (b) => { let x = Buffer.from(b); while (x.length && x[0] === 0) x = x.subarray(1); return x.length === 1 && x[0] < 0x80 ? x : x.length === 0 ? Buffer.from([0x80]) : Buffer.concat([Buffer.from([0x80 + x.length]), x]); };
  if (v !== 0 && v !== 1) throw new Error('unexpected signature parity from the device: ' + v);
  const body = Buffer.concat([tx.subarray(start), int([v]), int(r), int(s)]);
  let n = body.length.toString(16); if (n.length % 2) n = '0' + n; const nb = unhex(n);
  const listHead = body.length < 56 ? Buffer.from([0xc0 + body.length]) : Buffer.concat([Buffer.from([0xf7 + nb.length]), nb]);
  return '0x02' + hex(listHead) + hex(body);
}

const STATUS = {
  0x6985: 'rejected on the device',
  0x5515: 'the device is locked: unlock it and open the Ethereum app',
  0x6a80: 'the device refused the data. If this is a contract call, blind signing may be switched off in the Ethereum app settings',
  0x6d00: 'the Ethereum app is not open on the device', 0x6d02: 'the Ethereum app is not open on the device', 0x6e00: 'the Ethereum app is not open on the device', 0x6511: 'the Ethereum app is not open on the device',
  0x6a82: 'the device does not have what was asked for', 0x6b00: 'the device refused the request',
};
export const statusText = (sw) => STATUS[sw] || 'the device answered 0x' + sw.toString(16).padStart(4, '0');

// ---------- the list of token descriptions, kept for a day ----------
export async function tokenDescription(chainId, address, cacheFile) {
  let text = null;
  try { if (Date.now() - statSync(cacheFile).mtimeMs < 864e5) text = readFileSync(cacheFile, 'utf8'); } catch { /* no saved copy */ }
  if (text === null) {
    try {
      const r = await fetch(TOKEN_LIST_URL(chainId), { signal: AbortSignal.timeout(20000) });
      if (r.status === 404 || r.status === 403) return { state: 'no-list' };
      if (!r.ok) throw new Error('HTTP ' + r.status);
      text = await r.text(); try { writeFileSync(cacheFile, text); } catch { /* works without the saved copy */ }
    } catch (e) {
      try { text = readFileSync(cacheFile, 'utf8'); } catch { return { state: 'unreachable', why: e.message }; }
    }
  }
  let list; try { list = JSON.parse(text); } catch { return { state: 'unreachable', why: 'the list is not readable' }; }
  if (typeof list !== 'string') return { state: 'unreachable', why: 'the list is not in the expected form' };
  const t = findToken(list, chainId, address); return t ? { state: 'found', ...t } : { state: 'not-listed' };
}

// ---------- the device ----------
async function hid() { try { const m = await import('node-hid'); return m.default || m; } catch { return null; } }
export const available = async () => (await hid()) !== null;

export class Device {
  constructor(dev, info) { this.dev = dev; this.info = info; }
  async exchange(message) {
    for (const p of frame(message)) await this.dev.write(Buffer.concat([Buffer.from([0]), p]));
    const got = [];
    for (;;) {
      const p = await this.dev.read(); if (!p || !p.length) throw new Error('the device went away');
      if (!got.length && (p.length < 5 || Buffer.from(p).readUInt16BE(3) !== 0)) continue; // the tail of an answer nobody read: skip to the start of ours
      got.push(p); const all = unframe(got);
      if (all) { if (all.length < 2) throw new Error('short answer from the device'); const sw = all.readUInt16BE(all.length - 2); return { sw, data: all.subarray(0, all.length - 2) }; }
    }
  }
  async ask(message) { const r = await this.exchange(message); if (r.sw !== 0x9000) { const e = new Error(statusText(r.sw)); e.sw = r.sw; throw e; } return r.data; }
  async config() { const d = await this.ask(apdu(0x06, 0, 0)); return { flags: d[0], version: `${d[1]}.${d[2]}.${d[3]}`, blindSigning: !!(d[0] & 1) }; }
  async address(path) { const d = await this.ask(apdu(0x02, 0, 0, pathBytes(path))); const k = d[0]; return '0x' + d.subarray(2 + k, 2 + k + d[1 + k]).toString('ascii'); }
  async close() { try { await this.dev.close(); } catch { /* already gone */ } }
}

// Every connected Ledger with the Ethereum app answering. A device another program holds (Ledger Live) cannot be opened.
export async function devices() {
  const H = await hid(); if (!H) throw new Error('the USB library (node-hid) is not installed');
  const all = (await H.devicesAsync()).filter((d) => d.vendorId === LEDGER_VENDOR);
  const usable = all.filter((d) => d.usagePage === 0xffa0); const list = usable.length ? usable : all.filter((d) => d.interface === 0);
  const out = [];
  for (const info of list) {
    try { out.push(new Device(await H.HIDAsync.open(info.path), info)); } catch (e) { out.push({ info, error: 'cannot be opened (is Ledger Live or another wallet program using it?)' }); }
  }
  return out;
}
// The device whose address at this path is the expected sender. Others are closed.
export async function deviceFor(from, path) {
  const all = await devices(); if (!all.length) throw new Error('no Ledger is connected');
  const notes = []; let found = null;
  for (const d of all) {
    const name = d.info.product || 'Ledger';
    if (d.error) { notes.push(`${name}: ${d.error}`); continue; }
    try {
      const a = await d.address(path);
      if (!found && a.toLowerCase() === from.toLowerCase()) { found = d; continue; }
      notes.push(`${name}: has ${a} at ${path}`);
    } catch (e) { notes.push(`${name}: ${e.message}`); }
    await d.close();
  }
  if (!found) throw new Error(`no connected Ledger has ${from} at ${path}\n   ` + notes.join('\n   '));
  return found;
}
// Gives the device the token description when there is one, then the transaction. Returns the signed transaction.
export async function signTransaction(d, path, rawUnsigned, description) {
  let described = false;
  if (description) {
    try { await d.ask(apdu(0x0a, 0x00, 0x00, description.data)); described = true; } catch (e) { if (e.sw === 0x6985 || e.sw === 0x5515) throw e; /* the device did not take it: it signs without */ }
  }
  let last;
  for (const m of signApdus(path, rawUnsigned)) last = await d.ask(m);
  if (!last || last.length < 65) throw new Error('the device returned no signature');
  return { signed: withSignature(rawUnsigned, last[0], last.subarray(1, 33), last.subarray(33, 65)), described };
}
