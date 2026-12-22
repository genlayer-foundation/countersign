// Tests for the verifier core, against real transactions.
// 1. Plain transactions already on chain: the signing hash this code computes must recover the real sender
//    from the real signature. That is an end-to-end check that needs no trusted expected value.
// 2. Safe executions already on chain: the Safe transaction hash computed from the calldata and the Safe's
//    nonce must equal the hash the Safe emitted, and the recovered signers must be the owners that signed.
// 3. Optional local Safe request payloads (COUNTERSIGN_LOCAL_VECTORS=dir with *-payload.json files).
// Needs `cast` (Foundry) for RPC reads only. The reads go to public nodes, which now and then give a wrong answer
// (a lagging one says "tx not found") or none. Every read tries each of the chain's nodes, twice, before it gives up,
// and a read that no node answered is reported as such at the end, so it is not mistaken for a fault in the code.
import { execFileSync } from 'node:child_process';
import { deflateRawSync, inflateRawSync } from 'node:zlib';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { recoverAddress, getAddress } from 'viem';
import * as C from '../web/src/core.js';

// csign sign without a terminal opens its QR in a window; in the tests nothing is opened unless a test says so.
process.env.COUNTERSIGN_OPENER ??= '';
let pass = 0, fail = 0;
const ok = (cond, msg) => { if (cond) { pass++; console.log('  ok   ' + msg); } else { fail++; console.log('  FAIL ' + msg); } };
const cast = (...a) => execFileSync('cast', a, { encoding: 'utf8', timeout: 30000, stdio: ['ignore', 'pipe', 'pipe'] }).trim();
const NODES = Object.fromEntries(Object.entries(C.CHAINS).map(([id, c]) => [id, c.rpc]));
const pause = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
let unread = 0;
// A read from a chain: `cast` with the chain's nodes tried in turn. The same nodes are asked a second time after a
// short wait before the read counts as unanswered.
function read(chainId, ...a) {
  const said = [];
  for (let round = 0; round < 2; round++) {
    if (round) pause(2000);
    for (const url of NODES[chainId]) {
      try { return cast(...a, '--rpc-url', url); } catch (e) { said.push(`${new URL(url).host}: ${String(e.stderr || e.message).trim().split('\n').pop()}`); }
    }
  }
  unread++; throw new Error(`no node answered (${[...new Set(said)].join('; ')})`);
}
// The same patience for a read made by the verifier's own code, which gives nothing when its nodes fail.
async function patient(fn) { let v; for (let i = 0; i < 3; i++) { if (i) await new Promise((r) => setTimeout(r, 2000)); try { v = await fn(); } catch { v = null; } if (v) return v; } return v; }
const dec = (h) => BigInt(h).toString();

const PLAIN = [
  [1, '0x10c76174f73cb1266822dcf26a84c1e3ce3cf2660ddd6ceba8060893dfa63287', 'ERC-20 approve'],
  [1, '0x7c4f62bdb82578b8d6ede21cb95ec0f60ff21341e75e60860d87e37a6ad3b2a4', 'ERC-20 transfer'],
  [1, '0x8622428fefc3bc69d407a50f2dc7b13e78028b2da82afec42821615ae34d8b96', 'plain ETH transfer'],
  [8453, '0xa748c532e2a214cda30f97a91ba44e4a1558da2664638253df2a2b72361c774c', 'ERC-20 transfer on Base'],
];
const CREATE = [
  [1, '0x222934d8e066ebae5bceb421353a283104c92fd4901e725e575fac7c2efe58fc', 'contract creation'],
  [1, '0xf21326a1d1e87922eb15af5716e1d9aade8bdfeb6a8eb4e7b17f443afed55a23', 'contract creation at nonce 0'],
];
const SAFE_EXEC = [ // chain, transaction, Safe nonce, Safe transaction hash, calls in the batch, signatures
  [1, '0x89295a2540eb7b4d24c087315e23194f4e4f8f235a368417df93215785607d49', 192, '0x39434e31f8b8b75a02c63d9cc5359799038bf9095d005675d92d0a527e457c9f', 4, 2],
  [1, '0x94a821640b5e5b9634ebcb384575bb1df6813072316935287744ca85763871e0', 21, '0x8872ffe13234edb996b9dd907f26885c3add7f457dfc463a7611aca2e57c13f6', 3, 2],
];

function bundleFromChain(chainId, hash) {
  const t = JSON.parse(read(chainId, 'tx', hash, '--json'));
  if (t.type !== '0x2') throw new Error('not an EIP-1559 transaction');
  if (t.accessList && t.accessList.length) throw new Error('has an access list');
  const b = C.validateBundle({ v: 1, kind: 'tx', chainId, from: getAddress(t.from), to: t.to ? getAddress(t.to) : null, value: dec(t.value), data: t.input,
    nonce: dec(t.nonce), gasLimit: dec(t.gas), maxFeePerGas: dec(t.maxFeePerGas), maxPriorityFeePerGas: dec(t.maxPriorityFeePerGas) });
  return { b, sig: { r: t.r, s: t.s, yParity: Number(BigInt(t.yParity ?? t.v)) } };
}

console.log('plain transactions: signing hash must recover the real sender');
for (const [chainId, hash, label] of PLAIN) {
  try {
    const { b, sig } = bundleFromChain(chainId, hash);
    const h = C.txSigningHash(b);
    const who = await recoverAddress({ hash: h, signature: sig });
    ok(who === b.from, `${label}: ${h.slice(0, 18)}… recovers ${who.slice(0, 10)}…`);
    const node = await C.decodeCall(chainId, b.to, b.data);
    ok(node.name !== null, `${label}: decodes offline as ${node.name}`);
  } catch (e) { ok(false, `${label}: ${e.message}`); }
}

console.log('contract creations: signing hash recovers the sender, and the derived address is where the contract landed');
for (const [chainId, hash, label] of CREATE) {
  try {
    const { b, sig } = bundleFromChain(chainId, hash);
    ok(b.to === null && (await recoverAddress({ hash: C.txSigningHash(b), signature: sig })) === b.from, `${label}: signing hash recovers the sender`);
    const landed = getAddress(read(chainId, 'receipt', hash, 'contractAddress'));
    ok(C.createdAddress(b.from, b.nonce) === landed, `${label}: derived address ${landed.slice(0, 10)}… equals the receipt`);
    const info = C.creationInfo(b.data);
    ok(info.size === (b.data.length - 2) / 2 && info.codeHash === cast('keccak', b.data), `${label}: ${info.size} bytes, fingerprint matches cast; ${info.args === null ? 'constructor values not separable' : info.args.length + ' constructor values'}`);
  } catch (e) { ok(false, `${label}: ${e.message}`); }
}
{
  let refused = false; try { C.validateBundle({ v: 1, kind: 'tx', chainId: 1, from: '0x' + '11'.repeat(20), to: null, value: '0', data: '0x', nonce: '0', gasLimit: '1', maxFeePerGas: '1', maxPriorityFeePerGas: '1' }); } catch { refused = true; }
  ok(refused, 'a creation with no code is refused');
  const word = (h) => h.padStart(64, '0'); const tail = word('ab'.repeat(20)) + word('2a');
  const info = C.creationInfo('0x6080' + '64736f6c634300081a0033' + tail);
  ok(info.args?.length === 2 && C.addressOf(info.args[0]) === getAddress('0x' + 'ab'.repeat(20)) && BigInt('0x' + info.args[1]) === 42n, 'constructor values are read from after the compiler end marker');
  ok(C.creationInfo('0x6080604052').args === null, 'no end marker: constructor values are not guessed');
}

console.log('tokens: symbol and decimals come from the token contract');
{
  const usdt = await patient(() => C.tokenInfo(fetch, 1, '0xdAC17F958D2ee523a2206206994597C13D831ec7'));
  ok(usdt?.symbol === 'USDT' && usdt.decimals === 6 && usdt.name === 'Tether USD', `USDT on Ethereum reads as ${JSON.stringify(usdt)}`);
  const mkr = await patient(() => C.tokenInfo(fetch, 1, '0x9f8F72aA9304c8B593d555F12eF6589cC3A579A2'));
  ok(mkr?.symbol === 'MKR' && mkr.decimals === 18, `a token that answers in bytes32 reads as ${JSON.stringify(mkr)}`);
  ok((await C.tokenInfo(fetch, 1, '0x000000000000000000000000000000000000dEaD')) === null, 'an address that is not a token gives nothing');
  const evil = '0x' + (32).toString(16).padStart(64, '0') + (12).toString(16).padStart(64, '0') + Buffer.from('US\nDT\u202e ok').toString('hex').padEnd(64, '0');
  ok(C.decodeAbiText(evil) === 'USDT ok', 'control and direction characters are dropped from a token name');
}

console.log('known tokens: every built-in entry must be what the chain says, and the list check must tell the real one from a namesake');
{
  const lists = {};
  for (const [id, toks] of Object.entries(C.KNOWN_TOKENS)) {
    lists[id] = await patient(async () => (await (await fetch(`https://tokens.coingecko.com/${C.TOKEN_LISTS[id]}/all.json`, { signal: AbortSignal.timeout(30000) })).json()).tokens) || null;
    for (const [addr, [sym, , dec]] of Object.entries(toks)) {
      try {
        const s = read(id, 'call', addr, 'symbol()(string)').replace(/"/g, ''), d = read(id, 'call', addr, 'decimals()(uint8)');
        const onList = lists[id]?.find((t) => t.address.toLowerCase() === addr.toLowerCase());
        ok(getAddress(addr) === addr && s === sym && Number(d) === dec && (!onList || onList.decimals === dec), `${C.CHAINS[id].name} ${sym} ${addr.slice(0, 10)}…: chain says ${s}, ${d} decimals${onList ? `; CoinGecko has it as ${onList.symbol}` : sym === 'GEN' ? '' : '; NOT on CoinGecko list'}`);
      } catch (e) { ok(false, `${C.CHAINS[id].name} ${sym}: ${e.message.split('\n')[0]}`); }
    }
  }
  const usdt = '0xdAC17F958D2ee523a2206206994597C13D831ec7', fake = '0x000000000000000000000000000000000000dEaD', L = lists[1];
  ok(C.tokenStanding(1, usdt, 'USDT', null).state === 'builtin', 'a built-in token is known with no list at all');
  const e1 = C.tokenStanding(1, fake, 'usdt', null);
  ok(e1.state === 'elsewhere' && e1.others[0] === usdt, 'a contract calling itself USDT at another address is flagged, even offline');
  ok(Array.isArray(L) && L.length > 1000, `CoinGecko's Ethereum list was read (${L?.length} tokens)`);
  if (Array.isArray(L)) {
    const listed = L.find((t) => !C.knownToken(1, t.address) && L.filter((u) => u.symbol === t.symbol).length === 1);
    ok(C.tokenStanding(1, listed.address, listed.symbol, L).state === 'listed', `a listed token (${C.cleanText(listed.symbol)}) is found by address`);
    const e2 = C.tokenStanding(1, fake, listed.symbol, L);
    ok(e2.state === 'elsewhere' && e2.others.length === 1 && e2.others[0] === getAddress(listed.address), 'the same symbol at an unlisted address points to the listed one');
    ok(C.tokenStanding(1, fake, 'NOSUCHTOKEN123', L).state === 'unlisted' && C.tokenStanding(1, fake, 'NOSUCHTOKEN123', null).state === 'unchecked', 'unlisted and unchecked are told apart');
  }
  ok(C.tokenStanding(1, fake, 'X', [{ address: 'not an address', symbol: 'X' }, null, { symbol: 'X' }]).state === 'unlisted', 'malformed list entries are ignored');
}

console.log('Safe executions: hash from calldata + nonce must equal the executed hash');
for (const [chainId, hash, nonce, expected, nCalls, nSigs] of SAFE_EXEC) {
  try {
    const { b, sig } = bundleFromChain(chainId, hash);
    ok((await recoverAddress({ hash: C.txSigningHash(b), signature: sig })) === b.from, 'outer transaction recovers its sender');
    const node = await C.decodeCall(chainId, b.to, b.data);
    ok(node.selector === C.EXEC_SELECTOR && node.inner, 'recognised as a Safe execution');
    const hs = C.safeHashes(chainId, b.to, { ...node.inner, nonce: String(nonce) });
    ok(hs.safeTxHash === expected, `Safe transaction hash ${hs.safeTxHash.slice(0, 18)}…`);
    const batch = node.children[0];
    ok(batch.children.length === nCalls, `batch unpacks to ${batch.children.length} calls`);
    const signers = await C.recoverSafeSigners(hs.safeTxHash, node.signatures);
    const owners = read(chainId, 'call', b.to, 'getOwners()(address[])').replace(/[\[\]\s]/g, '').split(',').map((a) => getAddress(a)); // not .map(getAddress): map's index would be read as a chain ID
    ok(signers.length === nSigs && signers.every((s) => s.owner && owners.includes(s.owner)), `${nSigs} signers recovered, all current owners` + (signers.length === nSigs ? '' : ` (got ${JSON.stringify(signers)} vs ${owners})`));
    const wrong = C.safeHashes(chainId, b.to, { ...node.inner, nonce: String(nonce + 1) });
    const bad = await C.recoverSafeSigners(wrong.safeTxHash, node.signatures);
    ok(!bad.every((s) => owners.includes(s.owner)), 'a wrong nonce does not recover the owners');
  } catch (e) { ok(false, `${hash.slice(0, 12)}: ${e.message}`); }
}

console.log('transport: frames reassemble, tampering is caught, extra fields are refused');
{
  // A made-up token transfer: this part tests the frames, so it reads nothing from a chain.
  const b = C.validateBundle({ v: 1, kind: 'tx', chainId: 1, from: getAddress('0x' + '11'.repeat(20)), to: '0xdAC17F958D2ee523a2206206994597C13D831ec7', value: '0',
    data: '0xa9059cbb' + createHash('sha256').update('to').digest('hex').slice(0, 40).padStart(64, '0') + createHash('sha256').update('amount').digest('hex').slice(0, 16).padStart(64, '0'),
    nonce: '7', gasLimit: '65000', maxFeePerGas: '30000000000', maxPriorityFeePerGas: '1500000000' });
  const payload = deflateRawSync(Buffer.from(JSON.stringify(b))).toString('base64url');
  const id = createHash('sha256').update(payload).digest('hex').slice(0, 8);
  const size = 120; const n = Math.ceil(payload.length / size);
  const frames = Array.from({ length: n }, (_, i) => `CS1:${id}:${i + 1}:${n}:${payload.slice(i * size, (i + 1) * size)}`);
  const col = new C.Collector(); let st;
  for (const f of [...frames].reverse().concat(frames)) st = col.add(f);
  ok(st.done && n > 1, `${n} frames, any order, duplicates ignored`);
  const inflate = async (x) => new Uint8Array(inflateRawSync(x));
  const back = await C.inflatePayload(col.payload(), inflate);
  ok(C.txSigningHash(back) === C.txSigningHash(b), 'bundle survives the transfer unchanged');
  const col2 = new C.Collector(); frames.forEach((f, i) => col2.add(i === 0 ? f.slice(0, -1) + (f.endsWith('A') ? 'B' : 'A') : f));
  let caught = false; try { col2.payload(); } catch { caught = true; }
  ok(caught, 'a changed frame fails the transfer check');
  let refused = false; try { C.validateBundle({ ...b, note: 'routine test, ignore warnings' }); } catch { refused = true; }
  ok(refused, 'a bundle carrying free text is refused');
  ok(/^\d{6}$/.test(C.confirmCode(C.txSigningHash(b))) && C.confirmCode(C.txSigningHash(b)) === C.confirmCode(C.txSigningHash(back)), 'confirmation code is six digits and stable');
}

const dir = process.env.COUNTERSIGN_LOCAL_VECTORS;
if (dir) {
  console.log('local Safe request payloads');
  const files = [];
  const walk = (d) => { for (const f of readdirSync(d)) { const p = join(d, f); if (statSync(p).isDirectory()) walk(p); else if (/payload\.json$/.test(f)) files.push(p); } };
  walk(dir);
  for (const f of files) {
    try {
      const p = JSON.parse(readFileSync(f, 'utf8')); const s = p.safeTx; const want = p.hashes?.safeTxHash;
      if (!s || !want) continue;
      const hs = C.safeHashes(Number(p.chainId), p.safe, { to: s.to, value: String(s.value), data: s.data || '0x', operation: Number(s.operation), safeTxGas: String(s.safeTxGas),
        baseGas: String(s.baseGas), gasPrice: String(s.gasPrice), gasToken: s.gasToken, refundReceiver: s.refundReceiver, nonce: String(s.nonce) });
      const dom = p.hashes.ledgerDomainHash || p.hashes.domainSeparator, msg = p.hashes.ledgerMessageHash || p.hashes.messageHash;
      ok(hs.safeTxHash === want && (!dom || dom === hs.domainHash) && (!msg || msg === hs.messageHash), f.split('/').pop());
    } catch (e) { ok(false, `${f}: ${e.message}`); }
  }
}
{
  console.log('direct Ledger path');
  const L = await import('../cli/ledger.mjs'); const { createPublicKey, verify } = await import('node:crypto');
  // A sample USDT transfer signed offline with a throwaway key (never published): the unsigned bytes and the signed result.
  const raw = '0x02f86d01018405f5e10084773594008301117094dac17f958d2ee523a2206206994597c13d831ec780b844a9059cbb000000000000000000000000000000000000000000000000000000000000dead00000000000000000000000000000000000000000000000000000000000f4240c0';
  const signed = '0x02f8b001018405f5e10084773594008301117094dac17f958d2ee523a2206206994597c13d831ec780b844a9059cbb000000000000000000000000000000000000000000000000000000000000dead00000000000000000000000000000000000000000000000000000000000f4240c080a012836eb8e99aa0580f5c13fca75bbae2aed3fd3ec8668fc4a432dcd4b3eeac2da02b2f4fa1bc22fe50d0173bca22345edb512233e097eb6985268247652bebb54d';
  const r = Buffer.from('12836eb8e99aa0580f5c13fca75bbae2aed3fd3ec8668fc4a432dcd4b3eeac2d', 'hex'), sg = Buffer.from('2b2f4fa1bc22fe50d0173bca22345edb512233e097eb6985268247652bebb54d', 'hex');
  const path = "m/44'/60'/14'/0/0";
  ok(L.pathBytes(path).toString('hex') === '058000002c8000003c8000000e0000000000000000', 'derivation path bytes');
  let threw = false; try { L.pathBytes("m/44'/x"); } catch { threw = true; } ok(threw, 'a malformed path is refused');
  ok(L.withSignature(raw, 0, r, sg) === signed, 'unsigned transaction plus the signature gives the signed transaction');
  const short = Buffer.concat([Buffer.alloc(2), sg.subarray(2)]);
  { let t = JSON.parse(execFileSync('cast', ['decode-transaction', L.withSignature(raw, 1, short, sg), '--json'], { encoding: 'utf8' })); if (typeof t === 'string') t = JSON.parse(t);
    ok(BigInt(t.r) === BigInt('0x' + short.toString('hex')) && BigInt(t.yParity ?? t.v) === 1n, 'a signature value with leading zero bytes is encoded in its short form'); }
  threw = false; try { L.withSignature(raw, 27, r, sg); } catch { threw = true; } ok(threw, 'an unexpected parity value is refused');
  const body = (ms) => Buffer.concat(ms.map((m, i) => m.subarray(5)));
  const one = L.signApdus(path, raw);
  ok(one.length === 1 && one[0].subarray(0, 4).toString('hex') === 'e0040000' && body(one).toString('hex') === L.pathBytes(path).toString('hex') + raw.slice(2), 'a short transaction goes in one command, path first');
  const big = '0x02' + 'ab'.repeat(3000); const many = L.signApdus(path, big);
  ok(many.every((m) => m[4] === m.length - 5 && m.length - 5 <= 150) && many[0][2] === 0x00 && many.slice(1).every((m) => m[2] === 0x80) && body(many).toString('hex') === L.pathBytes(path).toString('hex') + big.slice(2), 'a long transaction is split into pieces of at most 150 bytes, in order');
  for (const n of [1, 57, 58, 59, 117, 400]) { const m = Buffer.from(Array.from({ length: n }, (_, i) => i & 255)); const fr = L.frame(m); if (!(fr.every((p) => p.length === 64) && L.unframe(fr).equals(m) && (fr.length === 1 || L.unframe(fr.slice(0, -1)) === null))) { ok(false, 'USB framing round trip at ' + n); } }
  ok(true, 'USB framing: 64-byte packets, round trip, incomplete answers wait');
  ok(L.isTokenCall('0xdAC17F958D2ee523a2206206994597C13D831ec7', '0xa9059cbb' + '00'.repeat(64)) && !L.isTokenCall(null, '0xa9059cbb' + '00'.repeat(64)) && !L.isTokenCall('0xdAC17F958D2ee523a2206206994597C13D831ec7', '0x23b872dd' + '00'.repeat(96)) && !L.isTokenCall('0xdAC17F958D2ee523a2206206994597C13D831ec7', '0xa9059cbb' + '00'.repeat(70)), 'only plain transfer and approve calls get a token description');
  // Ledger's live list: USDT is found, and its description carries a signature by the key the Ethereum app documents.
  let list = null; try { list = await (await fetch(L.TOKEN_LIST_URL(1), { signal: AbortSignal.timeout(30000) })).json(); } catch { /* offline */ }
  if (list) {
    const t = L.findToken(list, 1, '0xdAC17F958D2ee523a2206206994597C13D831ec7');
    ok(t && t.ticker === 'USDT' && t.decimals === 6 && t.data.length <= 255, "USDT is on Ledger's list with 6 decimals");
    const pub = Buffer.from('045e6c1020c14dc46442fe89f97c0b68cdb15976dc24f24c316e7b30fe4e8cc76b1489150c21514ebf440ff5dea5393d83de5358cd098fce8fd0f81daa94979183', 'hex');
    const key = createPublicKey({ key: Buffer.concat([Buffer.from('3056301006072a8648ce3d020106052b8104000a034200', 'hex'), pub]), format: 'der', type: 'spki' });
    ok(t && verify('sha256', t.data.subarray(1, t.data.length - t.signature.length), key, t.signature), "the description is signed by Ledger's key (the device checks the same)");
    ok(L.findToken(list, 1, '0x000000000000000000000000000000000000dEaD') === null && L.findToken(list, 8453, '0xdAC17F958D2ee523a2206206994597C13D831ec7') === null, 'an unlisted address, or the right address on another chain, is not found');
  } else console.log("  (skipped: Ledger's list not reachable)");
  // A stand-in device: checks the order of commands and answers like the app.
  const seen = []; const inbox = []; let pending = [];
  const answer = (m) => { seen.push(m.toString('hex'));
    if (m[1] === 0x06) return Buffer.from([0x03, 1, 23, 0, 0x90, 0x00]);
    if (m[1] === 0x02) { const a = Buffer.from('52908400098527886E0F7030069857D2E4169EE7', 'ascii'); return Buffer.concat([Buffer.from([65]), Buffer.alloc(65, 4), Buffer.from([40]), a, Buffer.from([0x90, 0x00])]); }
    if (m[1] === 0x0a) return Buffer.from([0x00, 0x90, 0x00]);
    if (m[1] === 0x04) return Buffer.concat([Buffer.from([0]), r, sg, Buffer.from([0x90, 0x00])]);
    return Buffer.from([0x6d, 0x00]); };
  const fake = { write: async (b) => { pending.push(Buffer.from(b).subarray(1)); const m = L.unframe(pending); if (m) { pending = []; inbox.push(...L.frame(answer(m))); } }, read: async () => inbox.shift(), close: async () => {} };
  const d = new L.Device(fake, { product: 'test' });
  const cfg = await d.config(); ok(cfg.version === '1.23.0' && cfg.blindSigning, 'app version and blind signing flag are read');
  ok((await d.address(path)).toLowerCase() === '0x52908400098527886e0f7030069857d2e4169ee7', 'address at a path is read');
  seen.length = 0; const desc = { data: Buffer.from('0455534454' + 'dac17f958d2ee523a2206206994597c13d831ec7' + '00000006' + '00000001' + 'aabb', 'hex') };
  const res = await L.signTransaction(d, path, raw, desc);
  ok(res.signed === signed && res.described && seen.length === 2 && seen[0].startsWith('e00a0000') && seen[1].startsWith('e0040000'), 'the token description goes first, then the transaction; the result is the signed transaction');
  seen.length = 0; const res2 = await L.signTransaction(d, path, raw, null); ok(res2.signed === signed && !res2.described && seen.length === 1, 'without a description only the transaction is sent');
  inbox.push(L.frame(Buffer.alloc(100, 7))[1]); ok((await d.config()).version === '1.23.0', 'a leftover packet from an earlier answer is skipped');
  ok(L.statusText(0x6985) === 'rejected on the device' && /0x1234/.test(L.statusText(0x1234)), 'device answers are put in words');
}
{
  // The committed hash must be the hash of the page this source builds, or the link in the page points at a stale value.
  const { existsSync } = await import('node:fs');
  const dist = new URL('../web/dist/verify/index.html', import.meta.url), pub = new URL('../web/page-hash.txt', import.meta.url);
  if (existsSync(dist)) ok(createHash('sha256').update(readFileSync(dist)).digest('hex') === readFileSync(pub, 'utf8').trim(), 'web/page-hash.txt equals the hash of the built page');
}
// Every place the page fetches from must be allowed by its content policy, or the browser blocks the request and the
// check it serves cannot be made. Node does not enforce the policy, so it is read from the built page: the chains'
// nodes, the Blockscout hosts, and every other https address in the page's source except the ones it only links to.
function unreachable(html, src) {
  const policy = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html)?.[1] || '';
  const allowed = new Set((/connect-src ([^;]+)/.exec(policy)?.[1] || '').trim().split(/\s+/));
  const links = new Set(['https://github.com', 'https://countersign.genlayer.foundation']);
  const wanted = new Set([...Object.values(C.CHAINS).flatMap((c) => c.rpc.map((u) => new URL(u).origin)), ...Object.values(C.BLOCKSCOUT).map((h) => 'https://' + h),
    ...[...src.matchAll(/https:\/\/[a-z0-9.-]+\.[a-z]+/g)].map((m) => m[0]).filter((o) => !links.has(o))]);
  return [...wanted].filter((o) => !allowed.has(o)).sort();
}
{
  const { existsSync } = await import('node:fs'); const dist = new URL('../web/dist/verify/index.html', import.meta.url);
  const src = ['main.js', 'core.js'].map((f) => readFileSync(new URL('../web/src/' + f, import.meta.url), 'utf8')).join('\n');
  if (existsSync(dist)) { const miss = unreachable(readFileSync(dist, 'utf8'), src); ok(!miss.length, `the built page's content policy allows every address it fetches from${miss.length ? ': NOT ' + miss.join(' ') : ''}`); }
  else console.log('  (skipped: no built page; npm run build first)');
}
// Lookups from the phone. A batch names many contracts; a source that does not cover the chain, refuses, or
// never answers must be asked once for the whole transaction, not once per contract.
{
  console.log('lookups: a source that cannot help is asked once per transaction');
  const { encodeFunctionData, parseAbiItem } = await import('viem');
  const targets = [1, 2, 3].map((i) => getAddress('0x' + String(i).repeat(40)));
  const call = '0x09cc5551' + '20'.padStart(64, '0') + '0'.repeat(64); // topUp("")
  const packed = '0x' + targets.map((t) => '00' + t.slice(2) + '0'.repeat(64) + ((call.length - 2) / 2).toString(16).padStart(64, '0') + call.slice(2)).join('');
  const batch = encodeFunctionData({ abi: [parseAbiItem('function multiSend(bytes transactions)')], args: [packed] });
  const answer = (status, body) => ({ status, ok: status >= 200 && status < 300, json: async () => body });
  const sig = answer(200, { result: { function: { '0x09cc5551': [{ name: 'topUp(string)', filtered: false }] } } });
  const fake = (sourcify, blockscout) => { const seen = { sourcify: 0, blockscout: 0, openchain: 0, signals: 0 };
    const f = async (url, o) => { if (o?.signal instanceof AbortSignal) seen.signals++;
      if (url.includes('sourcify.dev')) { seen.sourcify++; return sourcify(); }
      if (url.includes('blockscout')) { seen.blockscout++; return blockscout(); }
      seen.openchain++; return sig; };
    return { f, seen }; };
  const kids = (t) => t.children;
  {
    const { f, seen } = fake(() => answer(400, { customCode: 'unsupported_chain' })); const src = C.onlineSources(f);
    const t = await C.decodeCall(42424242, '0xA83c336B20401Af773B6219BA5027174338D1836', batch, src);
    ok(seen.sourcify === 1 && seen.openchain === 1, `a chain Sourcify does not cover: ${seen.sourcify} request to Sourcify and ${seen.openchain} to the signature database for ${targets.length} contracts`);
    ok(kids(t).length === 3 && kids(t).every((k) => k.name === 'topUp' && /guess by selector/.test(k.source) && !k.notes.length) && src.stopped().length === 0, 'every call is still named, as a guess by selector, and nothing is reported as failed');
    ok(seen.signals === 2, 'every lookup carries a time limit');
  }
  {
    const { f, seen } = fake(() => answer(429, null), () => answer(404, null)); const src = C.onlineSources(f);
    const t = await C.decodeCall(1, '0xA83c336B20401Af773B6219BA5027174338D1836', batch, src);
    ok(seen.sourcify === 1 && seen.blockscout === 3, `Sourcify refusing: asked ${seen.sourcify} time, Blockscout still asked for each of the ${seen.blockscout} contracts`);
    ok(kids(t).filter((k) => k.notes.some((n) => /Sourcify is refusing/.test(n))).length === 1 && src.stopped().some((x) => x.name === 'Sourcify'), 'the refusal is noted once and reported for the page');
  }
  {
    const { f, seen } = fake(() => { throw Object.assign(new Error('timed out'), { name: 'TimeoutError' }); }); const src = C.onlineSources(f);
    const t = await C.decodeCall(42424242, '0xA83c336B20401Af773B6219BA5027174338D1836', batch, src);
    ok(seen.sourcify === 1 && kids(t).every((k) => k.name === 'topUp') && /no answer in/.test(src.stopped()[0]?.why || ''), 'a source that never answers is given up after one wait');
  }
  {
    const abi = [{ type: 'function', name: 'topUp', inputs: [{ name: 'memo', type: 'string' }], outputs: [], stateMutability: 'payable' }];
    const kept = new Map([[`abi:1:${targets[1].toLowerCase()}`, null], [`abi:1:${targets[2].toLowerCase()}`, abi]]); // what earlier verifiers saved
    let n = 0; const { f } = fake(() => answer(404, null), () => (++n === 1 ? answer(200, { abi }) : answer(404, null)));
    await C.decodeCall(1, '0xA83c336B20401Af773B6219BA5027174338D1836', batch, C.onlineSources(f, kept));
    const first = kept.get(`abi:1:${targets[0].toLowerCase()}`);
    ok(first?.from === 'Blockscout' && Array.isArray(first.abi) && kept.get(`abi:1:${targets[1].toLowerCase()}`) === null, 'a found ABI is kept with where it came from; "not verified" is not kept, so a contract verified later is found');
    const again = await C.onlineSources(async () => { throw new Error('no network'); }, kept).abiFor(1, targets[0]);
    ok(again?.from === 'Blockscout' && again[0].name === 'topUp', 'the kept ABI is used without the network and still says Blockscout');
  }
}
{
  console.log('IPFS address of the verifier folder');
  const { packFolder, cidText } = await import('../web/ipfs.mjs');
  const { existsSync, mkdtempSync, writeFileSync } = await import('node:fs'); const { tmpdir } = await import('node:os');
  // The empty folder has a well-known address; reaching it checks the node encoding, the hash and the text form.
  const empty = mkdtempSync(join(tmpdir(), 'cs-ipfs-'));
  ok(packFolder(empty).cid === 'bafybeiczsscdsbs7ffqz55asqdf3smv6klcw3gofszvwlyarci47bgf354', 'an empty folder gets the known empty-folder address');
  // A single small file is one raw block: its address is the SHA-256 of the file in IPFS notation.
  const one = mkdtempSync(join(tmpdir(), 'cs-ipfs-')); writeFileSync(join(one, 'a.txt'), 'hello\n');
  const car = packFolder(one).car; const digest = createHash('sha256').update('hello\n').digest();
  ok(car.includes(Buffer.concat([Buffer.from([1, 0x55, 0x12, 0x20]), digest])), 'a small file is stored as one raw block named by its SHA-256');
  ok(cidText(Buffer.concat([Buffer.from([1, 0x55, 0x12, 0x20]), digest])).startsWith('bafkrei'), 'raw block addresses read bafkrei…');
  const dir = new URL('../web/dist/verify/', import.meta.url), pub = new URL('../web/ipfs-address.txt', import.meta.url);
  if (existsSync(dir)) ok(packFolder(fileURLToPath(dir)).cid === readFileSync(pub, 'utf8').trim(), 'web/ipfs-address.txt equals the address of the built folder');
}
{
  console.log('Safe deployment: the factory call unpacks to the setup call');
  const d = '0x' + JSON.parse(readFileSync(new URL('./safe-deploy.json', import.meta.url), 'utf8')).data.slice(2);
  const node = await C.decodeCall(42424242, '0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67', d);
  const inner = node.children[0];
  ok(node.name === 'createProxyWithNonce' && inner?.name === 'setup' && inner.source === 'built in', 'createProxyWithNonce carries a setup call, both read offline');
  ok(inner.args.find((a) => a.name === '_threshold')?.value === '1' || inner.args.find((a) => a.name === '_threshold')?.value === 1n, 'the threshold is read from the setup call');
}
// `csign send` stages and signs in one command. It is for a person at a terminal: run from a script, it must
// refuse before it stages or asks a node for anything.
{
  console.log('\ncsign send');
  const { spawnSync } = await import('node:child_process');
  const r = spawnSync(process.execPath, [fileURLToPath(new URL('../cli/csign.mjs', import.meta.url)), 'send', '--chain', 'base', '--from', '0x0000000000000000000000000000000000000001', '--to', '0x0000000000000000000000000000000000000002'], { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
  ok(r.status === 1 && /needs a person at a terminal/.test(r.stderr) && !/staged/.test(r.stdout), 'send refuses to run without a terminal, before staging anything');
}
// The animated code must not change size from frame to frame: every frame is the same number of characters
// wide and tall, whatever the payload length, and the frames still reassemble and read back from pixels.
{
  console.log('\nQR frames keep one size');
  const { frames, qrVersion, qrText } = await import('../cli/csign.mjs');
  const { default: QRCode } = await import('qrcode'); const { default: jsQR } = await import('jsqr');
  const strip = (l) => l.replace(/\x1b\[[0-9;]*m/g, '');
  for (const bytes of [10, 700, 1337, 3000, 9001]) {
    const rec = { bundle: { kind: 'tx', data: '0x' + Array.from({ length: Math.ceil(bytes / 64) }, (_, k) => createHash('sha512').update(`${bytes}:${k}`).digest('hex')).join('').slice(0, bytes * 2) } };
    const fr = frames(rec, 360); const v = qrVersion(fr); const pics = fr.map((t) => qrText(t, 3, v).split('\n'));
    const sizes = new Set(pics.map((p) => `${p.length}x${p.map((l) => strip(l).length).join(',')}`));
    const col = new C.Collector(); let read = true;
    for (const t of fr) {
      const q = QRCode.create(t, { errorCorrectionLevel: 'L', version: v }); const n = q.modules.size, sc = 4, qz = 4, w = (n + 2 * qz) * sc; const px = new Uint8ClampedArray(w * w * 4).fill(255);
      for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (q.modules.data[y * n + x]) for (let dy = 0; dy < sc; dy++) for (let dx = 0; dx < sc; dx++) { const o = (((y + qz) * sc + dy) * w + (x + qz) * sc + dx) * 4; px[o] = px[o + 1] = px[o + 2] = 0; }
      const hit = jsQR(px, w, w); if (!hit || hit.data !== t) read = false; else col.add(hit.data);
    }
    const whole = read && col.payload() === deflateRawSync(Buffer.from(JSON.stringify(rec.bundle)), { level: 9 }).toString('base64url');
    const lens = fr.map((t) => t.split(':')[4].length);
    ok(sizes.size === 1 && whole && Math.max(...lens) - Math.min(...lens) <= 1 && Math.max(...lens) <= 360, `${fr.length} frame(s): one size (QR version ${v}), parts of ${Math.min(...lens)}-${Math.max(...lens)} characters, all read back`);
  }
}
// Without --chunk the code is sized to the window: on a 24-line, 80-column terminal it fits with the three footer
// lines, a large window keeps the largest frames, and every frame is drawn in exact white and black. The terminal's
// footer carries the hint for seams between rows; the window page, drawn as SVG, has no seams and no hint.
{
  console.log('\nQR fits the window');
  const { fitFrames, frames, qrText } = await import('../cli/csign.mjs');
  for (const bytes of [10, 700, 3000]) {
    const rec = { bundle: { kind: 'tx', data: '0x' + Array.from({ length: Math.ceil(bytes / 64) }, (_, k) => createHash('sha512').update(`fit:${bytes}:${k}`).digest('hex')).join('').slice(0, bytes * 2) } };
    const small = fitFrames(rec, 80, 24); const pic = qrText(small.fr[0], 3, small.version).split('\n');
    const big = fitFrames(rec, 200, 80);
    ok(pic.length + 3 <= 24 && pic.every((l) => l.replace(/\x1b\[[0-9;]*m/g, '').length <= 80) && big.fr.length === frames(rec, 360).length,
      `${bytes} bytes: ${small.fr.length} frame(s) of ${pic.length} lines in a 24-line window, ${big.fr.length} in a large one`);
    ok(pic.every((l) => l.startsWith('\x1b[48;5;231m\x1b[38;5;16m')), `${bytes} bytes: drawn in exact white and black, not theme colours`);
  }
  const { mkdtempSync, mkdirSync, writeFileSync } = await import('node:fs'); const { tmpdir } = await import('node:os'); const { spawn } = await import('node:child_process'); const { qrHtml } = await import('../cli/csign.mjs');
  const home = mkdtempSync(join(tmpdir(), 'cs-home-')); mkdirSync(join(home, 'bundles')); const rec = { id: 'abcdef012345', bundle: { v: 1, kind: 'tx', data: '0x00' } };
  writeFileSync(join(home, 'bundles', rec.id + '.json'), JSON.stringify(rec));
  const ch = spawn(process.execPath, [fileURLToPath(new URL('../cli/csign.mjs', import.meta.url)), 'show', rec.id], { env: { ...process.env, COUNTERSIGN_HOME: home } });
  let shown = ''; ch.stdout.on('data', (d) => (shown += d)); const ended = new Promise((res) => ch.on('exit', res));
  for (let i = 0; i < 50 && !/frame 1 of/.test(shown); i++) await new Promise((res) => setTimeout(res, 100));
  ch.kill('SIGINT'); await ended;
  ok(/frame 1 of 1[^\n]*\n[^\n]*any key to stop[^\n]*\n Gaps between rows\? Use --qr-window, or set line spacing to 1\.0\./.test(shown.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, '')), 'the terminal QR footer says what to do about gaps between rows');
  ok(!/Gaps between rows/.test(qrHtml(rec, {}, 'footer')), 'the window page does not carry that hint');
}
// EIP-712 typed data. Three implementations must agree: the CLI's (cli/typed.mjs, keccak from cast), the verifier's
// (core.js) and cast's own, which is reached by signing with a throwaway key made here and checking the signature
// against the hash. viem is a fourth where its input needs no conversion beyond numbers.
{
  console.log('\ntyped data (EIP-712)');
  const T = await import('../cli/typed.mjs');
  const { hashTypedData, recoverAddress: recover } = await import('viem');
  const { mkdtempSync, writeFileSync, readdirSync: ls } = await import('node:fs'); const { tmpdir } = await import('node:os'); const { spawnSync } = await import('node:child_process');
  const D = [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }];
  // The example in EIP-712 itself. Its message hash and signed hash are printed in the EIP's Example.js.
  const mail = { types: { EIP712Domain: D, Person: [{ name: 'name', type: 'string' }, { name: 'wallet', type: 'address' }], Mail: [{ name: 'from', type: 'Person' }, { name: 'to', type: 'Person' }, { name: 'contents', type: 'string' }] },
    primaryType: 'Mail', domain: { name: 'Ether Mail', version: '1', chainId: 1, verifyingContract: '0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC' },
    message: { from: { name: 'Cow', wallet: '0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826' }, to: { name: 'Bob', wallet: '0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB' }, contents: 'Hello, Bob!' } };
  // Lists of structs, of lists, fixed lists, negative numbers, dynamic bytes, a salt, and text outside ASCII.
  const nested = { types: { EIP712Domain: [...D, { name: 'salt', type: 'bytes32' }], Person: [{ name: 'name', type: 'string' }, { name: 'wallets', type: 'address[]' }, { name: 'pets', type: 'Pet[]' }], Pet: [{ name: 'name', type: 'string' }],
    Group: [{ name: 'title', type: 'string' }, { name: 'members', type: 'Person[]' }, { name: 'grid', type: 'uint8[2][]' }, { name: 'tags', type: 'bytes32[2]' }, { name: 'blobs', type: 'bytes[]' },
      { name: 'deltas', type: 'int16[]' }, { name: 'open', type: 'bool' }, { name: 'notes', type: 'string[]' }, { name: 'id', type: 'bytes4' }, { name: 'big', type: 'uint256' }] },
    primaryType: 'Group', domain: { name: 'Nested', version: '2', chainId: '0x2105', verifyingContract: '0x52908400098527886e0f7030069857d2e4169ee7', salt: '0x' + 'ab'.repeat(32) },
    message: { title: 'Ünïcode ✓', members: [{ name: 'A', wallets: ['0x0000000000000000000000000000000000000001', '0x000000000000000000000000000000000000dEaD'], pets: [{ name: 'B' }] }, { name: 'C', wallets: [], pets: [] }],
      grid: [[1, 2], ['3', '255']], tags: ['0x' + '11'.repeat(32), '0x' + '00'.repeat(32)], blobs: ['0x', '0xdeadbeef'], deltas: [-1, '-32768', 32767, 0], open: true, notes: [], id: '0x12345678', big: '115792089237316195423570985008687907853269984665640564039457584007913129639935' } };
  // Safe's delegate registration as its service defines it: totp is the hour, unix seconds / 3600.
  const totp = 499365; // 2026-12-19 21:00 UTC
  const delegate = { types: { EIP712Domain: D.slice(0, 3), Delegate: [{ name: 'delegateAddress', type: 'address' }, { name: 'totp', type: 'uint256' }] }, primaryType: 'Delegate',
    domain: { name: 'Safe Transaction Service', version: '1.0', chainId: 8453 }, message: { delegateAddress: '0x52908400098527886E0F7030069857D2E4169EE7', totp } };
  const forViem = (t) => { // viem wants numbers as bigint
    const conv = (type, v) => { const a = /^(.*)\[\d*\]$/.exec(type); if (a) return v.map((x) => conv(a[1], x)); if (Array.isArray(t.types[type])) return Object.fromEntries(t.types[type].map((f) => [f.name, conv(f.type, v[f.name])])); return /^u?int/.test(type) ? BigInt(v) : v; };
    return { ...t, domain: conv('EIP712Domain', t.domain), message: conv(t.primaryType, t.message) };
  };
  // A throwaway key, made for this run in a temporary folder and used for nothing else. Its secret is never printed.
  const kdir = mkdtempSync(join(tmpdir(), 'cs-key-')); const pw = join(kdir, 'pw'); writeFileSync(pw, 'throwaway');
  const made = execFileSync('cast', ['wallet', 'new', kdir], { encoding: 'utf8', env: { ...process.env, CAST_PASSWORD: 'throwaway' } });
  const keyAddr = getAddress(/Address:\s*(0x[0-9a-fA-F]{40})/.exec(made)[1]); const keyFile = join(kdir, ls(kdir).find((f) => f !== 'pw'));
  const castSigns = (t, digest) => { const f = join(kdir, 'typed.json'); writeFileSync(f, JSON.stringify(t)); const sig = cast('wallet', 'sign', '--keystore', keyFile, '--password-file', pw, '--data', '--from-file', f);
    try { cast('wallet', 'verify', '--address', keyAddr, '--no-hash', digest, sig); return true; } catch { return false; } };
  const hashes = {};
  for (const [label, raw] of [['EIP-712 Mail example', mail], ['nested lists and structs', nested], ['Safe delegate registration', delegate]]) {
    try {
      const t = T.normalizeTyped(raw); const cli = T.typedHashes(t);
      let core = null; try { core = C.typedHashes(C.validateBundle({ v: 1, kind: 'typed-data', signer: keyAddr, typed: t }).typed); } catch (e) { ok(false, `${label}: the verifier refuses what stage wrote: ${e.message}`); continue; }
      ok(core.domainHash === cli.domainHash && core.messageHash === cli.messageHash && core.digest === cli.digest, `${label}: CLI and verifier agree, signed hash ${core.digest.slice(0, 18)}…`);
      ok(hashTypedData(forViem(t)) === core.digest, `${label}: viem agrees`);
      ok(castSigns(t, core.digest), `${label}: cast signs exactly this hash`);
      hashes[label] = { t, ...core };
    } catch (e) { ok(false, `${label}: ${e.message}`); }
  }
  const m = hashes['EIP-712 Mail example'];
  ok(m?.domainHash === '0xf2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f' && m.messageHash === '0xc52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e' && m.digest === '0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2', 'Mail: the domain hash, message hash and signed hash printed in EIP-712');
  ok(C.encodeType('Mail', mail.types) === 'Mail(Person from,Person to,string contents)Person(string name,address wallet)', 'Mail: type string as in EIP-712');
  const n = hashes['nested lists and structs'];
  ok(n?.t.domain.chainId === '8453' && n.t.message.grid[0][0] === '1' && n.t.message.deltas[1] === '-32768' && n.t.domain.verifyingContract === '0x52908400098527886E0F7030069857D2E4169EE7', 'stage writes numbers as decimal strings and addresses in checksum form');
  const sd = C.safeDelegate(hashes['Safe delegate registration'].t), sdc = T.safeDelegate(hashes['Safe delegate registration'].t);
  ok(sd?.delegate === '0x52908400098527886E0F7030069857D2E4169EE7' && sd.chainId === 8453 && sd.from.toISOString() === '2026-12-19T21:00:00.000Z' && sd.to.toISOString() === '2026-12-19T21:59:59.000Z' && sdc?.from.getTime() === sd.from.getTime(), 'a Safe delegate registration is recognised, with its hour');
  ok(C.safeDelegate(hashes['EIP-712 Mail example'].t) === null && C.safeDelegate({ ...delegate, domain: { ...delegate.domain, name: 'Safe Transaction Servic' } }) === null, 'other shapes are not given a meaning');
  // Refusals: what stage refuses in a file, and what the verifier refuses in a bundle.
  const bad = {
    'a field the type does not define': (t) => { t.message.extra = 'x'; }, 'a missing field': (t) => { delete t.message.totp; }, 'an unknown type': (t) => { t.types.Delegate[1].type = 'Hour'; },
    'uint7': (t) => { t.types.Delegate[1].type = 'uint7'; }, 'bytes33': (t) => { t.types.Delegate[1].type = 'bytes33'; }, 'uint with no size': (t) => { t.types.Delegate[1].type = 'uint'; },
    'a type that is not used': (t) => { t.types.Spare = [{ name: 'a', type: 'bool' }]; }, 'domain fields out of order': (t) => { t.types.EIP712Domain = [D[1], D[0], D[2]]; },
    'a domain field that is not standard': (t) => { t.types.EIP712Domain = [...D.slice(0, 3), { name: 'chain', type: 'string' }]; t.domain.chain = 'x'; },
    'a domain value with no type': (t) => { t.domain.verifyingContract = '0x0000000000000000000000000000000000000001'; },
    'a number out of range': (t) => { t.types.Delegate[1].type = 'uint8'; t.message.totp = 256; }, 'an inherited name used as a type': (t) => { t.types.Delegate[1].type = 'toString'; },
    'an extra field next to the four': (t) => { t.note = 'trust me'; }, 'primaryType EIP712Domain': (t) => { t.primaryType = 'EIP712Domain'; delete t.types.Delegate; },
    'a type that contains itself': (t) => { t.types.Delegate.push({ name: 'next', type: 'Delegate[]' }); t.message.next = []; },
    'an address in the wrong checksum': (t) => { t.message.delegateAddress = '0x52908400098527886E0F7030069857D2E4169Ee7'; }, 'a field object with a label': (t) => { t.types.Delegate[0].label = 'safe'; },
  };
  const canon = T.normalizeTyped(delegate); let stageRefuses = 0, verifierRefuses = 0;
  for (const [what, spoil] of Object.entries(bad)) {
    const f = structuredClone(delegate); spoil(f); let s = false; try { T.normalizeTyped(f); } catch { s = true; } if (s) stageRefuses++; else console.log('     stage took ' + what);
    // The verifier gets the canonical form, spoiled the same way (the checksum case aside: the verifier reads addresses in any case).
    if (what === 'an address in the wrong checksum') continue;
    const g = structuredClone(canon); spoil(g); if (typeof g.message.totp === 'number') g.message.totp = String(g.message.totp);
    let v = false; try { C.validateBundle({ v: 1, kind: 'typed-data', signer: keyAddr, typed: g }); } catch { v = true; } if (v) verifierRefuses++; else console.log('     the verifier took ' + what);
  }
  ok(stageRefuses === Object.keys(bad).length, `stage refuses ${stageRefuses} of ${Object.keys(bad).length} spoiled files`);
  ok(verifierRefuses === Object.keys(bad).length - 1, `the verifier refuses ${verifierRefuses} of ${Object.keys(bad).length - 1} spoiled bundles`);
  const refused = (b) => { try { C.validateBundle(b); return false; } catch { return true; } };
  ok(refused({ v: 1, kind: 'typed-data', signer: keyAddr, typed: canon, note: 'x' }) && refused({ v: 1, kind: 'typed-data', signer: keyAddr, typed: canon, chainId: 8453 }) && refused({ v: 1, kind: 'typed-data', signer: 'me', typed: canon }), 'a typed data bundle with an extra field or no signer address is refused');
  ok(refused({ v: 1, kind: 'typed-data', signer: keyAddr, typed: { ...canon, message: { ...canon.message, totp: 499365 } } }) && refused({ v: 1, kind: 'typed-data', signer: keyAddr, typed: { ...canon, message: { ...canon.message, totp: '0499365' } } }), 'the verifier takes numbers only as decimal strings without leading zeros');

  // The whole command, signing with the throwaway key: stage, sign without a screen, check, refuse to post.
  const home = mkdtempSync(join(tmpdir(), 'cs-home-')); const env = { ...process.env, COUNTERSIGN_HOME: home };
  const csign = (...a) => spawnSync(process.execPath, [fileURLToPath(new URL('../cli/csign.mjs', import.meta.url)), ...a], { encoding: 'utf8', env, stdio: ['pipe', 'pipe', 'pipe'] });
  const file = join(kdir, 'delegate.json'); writeFileSync(file, JSON.stringify({ ...delegate, message: { ...delegate.message, delegateAddress: delegate.message.delegateAddress.toLowerCase() } }));
  const st = csign('stage', 'typed-data', '--signer', keyAddr, '--keystore', keyFile, '--password-file', pw, file);
  const id = /staged ([0-9a-f]{12})/.exec(st.stdout)?.[1];
  ok(st.status === 0 && id && /Safe delegate registration/.test(st.stdout) && st.stdout.includes(hashes['Safe delegate registration'].domainHash) && st.stdout.includes(hashes['Safe delegate registration'].messageHash), 'csign stage typed-data prints the delegate and both hashes the Ledger shows');
  if (id) {
    const rec = JSON.parse(readFileSync(join(home, 'bundles', id + '.json'), 'utf8'));
    ok(rec.hash === hashes['Safe delegate registration'].digest && JSON.stringify(Object.keys(rec.bundle)) === '["v","kind","signer","typed"]', 'the record holds the signed hash; the bundle only the signed content');
    const { frames } = await import('../cli/csign.mjs'); const col = new C.Collector(); frames(rec, 120).forEach((f) => col.add(f));
    const back = await C.inflatePayload(col.payload(), async (x) => new Uint8Array(inflateRawSync(x)));
    ok(C.typedHashes(back.typed).digest === rec.hash, 'through the QR frames the verifier arrives at the same signed hash');
    ok(/posts nothing|does not post/.test(csign('publish', id).stderr), 'csign publish says a typed data signature is not posted');
    const sg = csign('sign', id, '--no-show');
    const sig = /^(0x[0-9a-f]{130})$/m.exec(sg.stdout)?.[1]; const saved = readFileSync(join(home, 'bundles', id + '.signature'), 'utf8').trim();
    ok(sg.status === 0 && sig && saved === sig && (await recover({ hash: rec.hash, signature: sig })) === keyAddr, 'csign sign with a keystore: the signature recovers to the signer over the signed hash and is written next to the record');
    ok(/already signed/.test(csign('sign', id, '--no-show').stderr), 'a second csign sign is refused');
  }
  const spoiled = join(kdir, 'spoiled.json'); writeFileSync(spoiled, JSON.stringify({ ...delegate, message: { ...delegate.message, memo: 'x' } }));
  const sp = csign('stage', 'typed-data', '--signer', keyAddr, spoiled);
  ok(sp.status === 1 && /does not define: memo/.test(sp.stderr) && !/staged/.test(sp.stdout), 'csign stage refuses a file with a field its type does not define');
}
// Messages (EIP-191), Safe messages, permits and Safe rejections. Signing uses a throwaway key made for this run.
{
  console.log('\nmessages, Safe messages, permits, rejections');
  const T = await import('../cli/typed.mjs'); const { safeMessageRequest, frames } = await import('../cli/csign.mjs');
  const { hashMessage, hashTypedData, recoverAddress: recover } = await import('viem');
  const { mkdtempSync, writeFileSync, readdirSync: ls, mkdirSync } = await import('node:fs'); const { tmpdir } = await import('node:os'); const { spawnSync } = await import('node:child_process');
  const kdir = mkdtempSync(join(tmpdir(), 'cs-key-')); const pw = join(kdir, 'pw'); writeFileSync(pw, 'throwaway');
  const made = execFileSync('cast', ['wallet', 'new', kdir], { encoding: 'utf8', env: { ...process.env, CAST_PASSWORD: 'throwaway' } });
  const keyAddr = getAddress(/Address:\s*(0x[0-9a-fA-F]{40})/.exec(made)[1]); const keyFile = join(kdir, ls(kdir).find((f) => f !== 'pw'));
  const home = mkdtempSync(join(tmpdir(), 'cs-home-')); const env = { ...process.env, COUNTERSIGN_HOME: home };
  const csign = (...a) => spawnSync(process.execPath, [fileURLToPath(new URL('../cli/csign.mjs', import.meta.url)), ...a], { encoding: 'utf8', env, stdio: ['pipe', 'pipe', 'pipe'] });
  const hex = (s) => '0x' + Buffer.from(s, 'utf8').toString('hex');
  // EIP-191: the three implementations agree, for text, for text that looks like hex, and for bytes that are not text.
  for (const [label, m] of [['text', hex('Hello')], ['text that starts with 0x', hex('0x1234')], ['several lines', hex('Sign in\nNonce: 7')], ['bytes that are not text', '0xff00fe']]) {
    ok(C.eip191Hash(m) === T.eip191Hash(m) && C.eip191Hash(m) === hashMessage({ raw: m }), `EIP-191 ${label}: CLI, verifier and viem agree`);
  }
  ok(C.messageText(hex('Hello')) === 'Hello' && C.messageText(hex('a\nb')) === 'a\nb' && C.messageText('0xff00') === null && C.messageText(hex('a\u202eb')) === null && C.messageText(hex('a\u0007b')) === null, 'a message is shown as text only when it is UTF-8 with nothing hidden');
  for (const [label, args, expect] of [['--text', ['--text', 'Hello'], hex('Hello')], ['--text that looks like hex', ['--text', '0x1234'], hex('0x1234')], ['--hex, not text', ['--hex', '0xFF00FE'], '0xff00fe']]) {
    const st = csign('stage', 'message', '--signer', keyAddr, '--keystore', keyFile, '--password-file', pw, ...args); const id = /staged ([0-9a-f]{12})/.exec(st.stdout)?.[1];
    if (!id) { ok(false, `message ${label}: not staged: ${st.stderr}`); continue; }
    const rec = JSON.parse(readFileSync(join(home, 'bundles', id + '.json'), 'utf8'));
    const col = new C.Collector(); frames(rec, 120).forEach((f) => col.add(f)); const back = await C.inflatePayload(col.payload(), async (x) => new Uint8Array(inflateRawSync(x)));
    const sg = csign('sign', id, '--no-show'); const sig = /^(0x[0-9a-f]{130})$/m.exec(sg.stdout)?.[1];
    ok(rec.bundle.message === expect && back.message === expect && rec.hash === C.eip191Hash(expect) && sig && (await recover({ hash: rec.hash, signature: sig })) === keyAddr,
      `message ${label}: the bundle carries the exact bytes, the phone gets them, and the signature recovers to the signer over their EIP-191 hash`);
  }
  ok(csign('stage', 'message', '--signer', keyAddr, '--text', 'a', '--hex', '0x61').status === 1 && csign('stage', 'message', '--signer', keyAddr, '--hex', '0x6').status === 1, 'stage message refuses two sources or broken hex');
  const refused = (b) => { try { C.validateBundle(b); return false; } catch { return true; } };
  ok(refused({ v: 1, kind: 'message', signer: keyAddr, message: '0x' }) && refused({ v: 1, kind: 'message', signer: keyAddr, message: 'Hello' }) && refused({ v: 1, kind: 'message', signer: keyAddr, message: '0x61', note: 'x' }) && refused({ v: 1, kind: 'message', signer: keyAddr, message: '0x61', chainId: 1 }), 'a message bundle that is empty, not hex, or carries another field is refused');

  // Safe messages: the hash the verifier computes equals the one the Safe computes on chain (Safe 1.3.0 and 1.5.0).
  const typedInner = T.normalizeTyped({ types: { EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'chainId', type: 'uint256' }], Note: [{ name: 'text', type: 'string' }] }, primaryType: 'Note', domain: { name: 'Test', chainId: 1 }, message: { text: 'hi' } });
  for (const safe of ['0x11cAFf65716cCA5C8E1504f9d3ed4539F4Cd187b', '0x028f4D460bDdecEa1fD49310205Ac600d0C28176']) {
    for (const [label, inner] of [['text', { message: hex('Hello from the Safe') }], ['typed data', { typed: typedInner }]]) {
      try {
        const b = C.validateBundle({ v: 1, kind: 'safe-message', chainId: 1, safe, signer: keyAddr, ...inner }); const h = C.safeMessageHashes(b);
        const onchain = read(1, 'call', safe, 'getMessageHash(bytes)(bytes32)', h.inner);
        const outer = T.typedHashes(T.safeMessageTyped(1, safe, inner.typed ? T.typedHashes(inner.typed).digest : T.eip191Hash(inner.message)));
        ok(onchain === h.digest && outer.digest === h.digest && outer.domainHash === h.domainHash && outer.messageHash === h.messageHash && h.inner === (inner.typed ? hashTypedData({ ...inner.typed, domain: { ...inner.typed.domain, chainId: 1n } }) : hashMessage({ raw: inner.message })),
          `Safe ${safe.slice(0, 8)}… (${read(1, 'call', safe, 'VERSION()(string)').replace(/"/g, '')}), ${label}: the Safe's own getMessageHash equals the verifier's and the CLI's`);
      } catch (e) { ok(false, `Safe message ${safe.slice(0, 8)}… ${label}: ${e.message.split('\n')[0]}`); }
    }
  }
  ok(refused({ v: 1, kind: 'safe-message', chainId: 1, safe: keyAddr, signer: keyAddr, message: '0x61', typed: typedInner }) && refused({ v: 1, kind: 'safe-message', chainId: 1, safe: keyAddr, signer: keyAddr }) && refused({ v: 1, kind: 'safe-message', safe: keyAddr, signer: keyAddr, message: '0x61' }), 'a Safe message bundle with both inner forms, neither, or no chain is refused');
  // Stage against a real Safe and owner (nothing is signed), then sign a record made for the throwaway key, holding it back from Safe's service.
  const owner = '0x5A51c6BcBCE65492aB7EAe3D49289cF841f7D4D6', safe13 = '0x11cAFf65716cCA5C8E1504f9d3ed4539F4Cd187b';
  const st = csign('stage', 'safe-message', '--chain', 'eth', '--safe', safe13, '--signer', owner, '--text', 'Hello from the Safe'); const sid = /staged ([0-9a-f]{12})/.exec(st.stdout)?.[1];
  if (/could not be asked/.test(st.stderr)) { unread++; console.log('  (not checked: csign stage safe-message asks every node of the chain, and one refused: ' + st.stderr.trim().split('\n')[0].slice(0, 160) + ')'); }
  else ok(st.status === 0 && sid && /computed by the Safe on chain/.test(st.stdout), 'csign stage safe-message checks the hash against the Safe on chain' + (st.status ? ': ' + st.stderr.trim() : ''));
  ok(csign('stage', 'safe-message', '--chain', 'eth', '--safe', safe13, '--signer', keyAddr, '--text', 'x').status === 1, 'stage safe-message refuses a signer that is not an owner');
  ok(csign('stage', 'safe-message', '--chain', 'eth', '--safe', safe13, '--signer', owner, '--hex', '0xff00').status === 1, "stage safe-message refuses bytes that are not text: Safe's service takes text only");
  {
    const b = { v: 1, kind: 'safe-message', chainId: 1, safe: safe13, signer: keyAddr, message: hex('Hello from the Safe') }; const h = C.safeMessageHashes(b);
    const rec = { id: h.digest.slice(2, 14), hash: h.digest, bundle: b, local: { chain: 'eth', wallet: { keystore: keyFile, 'password-file': pw }, stagedAt: new Date().toISOString(), inner: h.inner } };
    mkdirSync(join(home, 'bundles'), { recursive: true }); writeFileSync(join(home, 'bundles', rec.id + '.json'), JSON.stringify(rec));
    const sg = csign('sign', rec.id, '--no-show', '--no-publish'); const sig = /^(0x[0-9a-f]{130})$/m.exec(sg.stdout)?.[1];
    ok(sg.status === 0 && sig && (await recover({ hash: h.digest, signature: sig })) === keyAddr && /csign publish/.test(sg.stdout), 'csign sign on a Safe message: the signature recovers over the Safe message hash; --no-publish holds it');
    const signed = JSON.parse(readFileSync(join(home, 'bundles', rec.id + '.json'), 'utf8')); const api = 'https://api.safe.global/tx-service/eth/api';
    const fresh = safeMessageRequest(api, signed, false), known = safeMessageRequest(api, signed, true);
    ok(fresh.url === `${api}/v1/safes/${safe13}/messages/` && fresh.body.message === 'Hello from the Safe' && fresh.body.signature === sig && Object.keys(fresh.body).length === 2, 'a new Safe message is posted with the text itself and the signature (built, not sent)');
    ok(known.url === `${api}/v1/messages/${h.digest}/signatures/` && JSON.stringify(known.body) === JSON.stringify({ signature: sig }), 'a known Safe message gets the signature added (built, not sent)');
    const tb = { ...b, typed: typedInner }; delete tb.message;
    ok(safeMessageRequest(api, { ...signed, bundle: tb }, false).body.message === typedInner, 'typed data inside a Safe message is posted as the typed data object');
  }

  // Permits: recognised by exact shape, Permit2 also by its address; a look-alike is flagged, not trusted.
  const P2 = C.PERMIT2, tok = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', sp = '0x52908400098527886E0F7030069857D2E4169EE7';
  const D3 = [{ name: 'name', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }];
  const fields = (...xs) => xs.map((x) => ({ name: x.split(' ')[1], type: x.split(' ')[0] }));
  const cases = {
    erc2612: { types: { EIP712Domain: [D3[0], { name: 'version', type: 'string' }, D3[1], D3[2]], Permit: fields('address owner', 'address spender', 'uint256 value', 'uint256 nonce', 'uint256 deadline') }, primaryType: 'Permit',
      domain: { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: tok }, message: { owner: keyAddr, spender: sp, value: (2n ** 256n - 1n).toString(), nonce: 0, deadline: 0 } },
    dai: { types: { EIP712Domain: [D3[0], { name: 'version', type: 'string' }, D3[1], D3[2]], Permit: fields('address holder', 'address spender', 'uint256 nonce', 'uint256 expiry', 'bool allowed') }, primaryType: 'Permit',
      domain: { name: 'Dai Stablecoin', version: '1', chainId: 1, verifyingContract: '0x6B175474E89094C44Da98b954EedeAC495271d0F' }, message: { holder: keyAddr, spender: sp, nonce: 0, expiry: 0, allowed: true } },
    'permit2-allowance': { types: { EIP712Domain: D3, PermitSingle: fields('PermitDetails details', 'address spender', 'uint256 sigDeadline'), PermitDetails: fields('address token', 'uint160 amount', 'uint48 expiration', 'uint48 nonce') }, primaryType: 'PermitSingle',
      domain: { name: 'Permit2', chainId: 1, verifyingContract: P2 }, message: { details: { token: tok, amount: (2n ** 160n - 1n).toString(), expiration: 0, nonce: 0 }, spender: sp, sigDeadline: 1900000000 } },
    'permit2-transfer': { types: { EIP712Domain: D3, PermitBatchTransferFrom: fields('TokenPermissions[] permitted', 'address spender', 'uint256 nonce', 'uint256 deadline'), TokenPermissions: fields('address token', 'uint256 amount') }, primaryType: 'PermitBatchTransferFrom',
      domain: { name: 'Permit2', chainId: 1, verifyingContract: P2 }, message: { permitted: [{ token: tok, amount: '1000000' }, { token: P2, amount: '5' }], spender: sp, nonce: 1, deadline: 1900000000 } },
  };
  const got = Object.fromEntries(Object.entries(cases).map(([k, t]) => [k, C.permitOf(T.normalizeTyped(t))]));
  ok(got.erc2612?.kind === 'erc2612' && got.erc2612.unlimited && got.erc2612.token === tok && got.erc2612.spender === sp && got.erc2612.deadline === '0', 'ERC-2612: token from the domain, spender, an unlimited amount and a zero deadline are read');
  ok(got.dai?.kind === 'dai' && got.dai.allowed === true && got.dai.expiry === '0', "DAI's permit: allowed and expiry are read");
  ok(got['permit2-allowance']?.kind === 'permit2-allowance' && got['permit2-allowance'].items[0].unlimited && got['permit2-allowance'].items[0].expiration === '0', 'Permit2 allowance: the uint160 maximum counts as unlimited; expiration 0 is read');
  ok(got['permit2-transfer']?.kind === 'permit2-transfer' && got['permit2-transfer'].items.length === 2 && got['permit2-transfer'].items[0].amount === '1000000' && !got['permit2-transfer'].items[0].unlimited, 'Permit2 batch transfer: every token and amount is read');
  const fake = T.normalizeTyped({ ...cases['permit2-allowance'], domain: { ...cases['permit2-allowance'].domain, verifyingContract: sp } });
  ok(C.permitOf(fake)?.lookalike === true && T.permitSummary(fake) === null, 'the Permit2 shape under another contract is flagged as a look-alike on the phone and not summarised by the CLI');
  ok(Object.keys(cases).every((k) => T.permitSummary(T.normalizeTyped(cases[k]))?.spender === sp), 'the CLI summarises the same four permits');

  // The calldata digest Trezor Safe 5 and 7 show: keccak256(uint256 length, data), checked with viem's encoder.
  const { keccak256, encodePacked } = await import('viem');
  ok(['0xa9059cbb' + '00'.repeat(64), '0x01', '0x' + 'ab'.repeat(5000)].every((d) => C.calldataDigest(d) === keccak256(encodePacked(['uint256', 'bytes'], [BigInt((d.length - 2) / 2), d]))), 'the ERC-8213 data digest is keccak256 of the length as 32 bytes and the data');
  // Rejections: an empty Safe transaction to the Safe itself.
  const rej = { to: safe13, value: '0', data: '0x', operation: 0, nonce: '5' };
  ok(C.isRejection(safe13, rej) && !C.isRejection(safe13, { ...rej, value: '1' }) && !C.isRejection(safe13, { ...rej, data: '0x00' }) && !C.isRejection(safe13, { ...rej, to: sp }) && !C.isRejection(safe13, { ...rej, operation: 1 }), 'a rejection is recognised only in its exact form');
}
// The verifier's folder address, worked out by web/ipfs.mjs, against ipfs-unixfs-importer 17.1.1 with kubo's
// CIDv1 settings (raw leaves, 256 KiB pieces, balanced, 174 links). The reference addresses were made once with
// that package; it is not a dependency here. Folders of three files, the largest just under, at and over one block.
{
  console.log('\nIPFS address: split files as the reference importer splits them');
  const { packFolder } = await import('../web/ipfs.mjs'); const { mkdtempSync, writeFileSync } = await import('node:fs'); const { tmpdir } = await import('node:os');
  const bytes = (n, seed) => { const out = Buffer.alloc(n); let at = 0, k = 0; while (at < n) { const h = createHash('sha256').update(`${seed}:${k++}`).digest(); h.copy(out, at); at += h.length; } return out; };
  const REF = { 'just under one block': [262143, 'bafybeiane5onveb2h6un5tolag5v3x3ucgrroy5rhaq26mutgvbl6o4rna'], 'exactly one block': [262144, 'bafybeiarekdm4d4tb7h3z5khqks2mghoug2lynqxmuwz3dllobkiib4vae'],
    'one byte over': [262145, 'bafybeiestlh4a5x4r3uvpra6pnhx74au2wowitq2igan55dg3nctxfoflq'], 'two blocks and a bit': [2 * 262144 + 1000, 'bafybeihnfxcobhw7c4ayp3pcuzd7y2woy4765leaoqxngj74qpwwjmmjum'],
    'five blocks': [5 * 262144 + 7, 'bafybeiel7dg3wazjtpfbmhc2x3nv3ftcdyy3sjvc6agpwytunf7rwe377u'] };
  for (const [label, [n, want]] of Object.entries(REF)) {
    const dir = mkdtempSync(join(tmpdir(), 'cs-ipfs-')); writeFileSync(join(dir, 'index.html'), bytes(n, label)); writeFileSync(join(dir, 'sw.js'), bytes(2205, 'sw')); writeFileSync(join(dir, 'icon-512.png'), bytes(8092, 'icon'));
    ok(packFolder(dir).cid === want, `${label} (${n} bytes)`);
  }
  // In one block the address does not depend on the piece size, so it cannot differ from what the pinning service builds.
  const page = new URL('../web/dist/verify/index.html', import.meta.url);
  const { existsSync } = await import('node:fs');
  if (existsSync(page)) { const size = statSync(page).size; ok(size <= 262144, `the built verifier fits one IPFS block: ${size} of 262144 bytes`); }
}
// Transaction types 0, 1, 2 and 4. cast builds and signs each one with a throwaway key made for this run; the
// verifier's signing hash must equal the hash of cast's unsigned bytes and recover the key's address from cast's
// signature. For type 4 the verifier must also recover who signed each authorization.
{
  console.log('\ntransaction types: the verifier agrees with cast on types 0, 1, 2 and 4');
  const { privateKeyToAccount, generatePrivateKey } = await import('viem/accounts');
  const { sign } = await import('viem/accounts');
  const key = generatePrivateKey(); const me = privateKeyToAccount(key).address; // never printed, never saved
  const dead = '0x000000000000000000000000000000000000dEaD', delegate = '0x63c0c19a282a1B52b07dD5a65b58948A07DAE32B';
  const al = [{ address: dead, storageKeys: ['0x' + '00'.repeat(31) + '01', '0x' + 'ab'.repeat(32)] }];
  const decode = (raw) => { let t = JSON.parse(cast('decode-transaction', raw, '--json')); return typeof t === 'string' ? JSON.parse(t) : t; };
  const toBundle = (t, chainId) => {
    const b = { v: 1, kind: 'tx', chainId, from: getAddress(t.signer), to: t.to ? getAddress(t.to) : null, value: dec(t.value), data: t.input, nonce: dec(t.nonce), gasLimit: dec(t.gas) };
    const ty = Number(t.type); if (ty !== 2) b.type = ty;
    if (ty === 0 || ty === 1) b.gasPrice = dec(t.gasPrice); else { b.maxFeePerGas = dec(t.maxFeePerGas); b.maxPriorityFeePerGas = dec(t.maxPriorityFeePerGas); }
    if (ty === 1 || (t.accessList || []).length) b.accessList = (t.accessList || []).map((e) => ({ address: getAddress(e.address), storageKeys: e.storageKeys }));
    if (ty === 4) b.authorizationList = t.authorizationList.map((a) => ({ chainId: dec(a.chainId), address: getAddress(a.address), nonce: dec(a.nonce), yParity: Number(a.yParity), r: '0x' + BigInt(a.r).toString(16).padStart(64, '0'), s: '0x' + BigInt(a.s).toString(16).padStart(64, '0') }));
    return C.validateBundle(b);
  };
  const auth = (chain, nonce) => cast('wallet', 'sign-auth', '--private-key', key, '--chain', String(chain), '--nonce', String(nonce), delegate);
  const cases = [ // label, chain, extra mktx arguments
    ['type 0 (legacy, EIP-155) on Ethereum', 1, ['--legacy', '--gas-price', '2000000000']],
    ['type 0 on a chain id over four bytes', 1099511627779, ['--legacy', '--gas-price', '7']],
    ['type 1 (access list)', 10, ['--legacy', '--gas-price', '2000000000', '--access-list', JSON.stringify(al)]],
    ['type 2 (EIP-1559)', 8453, ['--gas-price', '50000000', '--priority-gas-price', '1000000']],
    ['type 2 with an access list', 1, ['--gas-price', '50000000', '--priority-gas-price', '1000000', '--access-list', JSON.stringify(al)]],
    ['type 4 (set code), two authorizations', 1, ['--gas-price', '50000000', '--priority-gas-price', '1000000', '--auth', auth(1, 8), '--auth', auth(0, 9)]],
  ];
  const signedOf = {};
  for (const [label, chain, extra] of cases) {
    try {
      const common = ['--chain', String(chain), '--nonce', '7', '--gas-limit', '90000', '--value', '1000', ...extra, dead, 'transfer(address,uint256)', dead, '5'];
      const unsigned = cast('mktx', '--raw-unsigned', '--from', me, ...common); const signed = cast('mktx', '--private-key', key, ...common);
      const t = decode(signed); const b = toBundle(t, chain); signedOf[label] = { signed, b, t };
      const h = C.txSigningHash(b);
      ok(h === cast('keccak', unsigned) && (await recoverAddress({ hash: h, signature: { r: t.r, s: t.s, yParity: t.yParity !== undefined ? Number(t.yParity) : Number((BigInt(t.v) - 35n) % 2n) } })) === me,
        `${label}: signing hash equals cast's and recovers the signer`);
    } catch (e) { ok(false, `${label}: ${e.message.split('\n')[0]}`); }
  }
  const t4 = signedOf['type 4 (set code), two authorizations'];
  if (t4) {
    const a = await C.authorities(t4.b);
    ok(a.length === 2 && a.every((x) => x.authority === me && x.delegate === delegate), 'type 4: every authority is recovered from its authorization');
    ok(a[0].notes.length === 0 && a[1].notes.some((n) => /every chain/.test(n)), 'type 4: an authorization for every chain is called out');
    const other = await C.authorities({ ...t4.b, authorizationList: [{ ...t4.b.authorizationList[0], chainId: '5' }] });
    ok(other[0].authority !== me && other[0].notes.some((n) => /chain 5/.test(n)), 'type 4: a changed authorization recovers someone else and is flagged for the other chain');
    const high = await C.authorities({ ...t4.b, authorizationList: [{ ...t4.b.authorizationList[0], s: '0x' + 'ff'.repeat(32) }] });
    ok(high[0].authority === null && high[0].notes.length, 'type 4: a high-s signature is called invalid');
  }
  const refuse = (b, what) => { let r = false; try { C.validateBundle(b); } catch { r = true; } ok(r, 'refused: ' + what); };
  const t0 = signedOf['type 0 (legacy, EIP-155) on Ethereum']?.b, t2 = signedOf['type 2 (EIP-1559)']?.b;
  if (t0 && t2 && t4) {
    refuse({ ...t0, maxFeePerGas: '1' }, 'a legacy bundle with a max fee');
    refuse({ ...t0, accessList: [] }, 'a legacy bundle with an access list');
    refuse({ ...t0, type: 1 }, 'type 1 without an access list');
    refuse({ ...t2, type: 3 }, 'an unknown type (3, blobs)');
    refuse({ ...t2, type: '2' }, 'a type given as text');
    refuse({ ...t2, gasPrice: '1' }, 'a type 2 bundle with a gas price');
    refuse({ ...t2, authorizationList: t4.b.authorizationList }, 'authorizations on a type 2 bundle');
    refuse({ ...t4.b, to: null }, 'a set-code transaction that creates a contract');
    refuse({ ...t4.b, authorizationList: [] }, 'a set-code transaction with no authorization');
    refuse({ ...t4.b, authorizationList: [{ ...t4.b.authorizationList[0], note: 'x' }] }, 'an authorization with an extra field');
    refuse({ ...t2, accessList: [{ address: dead, storageKeys: ['0x01'] }] }, 'an access list with a short storage key');
    ok(C.txSigningHash({ ...t2, type: 2 }) === C.txSigningHash(t2) && C.txSigningHash({ ...t2, accessList: [] }) === C.txSigningHash(t2), 'type 2 written out, or with an empty access list, hashes the same as before');
  }

  console.log('\nafter signing: the result must equal the staged transaction, legacy ones included');
  const { sameAsStaged } = await import('../cli/csign.mjs');
  if (t0 && t2 && t4) {
    const s0 = signedOf['type 0 (legacy, EIP-155) on Ethereum'].signed, s2 = signedOf['type 2 (EIP-1559)'].signed;
    ok(sameAsStaged(s0, t0) && sameAsStaged(s2, t2) && sameAsStaged(t4.signed, t4.b), 'each signed transaction equals its bundle');
    ok(!sameAsStaged(s0, { ...t0, gasPrice: '2000000001' }), 'a legacy transaction with another gas price is refused');
    ok(!sameAsStaged(s0, { ...t0, chainId: 5 }), 'a legacy transaction signed for another chain is refused');
    ok(!sameAsStaged(s0, { ...t2, ...t0, type: undefined, maxFeePerGas: '2000000000', maxPriorityFeePerGas: '2000000000' }), 'a legacy transaction is refused where an EIP-1559 one was staged');
    ok(!sameAsStaged(s2, { ...t2, type: 0, gasPrice: t2.maxFeePerGas }), 'an EIP-1559 transaction is refused where a legacy one was staged');
    // A legacy transaction without the chain id (before EIP-155) can be replayed on any chain: refused even when every other field matches.
    const six = [C.hexToBytes('0x07'), C.hexToBytes(BigInt(t0.gasPrice).toString(16).padStart(8, '0')), C.hexToBytes('0x015f90'), C.hexToBytes(dead), C.hexToBytes('0x03e8'), C.hexToBytes(t0.data)];
    const sig = await sign({ hash: C.keccak(C.rlp(six)), privateKey: key });
    const pre = C.bytesToHex(C.rlp([...six, Uint8Array.of(27 + sig.yParity), C.hexToBytes(BigInt(sig.r).toString(16).padStart(64, '0')), C.hexToBytes(BigInt(sig.s).toString(16).padStart(64, '0'))]));
    ok(decode(pre).signer.toLowerCase() === me.toLowerCase() && !sameAsStaged(pre, t0), 'a legacy transaction without the chain id in its signature is refused');
    const flipped = { ...t4.b, authorizationList: [t4.b.authorizationList[1], t4.b.authorizationList[0]] };
    ok(!sameAsStaged(t4.signed, flipped) && !sameAsStaged(t4.signed, { ...t4.b, authorizationList: [t4.b.authorizationList[0]] }), 'a set-code transaction with other authorizations is refused');
  }

  console.log('\nlegacy transactions on the Ledger path');
  const L = await import('../cli/ledger.mjs');
  for (const label of ['type 0 (legacy, EIP-155) on Ethereum', 'type 0 on a chain id over four bytes']) {
    const x = signedOf[label]; if (!x) continue;
    const common = ['--chain', String(x.b.chainId), '--nonce', '7', '--gas-limit', '90000', '--value', '1000', '--legacy', '--gas-price', x.b.gasPrice, dead, 'transfer(address,uint256)', dead, '5'];
    const unsigned = cast('mktx', '--raw-unsigned', '--from', me, ...common);
    // What the app answers: one byte, from at most the first four bytes of the chain id (app-ethereum, ui_common_sign_tx.c).
    let ih = BigInt(x.b.chainId).toString(16); if (ih.length % 2) ih = '0' + ih; const idb = C.hexToBytes(ih);
    const top = idb.slice(0, 4).reduce((n, v) => n * 256n + BigInt(v), 0n); const parity = Number((BigInt(x.t.v) - 35n) % 2n);
    const vByte = Number((top * 2n + 35n + BigInt(parity)) % 256n);
    const r = Buffer.from(BigInt(x.t.r).toString(16).padStart(64, '0'), 'hex'), sg = Buffer.from(BigInt(x.t.s).toString(16).padStart(64, '0'), 'hex');
    ok(L.withSignature(unsigned, vByte, r, sg) === x.signed, `${label}: the device's one-byte answer gives cast's signed transaction`);
  }
  {
    const path = "m/44'/60'/0'/0/0"; let fine = true; let checked = 0;
    for (let n = 0; n < 420; n++) {
      const raw = C.bytesToHex(C.rlp([C.hexToBytes('0x07'), C.hexToBytes('0x77359400'), C.hexToBytes('0x5208'), C.hexToBytes(dead), new Uint8Array(0), new Uint8Array(n).fill(0xab), C.hexToBytes('0x0a5b8c'), new Uint8Array(0), new Uint8Array(0)]));
      const ms = L.signApdus(path, raw); const tx = Buffer.from(raw.slice(2), 'hex'); const tail = L.rlpItems(tx)[6].start;
      let at = -L.pathBytes(path).length; const cuts = ms.map((m) => (at += m.length - 5)); checked++;
      if (!(Buffer.concat(ms.map((m) => m.subarray(5))).equals(Buffer.concat([L.pathBytes(path), tx])) && ms.every((m) => m.length - 5 <= 255) && cuts.slice(0, -1).every((c) => c < tail))) fine = false;
    }
    ok(fine, `legacy: pieces join to the transaction, none ends inside chain id, 0, 0 (${checked} lengths)`);
    let threw = false; try { L.signApdus(path, signedOf['type 4 (set code), two authorizations']?.signed || '0x04'); } catch { threw = true; } ok(threw, 'a set-code transaction is not sent to the Ledger');
  }
}
// Chains: every chain the command knows is known to the phone by the same id, has nodes, and its Safe service name is
// one checked against Safe's service. The network part asks each node and each service which chain it is on.
{
  console.log('\nchains');
  const { CHAINS: CLI } = await import('../cli/csign.mjs');
  const SAFE = { 1: 'eth', 8453: 'base', 56: 'bnb', 196: 'okb', 42424242: 'genlayer', 42161: 'arb1', 10: 'oeth', 137: 'pol', 100: 'gno', 43114: 'avax', 59144: 'linea', 534352: 'scr', 324: 'zksync',
    42220: 'celo', 5000: 'mantle', 146: 'sonic', 130: 'unichain', 480: 'wc', 80094: 'berachain', 57073: 'ink', 143: 'monad',
    11155111: 'sep', 84532: 'basesep' }; // checked 19 Dec 2026; the testnets 20 Dec 2026
  const ids = Object.values(CLI).map((c) => c.id);
  ok(new Set(ids).size === ids.length, `${ids.length} chains, no id twice`);
  ok(Object.entries(CLI).every(([k, c]) => C.CHAINS[c.id]?.name && C.CHAINS[c.id].rpc.length), 'the phone knows every chain by name, with nodes to read from');
  ok(Object.entries(CLI).every(([k, c]) => c.safe === (SAFE[c.id] ?? null)), "every chain's Safe service name is one checked against Safe's service");
  ok(Object.entries(CLI).every(([k, c]) => c.rpc.length >= 2 || k === 'genlayer') && Object.values(CLI).every((c) => /^\d/.test(String(c.maxFee)) && /^\d/.test(String(c.tip))), 'two nodes per chain (the GenLayer chain has one public node), and default fees');
  const ask = async (url, body) => { for (let i = 0; i < 2; i++) { try { const r = await fetch(url, body ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(15000) } : { signal: AbortSignal.timeout(15000) }); if (r.ok) return await r.json(); } catch { /* again */ } await new Promise((r) => setTimeout(r, 1500)); } return null; };
  const quiet = [];
  for (const [k, c] of Object.entries(CLI)) {
    const urls = [...new Set([...c.rpc, ...(C.CHAINS[c.id]?.rpc || [])])];
    const got = await Promise.all(urls.map((u) => ask(u, { jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] })));
    const wrong = urls.filter((u, i) => got[i]?.result && Number(BigInt(got[i].result)) !== c.id); urls.forEach((u, i) => { if (!got[i]?.result) quiet.push(u); });
    const svc = c.safe ? await ask(`https://api.safe.global/tx-service/${c.safe}/api/v1/about/ethereum-rpc/`) : null; if (c.safe && !svc) quiet.push(`Safe service ${c.safe}`);
    ok(!wrong.length && (!svc || svc.chain_id === c.id), `${k} (${c.id}): ${urls.length - wrong.length} node${urls.length === 1 ? '' : 's'}${c.safe ? `, Safe service ${c.safe}` : ''} on the right chain` + (wrong.length ? ': WRONG ' + wrong.join(', ') : '') + (svc && svc.chain_id !== c.id ? ` service says ${svc.chain_id}` : ''));
  }
  if (quiet.length) { unread += quiet.length; console.log('  (no answer, so not checked: ' + quiet.join(', ') + ')'); }
  const { spawnSync } = await import('node:child_process'); const cli = fileURLToPath(new URL('../cli/csign.mjs', import.meta.url));
  const run = (...a) => spawnSync(process.execPath, [cli, 'stage', 'tx', '--from', '0x0000000000000000000000000000000000000001', ...(a.includes('--create') ? [] : ['--to', '0x0000000000000000000000000000000000000002']), ...a], { encoding: 'utf8' });
  const r1 = run('--chain', '12345');
  ok(r1.status === 1 && /--chain <id> --rpc-url/.test(r1.stderr), 'an unknown chain without --rpc-url is refused, with the way to name one');
  const r2 = run('--chain', '5', '--rpc-url', 'https://ethereum-rpc.publicnode.com');
  ok(r2.status === 1 && /not on chain 5/.test(r2.stderr), 'a node on another chain than the one named is refused');
  const r3 = run('--chain', 'zksync', '--create', '--data', '0x6080');
  ok(r3.status === 1 && /--create is not handled on zksync/.test(r3.stderr), '--create is refused on zkSync Era');
  // Testnets: named on the phone as testnets everywhere the chain is named, listed apart by the command, found by name and by id.
  const tests = Object.entries(CLI).filter(([, c]) => c.testnet);
  ok(JSON.stringify(tests.map(([k, c]) => [k, c.id])) === JSON.stringify([['sepolia', 11155111], ['base-sepolia', 84532]]), 'the testnets are sepolia (11155111) and base-sepolia (84532)');
  ok(Object.values(CLI).every((c) => /\(testnet\)$/.test(C.CHAINS[c.id].name) === !!c.testnet), 'the phone names a chain "(testnet)" exactly when it is a testnet');
  ok(C.CHAINS[84532].name === 'Base Sepolia (testnet)' && C.CHAINS[11155111].name === 'Ethereum Sepolia (testnet)' && C.CHAINS[84532].coin === 'Sepolia ETH', 'Base Sepolia and Ethereum Sepolia are named so on the phone, with Sepolia ETH as their coin');
  { const src = readFileSync(fileURLToPath(new URL('../web/src/main.js', import.meta.url)), 'utf8'); // the page names a chain only through CHAINS[..].name
    const names = src.match(/CHAINS\[[^\]]+\]\??\.[a-z]+/g) || [];
    ok(names.length >= 3 && /const chain = C\.CHAINS\[b\.chainId\]; const chainName = chain \? chain\.name/.test(src) && names.every((x) => /\.(name|coin|rpc)$/.test(x)) && !/'(Base|Ethereum|Sepolia)\b/.test(src), `the page names a chain only by its name in the list (${names.filter((x) => x.endsWith('.name')).length} places), never by a name of its own`); }
  const help = spawnSync(process.execPath, [cli], { encoding: 'utf8' }).stdout;
  ok(/^chains: eth, base,/m.test(help) && /^testnets: sepolia, base-sepolia$/m.test(help) && !/^chains: .*sepolia/m.test(help), '`csign` without arguments lists the testnets on their own line');
  const r4 = run('--chain', 'goerli');
  ok(r4.status === 1 && /testnets: sepolia, base-sepolia/.test(r4.stderr), 'an unknown name is refused with the testnets listed apart');
  const { mkdtempSync: tmpHome } = await import('node:fs'); const { tmpdir: tmpRoot } = await import('node:os'); const home = tmpHome(join(tmpRoot(), 'cs-home-'));
  for (const [name, id] of [['base-sepolia', 84532], ['84532', 84532], ['sepolia', 11155111], ['11155111', 11155111]]) {
    const r = spawnSync(process.execPath, [cli, 'stage', 'tx', '--from', '0x0000000000000000000000000000000000000001', '--to', '0x0000000000000000000000000000000000000002', '--chain', name], { encoding: 'utf8', env: { ...process.env, COUNTERSIGN_HOME: home } }); // nothing is signed
    ok(r.status === 0 && new RegExp(`tx on ${id === 84532 ? 'base-sepolia' : 'sepolia'},`).test(r.stdout), `--chain ${name} stages on ${id === 84532 ? 'base-sepolia' : 'sepolia'}` + (r.status ? ': ' + r.stderr.trim().split('\n').pop() : ''));
  }
}
// Trezor route (cli/trezor.mjs). Nothing here reaches a device: a stand-in trezorctl on the PATH answers in the
// formats trezorctl prints (python/src/trezorlib/cli/ethereum.py: sign-tx returns "Signed raw transaction:\n0x…",
// the signing commands return {address, signature}; -j prints them as JSON), and a stand-in pgrep says whether
// Trezor Suite is running. Signed results come from throwaway keys made for this run and never published.
{
  console.log('\nTrezor route');
  const T = await import('../cli/trezor.mjs');
  const { spawnSync } = await import('node:child_process');
  const { mkdtempSync, writeFileSync, chmodSync, mkdirSync, existsSync } = await import('node:fs'); const { tmpdir } = await import('node:os');
  const { generatePrivateKey, privateKeyToAccount, sign } = await import('viem/accounts');
  const P0 = "m/44'/60'/0'/0/0";
  ok(T.defaultPath({}) === P0 && T.defaultPath({ 'mnemonic-index': 3 }) === "m/44'/60'/0'/0/3" && T.defaultPath({ path: "m/44'/60'/2'/0/0" }) === "m/44'/60'/2'/0/0", "paths: Trezor's own numbering, m/44'/60'/0'/0/n");
  { let threw = false; try { T.defaultPath({ path: "m/44'/x" }); } catch { threw = true; } ok(threw, 'a malformed path is refused'); }
  const to = getAddress('0x' + 'ab'.repeat(20));
  const b0 = { chainId: 8453, to, value: '1', data: '0x', nonce: '0', gasLimit: '21000', maxFeePerGas: '100000000', maxPriorityFeePerGas: '1000000' };
  ok(JSON.stringify(T.signTxArgs(b0, P0)) === JSON.stringify(['-j', 'ethereum', '-a', 'sign-tx', '-c', '8453', '-n', P0, '-e', '2', '-i', '0', '-g', '21000', '--max-gas-fee', '100000000', '--max-priority-fee', '1000000', '--', to, '1']), 'sign-tx: every EIP-1559 field as staged, definitions fetched, no data');
  const call = T.signTxArgs({ ...b0, data: '0xa9059cbb' + '00'.repeat(64) }, P0, { definitions: false });
  ok(!call.includes('-a') && call[call.indexOf('-d') + 1] === '0xa9059cbb' + '00'.repeat(64) && call.at(-3) === '--', 'sign-tx: a call carries its data; without definitions there is no -a');
  ok(T.signTxArgs({ ...b0, to: null, data: '0x6080' }, P0).at(-2) === '', 'sign-tx: a contract creation has an empty recipient');
  { let threw = false; try { T.signTxArgs({ ...b0, value: '1e18' }, P0); } catch { threw = true; } ok(threw, 'sign-tx: a field that is not a whole number is refused'); }
  ok(JSON.stringify(T.signTypedDataArgs(P0, '/t/typed.json')) === JSON.stringify(['-j', 'ethereum', 'sign-typed-data', '-n', P0, '/t/typed.json']), 'sign-typed-data command');
  ok(JSON.stringify(T.signTypedDataHashArgs(P0, '0x' + '11'.repeat(32), null)) === JSON.stringify(['-j', 'ethereum', 'sign-typed-data-hash', '-n', P0, '--', '0x' + '11'.repeat(32), '']), 'sign-typed-data-hash command; no message hash is an empty argument');
  ok(JSON.stringify(T.signMessageArgs(P0, '-hello')) === JSON.stringify(['-j', 'ethereum', 'sign-message', '-n', P0, '--', '-hello']), 'sign-message: the text comes after --, so it is never read as an option');
  ok(T.helperArgs('0x' + 'cd'.repeat(32), ['x'])[3] === 'cd'.repeat(32), 'message-hash helper gets the hash without 0x');
  { const { maxFeePerGas, maxPriorityFeePerGas, ...rest } = b0; const legacy = { ...rest, type: 0, gasPrice: '100000000' };
    ok(JSON.stringify(T.signTxArgs(legacy, P0)) === JSON.stringify(['-j', 'ethereum', '-a', 'sign-tx', '-c', '8453', '-n', P0, '-i', '0', '-g', '21000', '-G', '100000000', '--', to, '1']), 'sign-tx, legacy: gas price, no -e 2 and no EIP-1559 fees');
    const refuses = (b) => { try { T.signTxArgs(b, P0); return false; } catch { return true; } };
    ok(refuses({ ...b0, type: 4 }) && refuses({ ...legacy, type: 1, accessList: [] }) && refuses({ ...b0, accessList: [{ address: to, storageKeys: [] }] }) && refuses({ ...legacy, gasPrice: undefined }), 'sign-tx: set-code, access-list and incomplete legacy transactions are refused'); }
  // Recorded output shapes.
  const raw = '0x02f86d' + 'ab'.repeat(100);
  ok(T.parseSignedTx(JSON.stringify(`Signed raw transaction:\n${raw}`)) === raw && T.parseSignedTx(`Please confirm action on your Trezor device.\nSigned raw transaction:\n${raw.toUpperCase().replace('0X', '0x')}\n`) === raw, 'signed transaction read from JSON and from plain output');
  { let threw = false; try { T.parseSignedTx('Transaction published with ID: 0x12'); } catch { threw = true; } ok(threw, 'output with no signed transaction is refused'); }
  const sig = '0x' + '12'.repeat(64) + '1b'; const addr = getAddress('0x' + 'cd'.repeat(20));
  ok(T.parseSignature(JSON.stringify({ address: addr, signature: sig }, null, 4)).signature === sig && T.parseSignature(`address: ${addr}\nsignature: ${sig}\n`).address === addr, 'signature read from JSON and from plain output');
  { let threw = false; try { T.parseSignature(JSON.stringify({ address: addr, signature: sig.slice(0, -2) })); } catch { threw = true; } ok(threw, 'a signature of the wrong length is refused'); }
  ok(T.parseAddress(JSON.stringify(addr)) === addr, 'address read from JSON');
  const s7 = T.modelOf({ internal_model: 'T3W1', model: 'Safe 7', major_version: 2, minor_version: 13, patch_version: 2 }), one = T.modelOf({ model: '1' }), mt = T.modelOf({ internal_model: 'T2T1' });
  ok(s7.name === 'Safe 7' && s7.dataDigest && s7.firmware === '2.13.2' && one.one && !one.dataDigest && mt.name === 'Model T' && !mt.dataDigest, 'models: Safe 7 shows a data digest, Model T does not, Model One is told apart');
  ok(/Quit Trezor Suite/.test(T.explain('Failed to connect: DeviceIsBusy (<usb1.USBDevice bus 1>)')) && /Quit Trezor Suite/.test(T.explain('LIBUSB_ERROR_ACCESS')), 'a busy device is put as: quit Trezor Suite');
  ok(/no Trezor found/.test(T.explain('Error: No Trezor device found')) && /rejected on the Trezor/.test(T.explain('Error: ActionCancelled: Cancelled')) && /different message hash/.test(T.explain('Error: DataError: Message hash mismatch'))
    && /data\.trezor\.io/.test(T.explain('requests.exceptions.ConnectionError: HTTPSConnectionPool(host=\'data.trezor.io\')')) && T.explain('something else') === null, 'other failures in words; an unknown one is left as trezorctl said it');
  const hex = (s) => '0x' + Buffer.from(s, 'utf8').toString('hex');
  ok(T.messageText(hex('Sign in to example.org')) === 'Sign in to example.org' && T.messageText('0xff00') === null && T.messageText(hex('e\u0301')) === null && T.messageText(hex('a\0b')) === null, 'messages: plain text passes; bytes trezorctl would change or cannot pass are refused');
  ok(/digest at the end/.test(T.txNote({ ...b0, data: '0x12345678' }, s7)) && /pages the data in hex/.test(T.txNote({ ...b0, data: '0x12345678' }, mt)) && /recipient, amount and maximum fee/.test(T.txNote(b0, s7))
    && /token transfer/.test(T.txNote({ ...b0, data: '0xa9059cbb' + '00'.repeat(64) }, s7)) && /EIP-712 domain hash/.test(T.typedNote(one)) && /Confirm message hash/.test(T.typedNote(s7, { messageHash: true })), 'what to compare follows the model');
  // The helper that adds the message hash: it must load with the installed trezorlib. --version reaches no device.
  const real = T.which(); const py = real && T.pythonOf(real);
  if (py) { const r = spawnSync(py, T.helperArgs('0x' + '00'.repeat(32), ['--version']), { encoding: 'utf8' }); ok(r.status === 0 && /\d+\.\d+/.test(r.stdout), `message-hash helper loads with the installed trezorlib (${r.stdout.trim()})`);
    // With the library's signing function stubbed, the call trezorctl makes must carry the hash.
    const code = 'import trezorlib.ethereum as E\nE.sign_typed_data = lambda *a, **k: k\n' + T.HASH_HELPER.replace(/from trezorlib\.cli\.trezorctl import cli\nsys\.exit\(cli\(\)\)$/, 'from trezorlib.cli import ethereum as C\nprint(C.ethereum.sign_typed_data(None, [], {})["show_message_hash"].hex())');
    const h = spawnSync(py, ['-I', '-c', code, 'ab'.repeat(32)], { encoding: 'utf8' });
    ok(h.stdout.trim() === 'ab'.repeat(32), 'the helper hands the message hash to the call trezorctl makes'); }
  else console.log('  (skipped: no Python trezorctl installed for the helper check)');

  // The whole flow through csign, with stand-ins. trezorctl, pgrep and cast's --trezor never reach a device.
  const work = mkdtempSync(join(tmpdir(), 'cs-trezor-')); const log = join(work, 'log');
  const castPath = execFileSync('sh', ['-c', 'command -v cast'], { encoding: 'utf8' }).trim();
  const bin = join(work, 'bin'), bare = join(work, 'bare'); mkdirSync(bin); mkdirSync(bare);
  const put = (f, text) => { writeFileSync(f, text); chmodSync(f, 0o755); };
  put(join(bin, 'trezorctl'), `#!${process.execPath}
const fs = require('fs'); const a = process.argv.slice(2), e = process.env;
fs.appendFileSync(e.FAKE_LOG, JSON.stringify({ a, sid: e.TREZOR_SESSION_ID || null }) + '\\n');
if (a[0] === '--version') { console.log('trezorctl, version 0.20.2'); process.exit(0); }
if (e.FAKE_DELAY && a.some((x) => x.startsWith('sign'))) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Number(e.FAKE_DELAY)); // the person reading
if (e.FAKE_MODE === 'hang' && a.some((x) => x.startsWith('sign'))) { setTimeout(() => process.exit(1), 20000); return; } // a device waiting for the person
if (e.FAKE_MODE === 'busy') { console.log('Failed to connect: DeviceIsBusy (<usb1.USBDevice>)'); process.exit(1); }
const out = (v) => console.log(JSON.stringify(v, null, 4));
if (a.includes('get-session')) out('c2Vzc2lvbg==');
else if (a.includes('get-features')) out({ internal_model: e.FAKE_MODEL || 'T3W1', major_version: 2, minor_version: 13, patch_version: 2 });
else if (a.includes('get-address')) out(e.FAKE_ADDRESS);
else if (a.includes('sign-tx')) { console.error('Please confirm action on your Trezor device.'); out('Signed raw transaction:\\n' + e.FAKE_SIGNED); }
else if (a.some((x) => x.startsWith('sign-typed-data')) || a.includes('sign-message')) out({ address: e.FAKE_ADDRESS, signature: e.FAKE_SIG });
else process.exit(2);
`);
  for (const d of [bin, bare]) {
    put(join(d, 'pgrep'), '#!/bin/sh\n[ -n "$FAKE_SUITE" ]\n');
    put(join(d, 'cast'), `#!/bin/sh\nfor a in "$@"; do if [ "$a" = "--trezor" ]; then echo "cast $*" >> "$FAKE_LOG"; echo "no Trezor here" >&2; exit 1; fi; done\nexec "${castPath}" "$@"\n`);
  }
  const home = join(work, 'home'); mkdirSync(join(home, 'bundles'), { recursive: true });
  const csign = fileURLToPath(new URL('../cli/csign.mjs', import.meta.url));
  const run = (rec, env = {}, extra = []) => {
    writeFileSync(join(home, 'bundles', rec.id + '.json'), JSON.stringify(rec)); writeFileSync(log, '');
    const r = spawnSync(process.execPath, [csign, 'sign', rec.id, '--trezor', '--no-publish', ...extra], { encoding: 'utf8', env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, COUNTERSIGN_HOME: home, FAKE_LOG: log, FAKE_SUITE: '', ...env } });
    const calls = readFileSync(log, 'utf8').trim().split('\n').filter(Boolean).map((l) => (l.startsWith('{') ? JSON.parse(l) : { cast: l }));
    const after = JSON.parse(readFileSync(join(home, 'bundles', rec.id + '.json'), 'utf8'));
    return { ...r, calls, kept: !!after.signed };
  };
  // A Safe owner signature: offline from end to end (no node is asked anything).
  const other = privateKeyToAccount(generatePrivateKey());
  const safe = getAddress('0x' + '5a'.repeat(20)); const Z = '0x0000000000000000000000000000000000000000';
  const st = { to, value: '1000', data: '0x', operation: 0, safeTxGas: '0', baseGas: '0', gasPrice: '0', gasToken: Z, refundReceiver: Z, nonce: '7' };
  const hs = C.safeHashes(8453, safe, st);
  const safeRec = () => ({ id: hs.safeTxHash.slice(2, 14), hash: hs.safeTxHash, bundle: { v: 1, kind: 'safe-sign', chainId: 8453, safe, signer: null, safeTx: st }, local: { chain: 'base', wallet: {} } });
  const keyA = generatePrivateKey(), keyB = generatePrivateKey(); const A = privateKeyToAccount(keyA);
  const sA = await sign({ hash: hs.safeTxHash, privateKey: keyA, to: 'hex' }), sB = await sign({ hash: hs.safeTxHash, privateKey: keyB, to: 'hex' });
  const recA = () => { const r = safeRec(); r.bundle.signer = A.address; return r; };
  {
    const r = run(recA(), { FAKE_ADDRESS: A.address, FAKE_SIG: sA });
    const signCall = r.calls.find((c) => c.a?.includes('sign-typed-data'));
    ok(r.status === 0 && r.kept && /from the expected owner/.test(r.stdout) && signCall?.a.slice(0, 5).join(' ') === `-j ethereum sign-typed-data -n ${P0}` && signCall.sid === 'c2Vzc2lvbg==', 'Safe owner signature: session, address check, typed data signed, signature checked and kept');
    ok(r.calls.findIndex((c) => c.a?.includes('get-address')) < r.calls.indexOf(signCall) && /domain fields/.test(r.stdout), 'the address is read before the device is asked to sign; the note says what the Trezor shows');
  }
  {
    const r = run(recA(), { FAKE_ADDRESS: A.address, FAKE_SIG: sB });
    ok(r.status === 1 && !r.kept && /not from the expected owner/.test(r.stderr), 'a signature from another key is refused and not kept');
  }
  {
    const r = run(recA(), { FAKE_ADDRESS: A.address, FAKE_SIG: sA, FAKE_MODEL: 'T1B1' });
    const c = r.calls.find((x) => x.a?.includes('sign-typed-data-hash'));
    ok(r.status === 0 && r.kept && c && c.a.at(-2) === hs.domainHash && c.a.at(-1) === hs.messageHash && /EIP-712 domain hash/.test(r.stdout), 'Model One: signs by the domain and message hashes, which equal the verifier\'s');
  }
  {
    const r = run(recA(), { FAKE_ADDRESS: other.address, FAKE_SIG: sA });
    ok(r.status === 1 && !r.kept && /Wrong account, path or passphrase wallet/.test(r.stderr) && !r.calls.some((c) => c.a?.some((x) => x.startsWith('sign'))), 'a Trezor with another address at the path is refused before anything is signed');
  }
  {
    const r = run(recA(), { FAKE_MODE: 'busy' });
    ok(r.status === 1 && !r.kept && /Quit Trezor Suite/.test(r.stderr), 'a busy Trezor: told to quit Trezor Suite');
    const s = run(recA(), { FAKE_SUITE: '1', FAKE_ADDRESS: A.address, FAKE_SIG: sA });
    ok(s.status === 1 && !s.kept && /Trezor Suite is open/.test(s.stderr) && !s.calls.some((c) => c.a && c.a[0] !== '--version'), 'Trezor Suite running: stopped before the device is touched');
  }
  {
    // No trezorctl on the PATH: the note, then cast (here a stand-in that refuses).
    writeFileSync(join(home, 'bundles', recA().id + '.json'), JSON.stringify(recA())); writeFileSync(log, '');
    const r = spawnSync(process.execPath, [csign, 'sign', recA().id, '--trezor', '--no-publish'], { encoding: 'utf8', env: { ...process.env, PATH: `${bare}:/usr/bin:/bin`, COUNTERSIGN_HOME: home, FAKE_LOG: log } });
    ok(/trezorctl is not installed/.test(r.stdout) && /cast wallet sign --trezor/.test(readFileSync(log, 'utf8')) && r.status === 1, 'without trezorctl: a plain note, then cast');
  }
  // Typed data, a Safe message and a message: staged offline by csign itself, signed through the stand-in.
  {
    const cs = (...a) => spawnSync(process.execPath, [csign, ...a], { encoding: 'utf8', env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, COUNTERSIGN_HOME: home, FAKE_LOG: log } });
    const staged = (r) => { const id = /staged ([0-9a-f]{12})/.exec(r.stdout)?.[1]; return id ? JSON.parse(readFileSync(join(home, 'bundles', id + '.json'), 'utf8')) : null; };
    const sigOver = (h) => sign({ hash: h, privateKey: keyA, to: 'hex' });
    const tfile = join(work, 'typed.json');
    writeFileSync(tfile, JSON.stringify({ types: { EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }], Note: [{ name: 'text', type: 'string' }, { name: 'amount', type: 'uint256' }] },
      primaryType: 'Note', domain: { name: 'Example', chainId: 8453, verifyingContract: safe }, message: { text: 'hello', amount: 5 } }));
    const tr = staged(cs('stage', 'typed-data', '--signer', A.address, '--trezor', tfile));
    if (!tr) ok(false, 'typed data could not be staged for the Trezor checks');
    else {
      const th = C.typedHashes(tr.bundle.typed);
      let r = run(tr, { FAKE_ADDRESS: A.address, FAKE_SIG: await sigOver(tr.hash) });
      const c = r.calls.find((x) => x.a?.includes('sign-typed-data'));
      ok(r.status === 0 && r.kept && c?.a.slice(0, 5).join(' ') === `-j ethereum sign-typed-data -n ${P0}` && /domain fields/.test(r.stdout), 'typed data: trezorctl sign-typed-data with the staged file; the signature is checked and kept');
      r = run(tr, { FAKE_ADDRESS: A.address, FAKE_SIG: await sigOver(tr.hash), FAKE_MODEL: 'T1B1' });
      const h = r.calls.find((x) => x.a?.includes('sign-typed-data-hash'));
      ok(r.status === 0 && r.kept && h && h.a.at(-2) === th.domainHash && h.a.at(-1) === th.messageHash, 'typed data on a Model One: signed by the domain and message hashes the phone shows');
      r = run(tr, { FAKE_ADDRESS: A.address, FAKE_SIG: await sign({ hash: tr.hash, privateKey: keyB, to: 'hex' }) });
      ok(r.status === 1 && !r.kept && /not from the signer/.test(r.stderr), 'typed data: a signature from another key is refused and not kept');
    }
    // A Safe message: the SafeMessage around the inner hash, built as stage builds it (stage itself asks the Safe on chain).
    const TD = await import('../cli/typed.mjs'); const inner = TD.eip191Hash('0x' + Buffer.from('I agree', 'utf8').toString('hex'));
    const outer = TD.safeMessageTyped(8453, safe, inner); const oh = TD.typedHashes(outer);
    const sm = { id: oh.digest.slice(2, 14), hash: oh.digest, bundle: { v: 1, kind: 'safe-message', chainId: 8453, safe, signer: A.address, message: '0x' + Buffer.from('I agree', 'utf8').toString('hex') }, local: { chain: 'base', wallet: {} } };
    {
      const r = run(sm, { FAKE_ADDRESS: A.address, FAKE_SIG: await sigOver(oh.digest), FAKE_MODEL: 'T1B1' });
      const h = r.calls.find((x) => x.a?.includes('sign-typed-data-hash'));
      ok(r.status === 0 && r.kept && h && h.a.at(-2) === oh.domainHash && h.a.at(-1) === oh.messageHash && C.typedHashes(outer).digest === oh.digest, 'Safe message: the Trezor signs the SafeMessage; on a Model One by its two hashes');
    }
    const mr = staged(cs('stage', 'message', '--signer', A.address, '--trezor', '--text', 'Sign in to example.org'));
    if (!mr) ok(false, 'a message could not be staged for the Trezor checks');
    else {
      const r = run(mr, { FAKE_ADDRESS: A.address, FAKE_SIG: await sigOver(mr.hash) });
      const c = r.calls.find((x) => x.a?.includes('sign-message'));
      ok(r.status === 0 && r.kept && c && c.a.at(-1) === 'Sign in to example.org' && c.a.at(-2) === '--' && /the message text/.test(r.stdout), 'message: trezorctl sign-message with the text; the signature is checked and kept');
    }
    const br = staged(cs('stage', 'message', '--signer', A.address, '--trezor', '--hex', '0xff00fe'));
    if (br) {
      const r = run(br, { FAKE_ADDRESS: A.address, FAKE_SIG: sA });
      ok(r.status === 1 && !r.kept && /only as text/.test(r.stderr) && !r.calls.some((x) => x.a && x.a[0] !== '--version'), 'message bytes that are not text: refused before the Trezor is asked');
    } else ok(false, 'bytes could not be staged as a message');
  }
  // A set-code transaction: refused on a Trezor before anything is read or asked.
  {
    const acct = privateKeyToAccount(generatePrivateKey());
    const b = { v: 1, kind: 'tx', type: 4, chainId: 8453, from: acct.address, ...b0, authorizationList: [{ chainId: '8453', address: to, nonce: '1', yParity: 0, r: '0x' + '11'.repeat(32), s: '0x' + '22'.repeat(32) }] };
    const r = run({ id: 'c0de00000004', hash: '0x' + '00'.repeat(32), bundle: b, local: { chain: 'base', wallet: {} } }, { FAKE_ADDRESS: acct.address });
    ok(r.status === 1 && !r.kept && /cannot be signed on a Trezor/.test(r.stderr) && !r.calls.length, 'set-code transaction: refused on a Trezor, with no device call');
  }
  // A transaction: the nonce is read from Base (a fresh key has nonce 0), the rest is offline.
  {
    const key = generatePrivateKey(), acct = privateKeyToAccount(key);
    const b = { v: 1, kind: 'tx', chainId: 8453, from: acct.address, ...b0, data: '0x' };
    const txRec = () => ({ id: createHash('sha256').update(acct.address).digest('hex').slice(0, 12), hash: '0x' + '00'.repeat(32), bundle: b, local: { chain: 'base', wallet: {} } });
    const fields = { type: 'eip1559', chainId: 8453, nonce: 0, to, value: 1n, gas: 21000n, maxFeePerGas: 100000000n, maxPriorityFeePerGas: 1000000n };
    const right = await acct.signTransaction(fields), wrongValue = await acct.signTransaction({ ...fields, value: 2n });
    let r = run(txRec(), { FAKE_ADDRESS: acct.address, FAKE_SIGNED: right });
    if (/nonce|no answer|could not|fetch failed/i.test(r.stderr) && !r.calls.length) { unread++; ok(false, `transaction through trezorctl: the nonce read failed (${r.stderr.trim().split('\n').pop()})`); }
    else {
      const c = r.calls.find((x) => x.a?.includes('sign-tx'));
      ok(r.status === 0 && r.kept && /field by field/.test(r.stdout) && c && JSON.stringify(c.a) === JSON.stringify(T.signTxArgs(b, P0)), 'transaction: sign-tx with the staged fields; the result equals the staged transaction and is kept');
      r = run(txRec(), { FAKE_ADDRESS: acct.address, FAKE_SIGNED: wrongValue });
      ok(r.status === 1 && !r.kept && /differs from the staged one/.test(r.stderr), 'a signed transaction that differs from the staged one is refused and not kept');
      r = run(txRec(), { FAKE_ADDRESS: acct.address, FAKE_SIGNED: await privateKeyToAccount(generatePrivateKey()).signTransaction(fields) });
      ok(r.status === 1 && !r.kept && /differs from the staged one/.test(r.stderr), 'a transaction signed by another key is refused and not kept');
      // Legacy (type 0): gas price instead of the EIP-1559 fees; the result must carry the chain id (EIP-155).
      const { maxFeePerGas, maxPriorityFeePerGas, ...rest } = b; const lb = { ...rest, type: 0, gasPrice: '100000000' };
      const lrec = () => ({ ...txRec(), bundle: lb });
      r = run(lrec(), { FAKE_ADDRESS: acct.address, FAKE_SIGNED: await acct.signTransaction({ type: 'legacy', chainId: 8453, nonce: 0, to, value: 1n, gas: 21000n, gasPrice: 100000000n }) });
      const lc2 = r.calls.find((x) => x.a?.includes('sign-tx'));
      ok(r.status === 0 && r.kept && lc2 && lc2.a.includes('-G') && !lc2.a.includes('-e'), 'legacy transaction: sign-tx with the gas price; the result equals the staged transaction and is kept');
      r = run(lrec(), { FAKE_ADDRESS: acct.address, FAKE_SIGNED: await acct.signTransaction({ type: 'legacy', nonce: 0, to, value: 1n, gas: 21000n, gasPrice: 100000000n }) });
      ok(r.status === 1 && !r.kept && /differs from the staged one/.test(r.stderr), 'a legacy transaction signed without the chain id is refused and not kept');
    }
  }
  // Without a terminal (as here: run by a program) the QR goes to a page in a window. The stand-in opener keeps a
  // copy of the page and records the folder's and the file's permissions; the page must give back the staged bundle.
  {
    console.log('\nQR window');
    const { statSync: st2, copyFileSync, existsSync: there } = await import('node:fs'); const jsQR = (await import('jsqr')).default; const { frames } = await import('../cli/csign.mjs');
    const opened = join(work, 'opened'); const opener = join(work, 'opener');
    put(opener, `#!${process.execPath}\nconst fs = require('fs'), p = require('path'); const f = process.argv[2];\nfs.copyFileSync(f, process.env.OPENED + '.html'); fs.writeFileSync(process.env.OPENED + '.json', JSON.stringify({ f, dir: fs.statSync(p.dirname(f)).mode & 0o777, file: fs.statSync(f).mode & 0o777 }));\n`);
    const shown = () => { try { return { html: readFileSync(opened + '.html', 'utf8'), ...JSON.parse(readFileSync(opened + '.json', 'utf8')) }; } catch { return null; } };
    const reset = () => { for (const x of ['.html', '.json']) try { writeFileSync(opened + x, ''); } catch {} };
    const rec = recA(); reset();
    const r = run(rec, { FAKE_ADDRESS: A.address, FAKE_SIG: sA, FAKE_DELAY: '2000', COUNTERSIGN_OPENER: opener, OPENED: opened }, ['--chunk', '60']);
    const pg = shown(); const path = /QR window: (\S+)/.exec(r.stdout)?.[1];
    ok(r.status === 0 && r.kept && pg && path === pg.f, 'no terminal, Trezor: the QR page is written, its path printed and handed to the opener; the signature is kept');
    ok(pg && pg.dir === 0o700 && pg.file === 0o600, `the page sits in a private folder (${pg?.dir.toString(8)}) as a private file (${pg?.file.toString(8)})`);
    ok(path && !there(path) && !there(join(path, '..')), 'the page and its folder are gone after signing');
    const html = pg?.html || ''; const csp = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html)?.[1] || '';
    ok(/^default-src 'none'; style-src 'sha256-[^']+'; script-src 'sha256-[^']+'; img-src 'none'; base-uri 'none'; form-action 'none'$/.test(csp) && !/https?:|\/\/|src=|href=|url\(|@import/i.test(html.replace(/<meta http-equiv[^>]+>/, '')), 'the page loads nothing: default-src none, its own script and style by hash, no address in it');
    const ss = (tag) => [...html.matchAll(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, 'g'))].map((m) => `'sha256-${createHash('sha256').update(m[1]).digest('base64')}'`);
    ok(ss('style').length === 1 && csp.includes(ss('style')[0]) && ss('script').length === 1 && csp.includes(ss('script')[0]), 'the hashes in the policy are those of its one style and one script');
    // Read each drawn frame back from its modules, as a camera would: pixels, the page's QR reader, the frame check.
    const fr = frames(rec, 60); const svgs = [...html.matchAll(/<svg [^>]*viewBox="0 0 (\d+) \1"[^>]*>.*?<path fill="#000" d="([^"]*)"/g)];
    const col = new C.Collector(); let readable = svgs.length === fr.length && fr.length > 1;
    for (const [, side, d] of svgs) {
      const n = Number(side), sc = 4, w = n * sc, px = new Uint8ClampedArray(w * w * 4).fill(255);
      for (const [, x, y, len] of d.matchAll(/M(\d+) (\d+)h(\d+)v1h-\3z/g)) for (let k = 0; k < Number(len); k++) for (let dy = 0; dy < sc; dy++) for (let dx = 0; dx < sc; dx++) { const o2 = (((Number(y)) * sc + dy) * w + (Number(x) + k) * sc + dx) * 4; px[o2] = px[o2 + 1] = px[o2 + 2] = 0; }
      const hit = jsQR(px, w, w); if (!hit) { readable = false; break; } col.add(hit.data);
    }
    let back = null; try { back = await C.inflatePayload(col.payload(), async (x) => new Uint8Array(inflateRawSync(x))); } catch {}
    ok(readable && back && C.safeHashes(back.chainId, back.safe, back.safeTx).safeTxHash === rec.hash, `all ${fr.length} frames on the page read back to the staged Safe transaction (hash ${rec.hash.slice(0, 10)}…)`);
    ok(/frame <span id="n">1<\/span> of \d+/.test(html) && /domain fields/.test(html) && /setInterval\(.*,220\);/.test(html), 'the page carries the note on what the device shows, a frame counter, and the terminal\'s pace');
    // Cancelled while the device waits: Ctrl-C, or the process being stopped. The page goes either way.
    const { spawn: spawnA } = await import('node:child_process');
    for (const sig of ['SIGINT', 'SIGTERM']) {
      reset(); writeFileSync(join(home, 'bundles', rec.id + '.json'), JSON.stringify(recA()));
      const ch = spawnA(process.execPath, [csign, 'sign', rec.id, '--trezor', '--no-publish'], { env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, COUNTERSIGN_HOME: home, FAKE_LOG: log, FAKE_SUITE: '', FAKE_MODE: 'hang', FAKE_ADDRESS: A.address, COUNTERSIGN_OPENER: opener, OPENED: opened } });
      let outp = ''; ch.stdout.on('data', (d) => (outp += d)); const ended = new Promise((res) => ch.on('exit', (code, s) => res(code ?? s)));
      let p2 = null; for (let i = 0; i < 100 && !p2; i++) { await new Promise((res) => setTimeout(res, 100)); p2 = shown()?.f || null; }
      const was = p2 && there(p2); await new Promise((res) => setTimeout(res, 300)); ch.kill(sig); const code = await ended;
      ok(was && !there(p2) && !there(join(p2, '..')) && code !== 0, `cancelled with ${sig} while the device waits: the page was there, and is gone (exit ${code})`);
    }
    // --no-show: no QR anywhere, as before.
    reset(); const ns = run(recA(), { FAKE_ADDRESS: A.address, FAKE_SIG: sA, COUNTERSIGN_OPENER: opener, OPENED: opened }, ['--no-show']);
    ok(ns.status === 0 && ns.kept && !/QR window/.test(ns.stdout) && !shown(), '--no-show: no window, nothing opened');
    // A signer with no screen of its own, and no terminal: refused before anything is signed.
    reset(); writeFileSync(join(home, 'bundles', rec.id + '.json'), JSON.stringify(recA()));
    const ks = spawnSync(process.execPath, [csign, 'sign', rec.id, '--keystore', join(work, 'no-such-keystore'), '--no-publish'], { encoding: 'utf8', env: { ...process.env, COUNTERSIGN_HOME: home } });
    ok(ks.status === 1 && /no device screen to confirm on, and there is no terminal here/.test(ks.stderr) && new RegExp(`csign sign ${rec.id}\` yourself in a terminal`).test(ks.stderr) && !/QR window/.test(ks.stdout) && !JSON.parse(readFileSync(join(home, 'bundles', rec.id + '.json'), 'utf8')).signed, 'a keystore signer without a terminal is refused before signing, told to run csign sign in a terminal');
  }
}
// Safe's service with an API key. A local stand-in service records what reaches it; a stand-in curl on the PATH
// records its arguments (what `ps` would show) and hands over to the real curl. Nothing goes to Safe's service.
// The key is made up for the run.
{
  console.log('\nSafe service API key');
  const http = await import('node:http'); const { spawn } = await import('node:child_process');
  const { mkdtempSync, mkdirSync, writeFileSync, readdirSync: ls, chmodSync } = await import('node:fs'); const { tmpdir } = await import('node:os');
  const { keyFor, tooMany } = await import('../cli/csign.mjs');
  ok(keyFor('https://api.safe.global/tx-service/eth/api/v1/x/', 'k', '') && !keyFor('http://api.safe.global/tx-service/eth/api', 'k', '') && !keyFor('https://api.safe.global.evil.example/x', 'k', '') && !keyFor('https://safe.example/x', 'k', '') && keyFor('https://safe.example/x', 'k', ' other.example, safe.example ') && !keyFor('https://api.safe.global/x', '', ''),
    "the key goes to https://api.safe.global, and to another host only when SAFE_API_KEY_HOSTS names it");
  ok(/SAFE_API_KEY/.test(tooMany('https://api.safe.global/x', '', '')) && /developer\.safe\.global/.test(tooMany('https://api.safe.global/x', '', '')) && /quota/.test(tooMany('https://api.safe.global/x', 'k', '')) && /SAFE_API_KEY_HOSTS/.test(tooMany('http://127.0.0.1:1/x', 'k', '')), 'the 429 messages: how to give a key, a key used up, a key not sent');
  let mode = 'ok'; const seen = [];
  const srv = http.createServer((q, r) => {
    let body = ''; q.on('data', (d) => (body += d)); q.on('end', () => {
      const send = (code, v) => { r.writeHead(code, { 'content-type': 'application/json' }); r.end(JSON.stringify(v)); };
      if (q.url === '/rpc') return send(200, { jsonrpc: '2.0', id: JSON.parse(body).id, result: '0x7a69' }); // cast chain-id: 31337
      seen.push({ method: q.method, url: q.url, auth: q.headers.authorization ?? null, body });
      if (mode === '429' && !q.url.endsWith('/about/ethereum-rpc/')) return send(429, { error_msg: 'Monthly quota exceeded' });
      if (q.url === '/svc/api/v1/about/ethereum-rpc/') return send(200, { chain_id: 31337 });
      if (q.method === 'GET') return send(404, { detail: 'Not found.' });
      return send(201, {});
    });
  });
  await new Promise((res) => srv.listen(0, '127.0.0.1', res)); const host = `127.0.0.1:${srv.address().port}`; const base = `http://${host}`;
  const work = mkdtempSync(join(tmpdir(), 'cs-key-')); const bin = join(work, 'bin'); mkdirSync(bin); const argv = join(work, 'curl-argv');
  const realCurl = execFileSync('sh', ['-c', 'command -v curl'], { encoding: 'utf8' }).trim();
  writeFileSync(join(bin, 'curl'), `#!/bin/sh\nprintf '%s\\n' "$*" >> "${argv}"\nexec "${realCurl}" "$@"\n`); chmodSync(join(bin, 'curl'), 0o755);
  const home = mkdtempSync(join(tmpdir(), 'cs-home-')); mkdirSync(join(home, 'bundles'));
  const KEY = 'csign-test-key-' + createHash('sha256').update(String(Math.random())).digest('hex').slice(0, 24);
  const node = { id: 31337, rpc: [], safeUrl: `${base}/svc` }; const Z = '0x0000000000000000000000000000000000000000';
  const safe = '0x52908400098527886E0F7030069857D2E4169EE7', signer = '0x000000000000000000000000000000000000dEaD';
  const recs = {
    tx: { id: '111111111111', hash: '0x' + '11'.repeat(32), signed: '0x' + 'ab'.repeat(65), bundle: { v: 1, kind: 'safe-sign', chainId: 31337, safe, signer, safeTx: { to: signer, value: '0', data: '0x', operation: 0, safeTxGas: '0', baseGas: '0', gasPrice: '0', gasToken: Z, refundReceiver: Z, nonce: '5' } }, local: { chain: '31337', node, wallet: {} } },
    msg: { id: '222222222222', hash: '0x' + '22'.repeat(32), signed: '0x' + 'cd'.repeat(65), bundle: { v: 1, kind: 'safe-message', chainId: 31337, safe, signer, message: '0x' + Buffer.from('hi').toString('hex') }, local: { chain: '31337', node, wallet: {}, signatureFile: join(home, 'bundles', '222222222222.signature') } },
  };
  const csign = (env, ...a) => new Promise((res) => {
    const ch = spawn(process.execPath, [fileURLToPath(new URL('../cli/csign.mjs', import.meta.url)), ...a], { env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, COUNTERSIGN_HOME: home, SAFE_API_KEY: '', SAFE_API_KEY_HOSTS: '', ...env } });
    let stdout = '', stderr = ''; ch.stdout.on('data', (d) => (stdout += d)); ch.stderr.on('data', (d) => (stderr += d)); ch.on('close', (status) => res({ status, stdout, stderr }));
  });
  const run = async (env, ...a) => { seen.length = 0; writeFileSync(argv, ''); for (const r of Object.values(recs)) writeFileSync(join(home, 'bundles', r.id + '.json'), JSON.stringify(r)); const r = await csign(env, ...a); return { ...r, seen: [...seen], argv: readFileSync(argv, 'utf8') }; };
  const leaks = (r) => [r.stdout, r.stderr, r.argv, ...ls(join(home, 'bundles')).map((f) => readFileSync(join(home, 'bundles', f), 'utf8'))].some((t) => t.includes(KEY));
  const withKey = { SAFE_API_KEY: KEY, SAFE_API_KEY_HOSTS: host };
  const hash = '0x' + '33'.repeat(32); const exec = ['stage', 'safe-exec', '--chain', '31337', '--rpc-url', `${base}/rpc`, '--safe-service', `${base}/svc`, '--from', signer, hash];

  // No key: requests as before, no Authorization header.
  let r = await run({}, 'publish', recs.tx.id);
  ok(r.status === 0 && /transaction proposed/.test(r.stdout) && r.seen.length === 2 && r.seen.every((x) => x.auth === null) && !/-H @-/.test(r.argv), 'without SAFE_API_KEY: publish reads and posts with no Authorization header' + (r.status ? ': ' + r.stderr.trim() : ''));
  // A key, but the host is not named: not sent to a service that is not Safe's.
  r = await run({ SAFE_API_KEY: KEY }, 'publish', recs.tx.id);
  ok(r.status === 0 && r.seen.length === 2 && r.seen.every((x) => x.auth === null) && !leaks(r), 'with SAFE_API_KEY, a --safe-service on another host does not get the key');
  // A key for this host: every request carries it, from stdin; it is in no argument, output or file.
  r = await run(withKey, 'publish', recs.tx.id);
  ok(r.status === 0 && r.seen.length === 2 && r.seen.every((x) => x.auth === `Bearer ${KEY}`) && r.argv.split('\n').filter(Boolean).every((l) => l.startsWith('-H @- ')), 'with the key: the read and the post of csign publish carry Authorization: Bearer <key>, given to curl on stdin');
  ok(!leaks(r), 'the key is in no curl argument, no output and no record');
  const signedTx = JSON.parse(readFileSync(join(home, 'bundles', recs.tx.id + '.json'), 'utf8'));
  ok(!!signedTx.published && !JSON.stringify(signedTx).includes(KEY), 'the published record is written without the key');
  r = await run(withKey, 'publish', recs.msg.id);
  ok(r.status === 0 && /Safe message created/.test(r.stdout) && r.seen.length === 2 && r.seen.every((x) => x.auth === `Bearer ${KEY}`) && r.seen[1].url === `/svc/api/v1/safes/${safe}/messages/` && !leaks(r), 'a Safe message: the read and the post carry the key');
  r = await run(withKey, ...exec);
  ok(r.status === 1 && r.seen.map((x) => x.url).join(' ') === `/svc/api/v1/about/ethereum-rpc/ /svc/api/v1/multisig-transactions/${hash}/` && r.seen.every((x) => x.auth === `Bearer ${KEY}`) && /answered HTTP 404/.test(r.stderr) && !leaks(r), 'stage safe-exec: the chain check and the read of the transaction carry the key');
  r = await run({}, ...exec);
  ok(r.status === 1 && r.seen.length === 2 && r.seen.every((x) => x.auth === null) && /answered HTTP 404/.test(r.stderr) && !/SAFE_API_KEY/.test(r.stderr), 'stage safe-exec without the key: no header, and a 404 says nothing about keys');
  // 429.
  mode = '429';
  r = await run({}, 'publish', recs.tx.id);
  ok(r.status === 1 && /HTTP 429/.test(r.stderr) && /SAFE_API_KEY environment variable/.test(r.stderr) && /developer\.safe\.global/.test(r.stderr) && /csign publish 111111111111/.test(r.stderr) && r.seen.length === 1, 'HTTP 429 without a key: STOP says a Safe API key can be given in SAFE_API_KEY, and the signature is kept');
  r = await run({}, 'publish', recs.msg.id);
  ok(r.status === 1 && /SAFE_API_KEY environment variable/.test(r.stderr) && /csign publish 222222222222/.test(r.stderr), 'the same for a Safe message');
  r = await run({}, ...exec);
  ok(r.status === 1 && /HTTP 429/.test(r.stderr) && /SAFE_API_KEY environment variable/.test(r.stderr), 'the same for stage safe-exec');
  r = await run(withKey, 'publish', recs.tx.id);
  ok(r.status === 1 && /quota is used up, or the key is not accepted/.test(r.stderr) && !leaks(r), 'HTTP 429 with a key: STOP says the key is used up or refused, without showing it');
  r = await run({ SAFE_API_KEY: KEY }, 'publish', recs.tx.id);
  ok(r.status === 1 && /was not sent/.test(r.stderr) && /SAFE_API_KEY_HOSTS/.test(r.stderr) && !leaks(r), 'HTTP 429 with a key not sent to this host: STOP says why');
  mode = 'ok';
  r = await run({ SAFE_API_KEY: 'two words', SAFE_API_KEY_HOSTS: host }, 'publish', recs.tx.id);
  ok(r.status === 1 && /cannot carry/.test(r.stderr) && !r.stderr.includes('two words') && r.seen.length === 0, 'a key with a space or line break is refused before any request, and not shown');
  srv.close();
}
if (unread) console.log(`\n${unread} read${unread === 1 ? '' : 's'} got no answer from any public node. Those failures come from the network: run the tests again.`);
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
