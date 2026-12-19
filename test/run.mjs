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
// Without --chunk the code is sized to the window: on a 24-line, 80-column terminal it fits with the two footer
// lines, a large window keeps the largest frames, and every frame is drawn in exact white and black.
{
  console.log('\nQR fits the window');
  const { fitFrames, frames, qrText } = await import('../cli/csign.mjs');
  for (const bytes of [10, 700, 3000]) {
    const rec = { bundle: { kind: 'tx', data: '0x' + Array.from({ length: Math.ceil(bytes / 64) }, (_, k) => createHash('sha512').update(`fit:${bytes}:${k}`).digest('hex')).join('').slice(0, bytes * 2) } };
    const small = fitFrames(rec, 80, 24); const pic = qrText(small.fr[0], 3, small.version).split('\n');
    const big = fitFrames(rec, 200, 80);
    ok(pic.length + 2 <= 24 && pic.every((l) => l.replace(/\x1b\[[0-9;]*m/g, '').length <= 80) && big.fr.length === frames(rec, 360).length,
      `${bytes} bytes: ${small.fr.length} frame(s) of ${pic.length} lines in a 24-line window, ${big.fr.length} in a large one`);
    ok(pic.every((l) => l.startsWith('\x1b[48;5;231m\x1b[38;5;16m')), `${bytes} bytes: drawn in exact white and black, not theme colours`);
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
if (e.FAKE_MODE === 'busy') { console.log('Failed to connect: DeviceIsBusy (<usb1.USBDevice>)'); process.exit(1); }
const out = (v) => console.log(JSON.stringify(v, null, 4));
if (a.includes('get-session')) out('c2Vzc2lvbg==');
else if (a.includes('get-features')) out({ internal_model: e.FAKE_MODEL || 'T3W1', major_version: 2, minor_version: 13, patch_version: 2 });
else if (a.includes('get-address')) out(e.FAKE_ADDRESS);
else if (a.includes('sign-tx')) { console.error('Please confirm action on your Trezor device.'); out('Signed raw transaction:\\n' + e.FAKE_SIGNED); }
else if (a.some((x) => x.startsWith('sign-typed-data'))) out({ address: e.FAKE_ADDRESS, signature: e.FAKE_SIG });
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
    }
  }
}
if (unread) console.log(`\n${unread} read${unread === 1 ? '' : 's'} got no answer from any public node. Those failures come from the network: run the tests again.`);
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
