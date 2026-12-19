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
    42220: 'celo', 5000: 'mantle', 146: 'sonic', 130: 'unichain', 480: 'wc', 80094: 'berachain', 57073: 'ink', 143: 'monad' }; // checked 19 Dec 2026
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
}
if (unread) console.log(`\n${unread} read${unread === 1 ? '' : 's'} got no answer from any public node. Those failures come from the network: run the tests again.`);
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
