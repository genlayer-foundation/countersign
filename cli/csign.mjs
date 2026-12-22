#!/usr/bin/env node
// csign: stage a transaction, show it to the verifier as an animated QR, sign exactly what was staged.
// The staging side never sends labels or descriptions to the verifier, only the raw transaction fields.
// Hashing and signing here go through Foundry's `cast`; the verifier uses separate code on a separate device.
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { deflateRawSync } from 'node:zlib';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, readdirSync, existsSync, mkdtempSync, rmSync, chmodSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import QRCode from 'qrcode';
import * as L from './ledger.mjs';
import * as T from './typed.mjs';
import * as TZ from './trezor.mjs';

const HOME = process.env.COUNTERSIGN_HOME || join(homedir(), '.countersign');
const DIR = join(HOME, 'bundles'); mkdirSync(DIR, { recursive: true });
export const CHAINS = {
  eth: { id: 1, rpc: ['https://ethereum-rpc.publicnode.com', 'https://eth-mainnet.public.blastapi.io'], maxFee: '2gwei', tip: '0.1gwei', safe: 'eth' },
  base: { id: 8453, rpc: ['https://mainnet.base.org', 'https://base-rpc.publicnode.com'], maxFee: '0.1gwei', tip: '0.001gwei', safe: 'base' },
  bnb: { id: 56, rpc: ['https://bsc-dataseed.binance.org', 'https://bsc-rpc.publicnode.com'], maxFee: '1gwei', tip: '0.05gwei', safe: 'bnb' },
  xlayer: { id: 196, rpc: ['https://rpc.xlayer.tech', 'https://xlayerrpc.okx.com'], maxFee: '5gwei', tip: '0.1gwei', safe: 'okb' },
  genlayer: { id: 42424242, rpc: ['https://rpc.chain.genlayer.com'], maxFee: '1gwei', tip: '0.01gwei', safe: 'genlayer' },
  // Safe's service names (safe): checked against https://api.safe.global/tx-service/<name>/api/v1/about/ethereum-rpc/, which gives the chain id.
  arbitrum: { id: 42161, rpc: ['https://arb1.arbitrum.io/rpc', 'https://arbitrum-one-rpc.publicnode.com'], maxFee: '0.5gwei', tip: '0', safe: 'arb1' },
  optimism: { id: 10, rpc: ['https://mainnet.optimism.io', 'https://optimism-rpc.publicnode.com'], maxFee: '0.1gwei', tip: '0.001gwei', safe: 'oeth' },
  polygon: { id: 137, rpc: ['https://polygon-bor-rpc.publicnode.com', 'https://polygon.drpc.org'], maxFee: '1500gwei', tip: '30gwei', safe: 'pol' },
  gnosis: { id: 100, rpc: ['https://rpc.gnosischain.com', 'https://gnosis-rpc.publicnode.com'], maxFee: '2gwei', tip: '0.1gwei', safe: 'gno' },
  avalanche: { id: 43114, rpc: ['https://api.avax.network/ext/bc/C/rpc', 'https://avalanche-c-chain-rpc.publicnode.com'], maxFee: '50gwei', tip: '0.5gwei', safe: 'avax' },
  linea: { id: 59144, rpc: ['https://rpc.linea.build', 'https://linea-rpc.publicnode.com'], maxFee: '3gwei', tip: '0.5gwei', safe: 'linea' },
  scroll: { id: 534352, rpc: ['https://rpc.scroll.io', 'https://scroll-rpc.publicnode.com'], maxFee: '0.1gwei', tip: '0.001gwei', safe: 'scr' },
  // zkSync Era derives contract addresses differently and deploys through its own system contract: --create is refused there.
  zksync: { id: 324, rpc: ['https://mainnet.era.zksync.io', 'https://zksync.drpc.org'], maxFee: '0.5gwei', tip: '0', safe: 'zksync', noCreate: true },
  celo: { id: 42220, rpc: ['https://forno.celo.org', 'https://celo-rpc.publicnode.com'], maxFee: '1000gwei', tip: '5gwei', safe: 'celo' },
  mantle: { id: 5000, rpc: ['https://rpc.mantle.xyz', 'https://mantle-rpc.publicnode.com'], maxFee: '200gwei', tip: '0.001gwei', safe: 'mantle' },
  sonic: { id: 146, rpc: ['https://rpc.soniclabs.com', 'https://sonic-rpc.publicnode.com'], maxFee: '300gwei', tip: '0.01gwei', safe: 'sonic' },
  unichain: { id: 130, rpc: ['https://mainnet.unichain.org', 'https://unichain-rpc.publicnode.com'], maxFee: '0.1gwei', tip: '0.001gwei', safe: 'unichain' },
  worldchain: { id: 480, rpc: ['https://worldchain-mainnet.g.alchemy.com/public', 'https://worldchain.drpc.org'], maxFee: '0.1gwei', tip: '0.001gwei', safe: 'wc' },
  berachain: { id: 80094, rpc: ['https://rpc.berachain.com', 'https://berachain-rpc.publicnode.com'], maxFee: '20gwei', tip: '1gwei', safe: 'berachain' },
  ink: { id: 57073, rpc: ['https://rpc-gel.inkonchain.com', 'https://ink-rpc.publicnode.com'], maxFee: '0.1gwei', tip: '0.001gwei', safe: 'ink' },
  // Monad charges for the whole gas limit, not the gas used.
  monad: { id: 143, rpc: ['https://rpc.monad.xyz', 'https://monad.drpc.org'], maxFee: '500gwei', tip: '2gwei', safe: 'monad' },
  // Testnets, named as Foundry names them. Their coins are free from faucets but scarce, so the caps stay low: Base
  // Sepolia's as Base's; Sepolia's base fee is near zero but has jumped to tens of gwei when the network was spammed,
  // and above the cap staging stops and asks for --max-fee.
  sepolia: { id: 11155111, rpc: ['https://ethereum-sepolia-rpc.publicnode.com', 'https://sepolia.gateway.tenderly.co'], maxFee: '5gwei', tip: '0.01gwei', safe: 'sep', testnet: true },
  'base-sepolia': { id: 84532, rpc: ['https://sepolia.base.org', 'https://base-sepolia-rpc.publicnode.com'], maxFee: '0.1gwei', tip: '0.001gwei', safe: 'basesep', testnet: true },
};
const chainNames = (test) => Object.keys(CHAINS).filter((k) => !CHAINS[k].testnet === !test).join(', ');
const Z = '0x0000000000000000000000000000000000000000';
const MSCO = ['0x9641d764fc13c8B624c04430C7356C1C7C8102e2', '0xA83c336B20401Af773B6219BA5027174338D1836'].map((a) => a.toLowerCase());
// SAFE_API_KEY: see "Safe's transaction service" below. It is never printed: a message that somehow holds it has it blanked out.
const SAFE_KEY = process.env.SAFE_API_KEY || '';
const stop = (m) => { console.error('STOP: ' + (SAFE_KEY ? String(m).split(SAFE_KEY).join('<SAFE_API_KEY>') : m)); process.exit(1); };
const cast = (...a) => { try { return execFileSync('cast', a, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim(); } catch (e) { throw new Error((e.stderr || e.message).toString().trim().split('\n').slice(-3).join(' ')); } };
const lc = (s) => s.toLowerCase();
const first = (s) => s.split(/\s+/)[0];
const wei = (v) => (/^\d+$/.test(v) ? v : first(cast('to-wei', v.replace(/(ether|gwei)$/, ''), /gwei$/.test(v) ? 'gwei' : 'ether')));
const keccak = (hex) => cast('keccak', hex);
export const code = (hash) => { const d = keccak('0x' + Buffer.from('countersign-code:').toString('hex') + hash.slice(2)); return String(parseInt(d.slice(2, 10), 16) % 1000000).padStart(6, '0'); };

function parse(argv) {
  const o = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') { o._.push(...argv.slice(i + 1)); break; }
    if (/^--[a-z-]+$/.test(a) && !['--publish', '--no-publish', '--no-show', '--force', '--create', '--legacy', '--via-cast', '--frames', '--once', '--qr-window', '--ledger', '--trezor', '--aws', '--gcp', '--turnkey', '--interactive'].includes(a)) o[a.slice(2)] = argv[++i];
    else if (a.startsWith('--')) o[a.slice(2)] = true; else o._.push(a);
  }
  return o;
}
// ---------- signer: any wallet `cast` can drive ----------
// Secrets never go on the command line or into a bundle: raw keys, seed phrases and passwords are refused here.
const W_KINDS = ['ledger', 'trezor', 'aws', 'gcp', 'turnkey', 'interactive'];
const W_VALUED = ['account', 'keystore', 'password-file', 'path', 'mnemonic-index'];
function pickWallet(o) {
  for (const bad of ['private-key', 'mnemonic', 'mnemonic-passphrase', 'password']) if (o[bad] !== undefined) stop(`--${bad} is refused: it would put a secret in your shell history. Use --interactive (cast asks for the key), --account/--keystore (with --password-file or a prompt), or a hardware wallet.`);
  const w = {}; for (const k of [...W_KINDS, ...W_VALUED]) if (o[k] !== undefined) w[k] = o[k];
  return w;
}
function walletOf(o, rec) {
  const now = pickWallet(o); const w = Object.keys(now).some((k) => k !== 'path' && k !== 'mnemonic-index' && k !== 'password-file') ? now : { ...(rec.local.wallet || (rec.local.path ? { path: rec.local.path } : {})), ...now };
  const kinds = [...W_KINDS.filter((k) => w[k]), ...(w.account ? ['account'] : []), ...(w.keystore ? ['keystore'] : [])];
  if (kinds.length > 1) stop('more than one signer given: ' + kinds.join(', '));
  const kind = kinds[0] || 'ledger'; const args = [];
  if (W_KINDS.includes(kind)) args.push('--' + kind); else args.push('--' + kind, w[kind]);
  if (w['password-file']) args.push('--password-file', w['password-file']);
  if (w.path) args.push('--mnemonic-derivation-path', w.path);
  if (w['mnemonic-index'] !== undefined) args.push('--mnemonic-index', String(w['mnemonic-index']));
  return { kind, args, raw: w, hardware: kind === 'ledger' || kind === 'trezor' };
}
function chainOf(name) { const c = CHAINS[name]; if (!c) stop(`unknown chain "${name}" (known: ${chainNames(false)}; testnets: ${chainNames(true)})`); return c; }
// A chain by name, or any EVM chain by its id with --rpc-url (no default fees, no Safe service unless --safe-service is
// given). --rpc-url and --safe-service also replace a known chain's nodes and service. The node must be on that chain.
function chainFrom(o, name) {
  const num = /^\d+$/.test(String(name ?? '')); const key = num ? Object.keys(CHAINS).find((k) => CHAINS[k].id === Number(name)) : name;
  if (!key && !(num && o['rpc-url'])) stop(`unknown chain "${name}" (known: ${chainNames(false)}; testnets: ${chainNames(true)}; any other EVM chain: --chain <id> --rpc-url <url>)`);
  const c = key ? { ...chainOf(key), key } : { id: Number(name), key: String(name), rpc: [], maxFee: null, tip: null, safe: null };
  if (o['rpc-url']) { if (!/^https?:\/\//.test(o['rpc-url'])) stop('--rpc-url is not an http(s) address'); c.rpc = [o['rpc-url']]; }
  if (o['safe-service']) c.safeUrl = String(o['safe-service']).replace(/\/+$/, '');
  for (const u of c.rpc) if (cast('chain-id', '--rpc-url', u) !== String(c.id)) stop(`the node at ${u} is not on chain ${c.id}`);
  if (c.safeUrl) {
    const about = `${c.safeUrl}/api/v1/about/ethereum-rpc/`; const g = safeGet(about); if (g.code === '429') stop(`the Safe service at ${c.safeUrl} answered HTTP 429, too many requests. ${tooMany(about)}`);
    let id = null; try { if (/^2/.test(g.code)) id = JSON.parse(g.body).chain_id; } catch { /* checked below */ }
    if (id !== c.id) stop(`the Safe service at ${c.safeUrl} does not say it is on chain ${c.id}${id === null ? ' (no answer from /api/v1/about/ethereum-rpc/)' : ` (it says ${id})`}`);
  }
  return c;
}
// The chain a staged record was made for, with the nodes and Safe service it was staged with.
const chainOfRec = (rec) => (rec.local.node ? { ...(CHAINS[rec.local.chain] || { maxFee: null, tip: null, safe: null }), ...rec.local.node } : chainOf(rec.local.chain));
const nodeOf = (c) => (c.safeUrl || !CHAINS[c.key] || c.rpc !== CHAINS[c.key].rpc ? { id: c.id, rpc: c.rpc, ...(c.safeUrl ? { safeUrl: c.safeUrl } : {}) } : undefined);
const safeApi = (c) => c.safeUrl || (c.safe ? `https://api.safe.global/tx-service/${c.safe}` : null);
// ---------- Safe's transaction service ----------
// Safe's service limits requests made without an API key (HTTP 429). With SAFE_API_KEY set, every request to it
// carries "Authorization: Bearer <key>". curl reads that header from its standard input (-H @-), so the key is never
// on a command line, where any user of the machine can read it (ps). csign does not print or store it.
// It goes to Safe's own service (https://api.safe.global) only: a --safe-service elsewhere gets it only when its host
// (host or host:port) is named in SAFE_API_KEY_HOSTS, comma-separated, so a key Safe issued is not handed to a
// service someone else runs by accident.
export function keyFor(url, key = SAFE_KEY, hosts = process.env.SAFE_API_KEY_HOSTS) {
  if (!key) return false; let u; try { u = new URL(url); } catch { return false; }
  if (u.host === 'api.safe.global') return u.protocol === 'https:';
  return String(hosts || '').split(',').map((h) => h.trim().toLowerCase()).filter(Boolean).includes(u.host);
}
// curl to Safe's service; the address is the last argument.
function safeCurl(args) {
  if (!keyFor(args[args.length - 1])) return spawnSync('curl', args, { encoding: 'utf8' });
  if (!/^[\x21-\x7e]+$/.test(SAFE_KEY)) stop('SAFE_API_KEY holds characters an HTTP header cannot carry (spaces, line breaks or others); the key is not shown here');
  return spawnSync('curl', ['-H', '@-', ...args], { encoding: 'utf8', input: `Authorization: Bearer ${SAFE_KEY}\n` });
}
// A read: the status ('000' when nothing came back) and the answer.
function safeGet(url) {
  const out = safeCurl(['-s', '-m', '20', '-w', '\n%{http_code}', url]).stdout || ''; const k = out.lastIndexOf('\n');
  return { code: out.slice(k + 1) || '000', body: k < 0 ? '' : out.slice(0, k) };
}
// What to say when the service answers 429, too many requests.
export function tooMany(url, key = SAFE_KEY, hosts = process.env.SAFE_API_KEY_HOSTS) {
  const host = new URL(url).host; const other = host === 'api.safe.global' ? '' : ` It goes to a service at ${host} only if SAFE_API_KEY_HOSTS names that host.`;
  if (!key) return `Safe's service limits requests made without an API key. Get a key from Safe's developer portal (https://developer.safe.global) and give it to csign in the SAFE_API_KEY environment variable (see the README); csign never prints or stores it.${other}`;
  if (keyFor(url, key, hosts)) return "Safe's service refused the request although it carried the API key from SAFE_API_KEY: the key's quota is used up, or the key is not accepted. The key is not shown here.";
  return `the API key in SAFE_API_KEY was not sent: ${host} is not Safe's own service (https://api.safe.global). To send the key there as well, name that host in SAFE_API_KEY_HOSTS.`;
}
function checksummed(a, what) { if (!/^0x[0-9a-fA-F]{40}$/.test(a || '')) stop(`${what} is not an address`); if (cast('to-check-sum-address', a) !== a) stop(`${what} is not in checksum form: ${a}`); return a; }
function onAllNodes(c, fn) { const r = c.rpc.map(fn); if (r.some((x) => x !== r[0])) stop('nodes disagree: ' + r.join(' / ')); return r[0]; }
const file = (id) => join(DIR, id + '.json');
function load(id) {
  if (!id) stop('which bundle? give its id (see `csign list`)');
  const hit = readdirSync(DIR).filter((f) => f.startsWith(id) && f.endsWith('.json'));
  if (hit.length !== 1) stop(hit.length ? 'that id matches several bundles' : 'no bundle with that id');
  return JSON.parse(readFileSync(join(DIR, hit[0]), 'utf8'));
}
const save = (rec) => writeFileSync(file(rec.id), JSON.stringify(rec, null, 1));

// ---------- stage ----------
// Fees and transaction type. Type 2 (EIP-1559) by default; --legacy makes a type 0 transaction (EIP-155, with the
// chain id in the signature) for chains or wallets that need one. A chain without default fees (one given by id)
// takes them from its node. Stops when the cap is below what the network charges now.
function feesFor(c, rpc, extra) {
  const num = (x) => { try { return /^\d+$/.test(x) ? BigInt(x) : null; } catch { return null; } };
  const gwei = (x) => `${cast('to-unit', x.toString(), 'gwei')} gwei`;
  if (extra.legacy) {
    if (extra.auth) stop('--auth needs a set-code (type 4) transaction; leave out --legacy');
    if (extra.maxFee || extra.tip) stop('a legacy transaction has one gas price: give --gas-price, not --max-fee or --tip');
    let price;
    if (extra.gasPrice) price = wei(extra.gasPrice);
    else {
      const now = num(cast('gas-price', '--rpc-url', rpc)); if (now === null) stop('the node gave no gas price; give --gas-price');
      price = ((now * 5n + 3n) / 4n).toString(); // a quarter above the current price
      if (c.maxFee && BigInt(price) > BigInt(wei(c.maxFee))) stop(`the network's gas price is ${gwei(now)}, above this chain's cap of ${c.maxFee}; give --gas-price to pay it`);
    }
    return { type: 0, prefix: /^0x[c-f]/i, args: ['--legacy', '--gas-price', price], fields: { gasPrice: price } };
  }
  if (extra.gasPrice) stop('--gas-price is for --legacy; an EIP-1559 transaction takes --max-fee and --tip');
  let base = null; try { base = num(cast('basefee', '--rpc-url', rpc)); } catch { /* checked below where needed */ }
  let maxFee, tip;
  if (extra.maxFee || c.maxFee) { maxFee = wei(extra.maxFee || c.maxFee); tip = wei(extra.tip || c.tip || '0'); }
  else { // a chain given by id: twice the base fee plus the node's suggested tip
    if (base === null) stop('the node reports no base fee, so the chain may not take EIP-1559 transactions: give --legacy, or --max-fee and --tip');
    let t = 0n; try { const r = cast('rpc', '--rpc-url', rpc, 'eth_maxPriorityFeePerGas').replace(/"/g, ''); if (/^0x[0-9a-f]+$/i.test(r)) t = BigInt(r); } catch { /* no suggestion: no tip */ }
    tip = extra.tip ? wei(extra.tip) : t.toString(); maxFee = (base * 2n + BigInt(tip)).toString();
  }
  if (BigInt(tip) > BigInt(maxFee)) stop('the tip is above the max fee');
  if (base !== null && base > BigInt(maxFee)) stop(`the network's base fee is ${gwei(base)} now, above the max fee of ${gwei(BigInt(maxFee))}: give --max-fee`);
  const type = extra.auth ? 4 : 2;
  return { type, prefix: type === 4 ? /^0x04/ : /^0x02/, args: ['--gas-price', maxFee, '--priority-gas-price', tip], fields: { maxFeePerGas: maxFee, maxPriorityFeePerGas: tip } };
}
// A signed EIP-7702 authorization (as `cast wallet sign-auth` prints it), as bundle fields. The phone recovers the
// authority itself from these.
function authFields(hex) {
  if (!/^0x([0-9a-fA-F]{2})+$/.test(hex || '')) stop('--auth takes signed authorizations (hex, as `cast wallet sign-auth` prints them), separated by commas');
  let f; try { f = JSON.parse(cast('from-rlp', hex)); } catch { f = null; }
  if (!Array.isArray(f) || f.length !== 6 || f.some((x) => typeof x !== 'string')) stop('--auth: not a signed authorization: ' + hex.slice(0, 20) + '…');
  const n = (x) => BigInt(x === '0x' ? 0 : x).toString(); const w = (x) => '0x' + BigInt(x === '0x' ? 0 : x).toString(16).padStart(64, '0');
  if (!/^0x[0-9a-f]{40}$/i.test(f[1]) || !['0x', '0x01'].includes(f[3])) stop('--auth: malformed authorization');
  return { chainId: n(f[0]), address: cast('to-check-sum-address', f[1]), nonce: n(f[2]), yParity: Number(n(f[3])), r: w(f[4]), s: w(f[5]) };
}
function stageTx(c, chainKey, from, to, valueWei, data, path, extra = {}) {
  const rpc = c.rpc[0];
  if (cast('chain-id', '--rpc-url', rpc) !== String(c.id)) stop('node is not on the expected chain');
  const nonce = onAllNodes(c, (u) => cast('nonce', '--rpc-url', u, from));
  const target = to === null ? ['--create', data] : [to, ...(data !== '0x' ? [data] : [])]; // to === null: contract creation
  const auth = (extra.auth || []).flatMap((a) => ['--auth', a]);
  if (data !== '0x' || auth.length) { try { cast('call', '--rpc-url', rpc, '--from', from, '--value', valueWei, ...auth, ...target); } catch (e) { stop('simulation reverted: ' + e.message); } }
  const est = cast('estimate', '--rpc-url', rpc, '--from', from, '--value', valueWei, ...auth, ...target);
  const gasLimit = String(extra.gasLimit || Math.floor(Number(est) * 1.5));
  const fee = feesFor(c, rpc, extra);
  const raw = cast('mktx', '--raw-unsigned', '--rpc-url', rpc, '--chain', String(c.id), '--from', from, '--nonce', nonce, '--gas-limit', gasLimit,
    ...fee.args, ...auth, '--value', valueWei, ...target);
  if (!fee.prefix.test(raw)) stop(`the unsigned transaction is not of the expected type (${fee.type})`);
  const hash = keccak(raw);
  const bundle = { v: 1, kind: 'tx', ...(fee.type !== 2 ? { type: fee.type } : {}), chainId: c.id, from, to, value: valueWei, data, nonce, gasLimit, ...fee.fields, ...(extra.auth ? { authorizationList: extra.auth.map(authFields) } : {}) };
  const rec = { id: hash.slice(2, 14), hash, bundle, local: { chain: chainKey, node: nodeOf(c), ...(extra.auth ? { auth: extra.auth } : {}), path, wallet: extra.wallet, rawUnsigned: raw, stagedAt: new Date().toISOString(), estimate: est, ...(to === null ? { creates: cast('compute-address', '--nonce', nonce, from).split(/\s+/).pop() } : {}), ...extra.local } };
  save(rec); return rec;
}
function cmdStage(o, next = true) {
  const kind = o._[0];
  if (kind === 'tx') {
    const c = chainFrom(o, o.chain); const from = checksummed(o.from, '--from');
    if (o.create && o.to) stop('--create deploys a new contract and takes no --to');
    if (o.create && c.noCreate) stop(`--create is not handled on ${c.key}: the chain gives a new contract its address in its own way`);
    if (o.auth && o.create) stop('a set-code (type 4) transaction cannot create a contract');
    const auth = o.auth ? String(o.auth).split(',').map((a) => (authFields(a), a)) : undefined; // checked before any node is asked
    if (auth && !['account', 'keystore', 'aws', 'gcp', 'turnkey', 'interactive'].some((k) => o[k])) console.log("   note: neither a Ledger (Ethereum app 1.24.0, standard build) nor a Trezor (trezorctl) signs a set-code transaction: give another signer at `csign sign`.");
    const to = o.create ? null : checksummed(o.to, '--to (or --create to deploy a contract)');
    let data = o.data || '0x';
    if (o.create) {
      // Code from --data or --code-file (hex text, or a compiler artifact with bytecode.object); constructor values via --sig 'constructor(types)' -- values.
      if (o['code-file']) { const t = readFileSync(o['code-file'], 'utf8').trim(); let j = null; try { j = JSON.parse(t); } catch {} data = j ? (j.bytecode?.object ?? j.bytecode) : t; }
      if (typeof data !== 'string' || !/^(0x)?([0-9a-fA-F]{2})+$/.test(data)) stop('--create needs the creation code: --data 0x… or --code-file <hex file or compiler artifact> (unlinked libraries are not handled)');
      if (!data.startsWith('0x')) data = '0x' + data;
      if (o.sig) data += cast('abi-encode', o.sig, ...o._.slice(1)).slice(2);
      if ((data.length - 2) / 2 > 49152) stop('creation code is over the 49152-byte limit');
    } else if (o.sig) data = cast('calldata', o.sig, ...o._.slice(1));
    if (!/^0x([0-9a-fA-F]{2})*$/.test(data)) stop('--data is not hex');
    const rec = stageTx(c, c.key, from, to, wei(o.value || '0'), lc(data), o.path, { wallet: pickWallet(o), maxFee: o['max-fee'], tip: o.tip, gasLimit: o['gas-limit'], legacy: o.legacy, gasPrice: o['gas-price'], auth, local: { call: o.sig ? `${o.create ? 'new contract, ' : ''}${o.sig} ${o._.slice(1).join(' ')}` : o.create ? 'new contract' : null } });
    return report(rec, next);
  }
  if (kind === 'safe-exec') {
    const c = chainFrom(o, o.chain); if (!safeApi(c)) stop('no Safe service configured for that chain (--safe-service <url> gives one)');
    const h = o._[1]; if (!/^0x[0-9a-fA-F]{64}$/.test(h || '')) stop('give the Safe transaction hash');
    const from = checksummed(o.from, '--from');
    const url = `${safeApi(c)}/api/v1/multisig-transactions/${h}/`; const g = safeGet(url);
    if (!/^2/.test(g.code)) stop(`Safe's service answered HTTP ${g.code === '000' ? 'nothing' : g.code} for ${url}${g.code === '429' ? '. ' + tooMany(url) : ''}`);
    const t = JSON.parse(g.body);
    if (t.isExecuted) stop('Safe\'s service says it is already executed');
    const safe = cast('to-check-sum-address', t.safe); const rpc = c.rpc[0];
    const sNonce = onAllNodes(c, (u) => first(cast('call', '--rpc-url', u, safe, 'nonce()(uint256)')));
    if (String(t.nonce) !== sNonce) stop(`Safe nonce on chain is ${sNonce}, the transaction has ${t.nonce}`);
    const thr = Number(first(cast('call', '--rpc-url', rpc, safe, 'getThreshold()(uint256)')));
    const cs = [...t.confirmations].sort((a, b) => (BigInt(a.owner) < BigInt(b.owner) ? -1 : 1));
    if (cs.length < thr) stop(`only ${cs.length} signatures, threshold ${thr}`);
    if (t.operation === 1 && !MSCO.includes(lc(t.to))) stop('delegate call to something other than MultiSendCallOnly');
    const f = [t.to, String(t.value), t.data || '0x', String(t.operation), String(t.safeTxGas), String(t.baseGas), String(t.gasPrice), t.gasToken || Z, t.refundReceiver || Z];
    const onchain = cast('call', '--rpc-url', rpc, safe, 'getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)(bytes32)', ...f, String(t.nonce));
    if (lc(onchain) !== lc(h)) stop('the Safe computes a different hash for these fields');
    const sigs = '0x' + cs.map((x) => x.signature.slice(2)).join('');
    const data = cast('calldata', 'execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)', ...f, sigs);
    if (cast('call', '--rpc-url', rpc, safe, 'isOwner(address)(bool)', from) === 'true') console.log('   note: the sending key is a Safe owner. A key that is not an owner is the safer choice for executions.');
    const rec = stageTx(c, c.key, from, safe, '0', lc(data), o.path, { wallet: pickWallet(o), maxFee: o['max-fee'], tip: o.tip, legacy: o.legacy, gasPrice: o['gas-price'], local: { safeTxHash: h, safeNonce: sNonce, signatures: cs.length } });
    return report(rec);
  }
  if (kind === 'safe-sign') {
    const p = JSON.parse(readFileSync(o._[1], 'utf8')); const s = p.safeTx;
    const c = chainFrom(o, String(p.chainId)); const chainKey = c.key;
    const signer = checksummed(o.signer, '--signer'); const safe = checksummed(p.safe, 'the Safe');
    const st = { to: cast('to-check-sum-address', s.to), value: String(s.value), data: lc(s.data || '0x'), operation: Number(s.operation), safeTxGas: String(s.safeTxGas), baseGas: String(s.baseGas),
      gasPrice: String(s.gasPrice), gasToken: cast('to-check-sum-address', s.gasToken), refundReceiver: cast('to-check-sum-address', s.refundReceiver), nonce: String(s.nonce) };
    const rpc = c.rpc[0];
    if (cast('call', '--rpc-url', rpc, safe, 'isOwner(address)(bool)', signer) !== 'true') stop('the signer is not an owner of this Safe');
    const hash = onAllNodes(c, (u) => cast('call', '--rpc-url', u, safe, 'getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)(bytes32)',
      st.to, st.value, st.data, String(st.operation), st.safeTxGas, st.baseGas, st.gasPrice, st.gasToken, st.refundReceiver, st.nonce));
    const bundle = { v: 1, kind: 'safe-sign', chainId: c.id, safe, signer, safeTx: st };
    const rec = { id: hash.slice(2, 14), hash, bundle, local: { chain: chainKey, node: nodeOf(c), path: o.path, wallet: pickWallet(o), stagedAt: new Date().toISOString(), request: p.request || p.requestId || null } };
    save(rec); return report(rec);
  }
  if (kind === 'typed-data') {
    // Generic EIP-712, as eth_signTypedData_v4 takes it. The bundle is the signed content and nothing else.
    if (!o._[1]) stop('give the typed data file: csign stage typed-data --signer <addr> <file.json>');
    let j; try { j = JSON.parse(readFileSync(o._[1], 'utf8')); } catch (e) { stop('the file is not JSON: ' + e.message); }
    const signer = checksummed(o.signer, '--signer'); const typed = T.normalizeTyped(j); const h = T.typedHashes(typed);
    const id = typed.domain.chainId; const chainKey = Object.keys(CHAINS).find((k) => String(CHAINS[k].id) === id);
    const bundle = { v: 1, kind: 'typed-data', signer, typed };
    const rec = { id: h.digest.slice(2, 14), hash: h.digest, bundle, local: { chain: chainKey || (id === undefined ? 'none' : 'id ' + id), path: o.path, wallet: pickWallet(o), stagedAt: new Date().toISOString(),
      domainHash: h.domainHash, messageHash: h.messageHash, call: 'typed data ' + typed.primaryType } };
    save(rec); return report(rec);
  }
  if (kind === 'message') {
    // EIP-191 personal_sign. The bytes travel as hex, so what is signed is exact to the byte whatever they hold.
    const signer = checksummed(o.signer, '--signer'); const message = messageBytes(o); const hash = T.eip191Hash(message);
    const text = T.utf8Text(message); // cast hashes text itself: a second calculation, where the text can be given to it as an argument
    if (text !== null && !text.startsWith('0x') && !text.includes('\0') && cast('hash-message', '--', text) !== hash) stop('cast computes a different EIP-191 hash for this text');
    const rec = { id: hash.slice(2, 14), hash, bundle: { v: 1, kind: 'message', signer, message }, local: { chain: 'none', path: o.path, wallet: pickWallet(o), stagedAt: new Date().toISOString(), call: 'message' } };
    save(rec); return report(rec);
  }
  if (kind === 'safe-message') {
    // A message signed in a Safe's name: each owner signs SafeMessage(bytes message) under the Safe's domain, where
    // message is the inner hash. The Safe computes that hash on chain too (its compatibility fallback handler).
    const c = chainFrom(o, o.chain); const signer = checksummed(o.signer, '--signer'); const safe = checksummed(o.safe, '--safe');
    const bundle = { v: 1, kind: 'safe-message', chainId: c.id, safe, signer }; let inner;
    if (o['typed-data']) {
      if (['text', 'file', 'hex'].some((k) => o[k] !== undefined)) stop('give either --typed-data or a message, not both');
      let j; try { j = JSON.parse(readFileSync(o['typed-data'], 'utf8')); } catch (e) { stop('the typed data file is not JSON: ' + e.message); }
      bundle.typed = T.normalizeTyped(j); inner = T.typedHashes(bundle.typed).digest;
    } else {
      bundle.message = messageBytes(o); inner = T.eip191Hash(bundle.message);
      if (T.utf8Text(bundle.message) === null) stop("Safe's service takes a message only as UTF-8 text, and these bytes are not");
    }
    if (cast('call', '--rpc-url', c.rpc[0], safe, 'isOwner(address)(bool)', signer) !== 'true') stop('the signer is not an owner of this Safe');
    const h = T.typedHashes(T.safeMessageTyped(c.id, safe, inner));
    let onchain; try { onchain = onAllNodes(c, (u) => cast('call', '--rpc-url', u, safe, 'getMessageHash(bytes)(bytes32)', inner)); }
    catch (e) { stop(/revert/i.test(e.message) ? "the Safe did not compute a message hash. It needs Safe's compatibility fallback handler, without which apps cannot check its signatures: " + e.message : "a node could not be asked for the Safe's message hash: " + e.message); }
    if (lc(onchain) !== lc(h.digest)) stop(`the Safe computes a different message hash (${onchain}) than this machine (${h.digest})`);
    const rec = { id: h.digest.slice(2, 14), hash: h.digest, bundle, local: { chain: c.key, node: nodeOf(c), path: o.path, wallet: pickWallet(o), stagedAt: new Date().toISOString(), inner, domainHash: h.domainHash, messageHash: h.messageHash, call: 'Safe message' } };
    save(rec); return report(rec);
  }
  stop('stage what? tx | safe-exec | safe-sign | typed-data | message | safe-message');
}
function report(rec, next = true) {
  const b = rec.bundle;
  if (b.kind === 'typed-data') return reportTyped(rec, next);
  if (b.kind === 'message' || b.kind === 'safe-message') return reportMessage(rec, next);
  console.log(`staged ${rec.id}   (${b.kind} on ${rec.local.chain}, nothing signed)`);
  if (b.kind === 'tx') {
    console.log(`   from ${b.from}\n   to   ${b.to ?? `none: creates a contract at ${rec.local.creates}`}`);
    console.log(`   value ${b.value} wei   nonce ${b.nonce}   gas limit ${b.gasLimit}   ${b.type === 0 ? `gas price ${b.gasPrice} wei   legacy (type 0)` : `max fee ${b.maxFeePerGas} wei   tip ${b.maxPriorityFeePerGas} wei`}`);
    for (const a of b.authorizationList || []) console.log(`   authorization: the account that signed it runs the code at ${a.address} (chain ${a.chainId === '0' ? 'any' : a.chainId}, nonce ${a.nonce})`);
    if (rec.local.call) console.log(`   call ${rec.local.call}`);
    if (rec.local.safeTxHash) console.log(`   executes Safe transaction ${rec.local.safeTxHash} (Safe nonce ${rec.local.safeNonce}, ${rec.local.signatures} signatures)`);
    console.log(`   data ${b.data.slice(0, 74)}${b.data.length > 74 ? `… (${(b.data.length - 2) / 2} bytes)` : ''}`);
    console.log(`   signing hash (this machine's own calculation): ${rec.hash}`);
  } else {
    console.log(`   Safe ${b.safe}   signer ${b.signer}   Safe nonce ${b.safeTx.nonce}`);
    const s = b.safeTx; if (lc(s.to) === lc(b.safe) && s.value === '0' && s.data === '0x' && s.operation === 0) console.log(`   a rejection: an empty transaction to the Safe itself, which uses up nonce ${s.nonce}`);
    console.log(`   Safe transaction hash (computed by the Safe on chain): ${rec.hash}`);
  }
  if (next) console.log(`next:  csign sign ${rec.id}     (shows the QR for the phone and asks the signer)`);
  return rec;
}

// The Safe delegate time code covers one hour; past it, Safe's service may refuse the signature.
const delegateLine = (d) => { const f = (x) => x.toISOString().slice(0, 16).replace('T', ' '); const over = Date.now() > d.to.getTime() ? '  (that hour is over: Safe\'s service may refuse it; make a new file)' : '';
  return `   Safe delegate registration: adds (or removes) ${d.delegate} as a delegate of the signer on Safe's service for chain ${d.chainId}\n   time code ${d.totp}: ${f(d.from)} to ${f(d.to).slice(11)} UTC${over}`; };
// A permit, with the token as this computer reads it from the chain: a help for the person, never sent to the phone.
function permitLines(t) {
  const p = T.permitSummary(t); if (!p) return;
  const key = Object.keys(CHAINS).find((k) => String(CHAINS[k].id) === t.domain.chainId); const units = (v, d) => { const n = BigInt(v), b = 10n ** BigInt(d); return `${n / b}${n % b ? '.' + (n % b).toString().padStart(d, '0').replace(/0+$/, '') : ''}`; };
  console.log(`   ${p.what}: spender ${p.spender}, signature usable until ${p.until} (unix seconds)`);
  for (const x of p.items) {
    let reading = '';
    if (key && x.amount !== 'unlimited') try { const sym = cast('call', '--rpc-url', CHAINS[key].rpc[0], x.token, 'symbol()(string)').replace(/"/g, ''); const dec = Number(first(cast('call', '--rpc-url', CHAINS[key].rpc[0], x.token, 'decimals()(uint8)')));
      reading = `   (this computer reads the token as ${sym}, ${dec} decimals: ${units(x.amount, dec)} ${sym}; the phone does not show this)`; } catch { reading = '   (the token could not be read from the chain)'; }
    console.log(`   token ${x.token}  amount ${x.amount}${x.expiration !== undefined ? `  allowance until ${x.expiration}` : ''}${reading}`);
  }
}
function typedLines(t) {
  const d = T.safeDelegate(t); const dom = t.domain;
  console.log(`   domain ${['name', 'version', 'chainId', 'verifyingContract', 'salt'].filter((k) => k in dom).map((k) => `${k} ${JSON.stringify(dom[k])}`).join('   ')}`);
  if (d) console.log(delegateLine(d)); permitLines(t);
  const m = JSON.stringify(t.message); console.log(`   message (${t.primaryType}) ${m.slice(0, 160)}${m.length > 160 ? `… (${m.length} characters)` : ''}`);
}
function reportMessage(rec, next) {
  const b = rec.bundle; const safe = b.kind === 'safe-message';
  console.log(`staged ${rec.id}   (${safe ? 'Safe message on ' + rec.local.chain : 'message'}, nothing signed)`);
  console.log(safe ? `   Safe ${b.safe}   signing as owner ${b.signer}` : `   signer ${b.signer}`);
  if (b.typed) typedLines(b.typed);
  else { const text = T.utf8Text(b.message); const n = (b.message.length - 2) / 2; console.log(text !== null ? `   message, ${n} bytes of text: ${JSON.stringify(text.slice(0, 200))}${text.length > 200 ? '…' : ''}` : `   message, ${n} bytes, not text: ${b.message.slice(0, 98)}${n > 48 ? '…' : ''}`); }
  if (safe) {
    console.log(`   hash of the message inside ${rec.local.inner}`);
    console.log(`   domain hash  ${rec.local.domainHash}\n   message hash ${rec.local.messageHash}   (a device that signs by hash shows these two)`);
    console.log(`   Safe message hash ${rec.hash}   (computed by the Safe on chain and by this machine)`);
  } else console.log(`   EIP-191 hash ${rec.hash}   (the device shows the message itself; the signature is made over this hash)`);
  if (next) console.log(`next:  csign sign ${rec.id}     (shows the QR for the phone and asks the signer; ${safe ? "posts the signature to Safe's service" : 'prints the signature, posts nothing'})`);
  return rec;
}
function reportTyped(rec, next) {
  const b = rec.bundle; const t = b.typed;
  console.log(`staged ${rec.id}   (typed data, ${rec.local.chain === 'none' ? 'no chain in the domain' : 'chain ' + rec.local.chain}, nothing signed)`);
  console.log(`   signer ${b.signer}   primary type ${t.primaryType}`);
  typedLines(t);
  console.log(`   domain hash  ${rec.local.domainHash}\n   message hash ${rec.local.messageHash}   (the Ledger shows these two)`);
  console.log(`   signed hash  ${rec.hash}   (this machine's own calculation)`);
  if (next) console.log(`next:  csign sign ${rec.id}     (shows the QR for the phone and asks the signer; prints the signature, posts nothing)`);
  return rec;
}

// ---------- show ----------
export function frames(rec, size) {
  const payload = deflateRawSync(Buffer.from(JSON.stringify(rec.bundle)), { level: 9 }).toString('base64url');
  const id = createHash('sha256').update(payload).digest('hex').slice(0, 8);
  // Equal parts (lengths differ by one character at most), so the last frame is not a much smaller code.
  const n = Math.ceil(payload.length / size); const at = (i) => Math.floor((i * payload.length) / n);
  return Array.from({ length: n }, (_, i) => `CS1:${id}:${i + 1}:${n}:${payload.slice(at(i), at(i + 1))}`);
}
// The smallest QR version that holds every frame. All frames are drawn at this one version, so the code keeps
// its size while it animates; a frame that needs less is padded, as the QR standard provides.
export function qrVersion(texts) { return Math.max(...texts.map((t) => QRCode.create(t, { errorCorrectionLevel: 'L' }).version)); }
export function qrText(text, quiet = 3, version) {
  const q = QRCode.create(text, { errorCorrectionLevel: 'L', version }); const n = q.modules.size; const d = q.modules.data;
  const dark = (x, y) => x >= 0 && y >= 0 && x < n && y < n && d[y * n + x];
  const lines = [];
  for (let y = -quiet; y < n + quiet; y += 2) {
    // Exact white and black from the fixed 256-colour table: a terminal theme can repaint the basic 16 colours
    // (one showed grey on near-black), but not these.
    let line = '\x1b[48;5;231m\x1b[38;5;16m';
    for (let x = -quiet; x < n + quiet; x++) { const a = dark(x, y), b = dark(x, y + 1); line += a && b ? '█' : a ? '▀' : b ? '▄' : ' '; }
    lines.push(line + '\x1b[0m');
  }
  return lines.join('\n');
}
// Without --chunk, the largest frame whose code fits the window as it is at the start (three lines stay for the
// footer). The frames are fixed from then on: changing their count mid-scan would confuse the phone. The smallest,
// 56, still fits a 24-line window with the footer (QR version 4, 20 lines, for up to 999 frames).
const CHUNKS = [360, 300, 240, 200, 160, 130, 100, 80, 56];
const FOOT = 3;
// Half blocks draw two rows of the code per line of text. Line spacing above 1.0, or a font whose blocks do not
// fill the line, leaves white seams between those lines, and the phone cannot read the code.
const SEAMS = 'Gaps between rows? Use --qr-window, or set line spacing to 1.0.';
const atChunk = (rec, c) => { const fr = frames(rec, c); return { fr, version: qrVersion(fr) }; };
export function fitFrames(rec, cols, rows) {
  let f;
  for (const c of CHUNKS) { f = atChunk(rec, c); const side = 17 + 4 * f.version + 6; if (Math.ceil(side / 2) + FOOT <= rows && side <= cols) break; }
  return f;
}
// Animated QR. start() returns a stop function. Line wrap is off while it runs and every line is cleared to its
// end, so a footer longer than the window cannot wrap, scroll the screen and pile up.
function animate(rec, o, footer) {
  const ms = Number(o.ms || 220); let i = 0;
  const out = process.stdout;
  const { fr, version } = o.chunk ? atChunk(rec, Number(o.chunk)) : out.rows ? fitFrames(rec, out.columns || 80, out.rows) : atChunk(rec, 360);
  const codes = fr.map((t) => qrText(t, 3, version).split('\n'));
  out.write('\x1b[?25l\x1b[?7l\x1b[2J');
  const draw = () => {
    const cols = out.columns || 80; const rows = out.rows || 24;
    const qr = codes[i]; const fits = qr.length + FOOT <= rows;
    const foot = [`${rec.id}   frame ${String(i + 1).padStart(String(fr.length).length)} of ${fr.length}`, footer, SEAMS].map((l) => ' ' + l.slice(0, cols - 2));
    out.write('\x1b[H' + (fits ? qr : qr.slice(0, rows - FOOT - 1)).map((l) => l + '\x1b[K').join('\n') + '\n' + foot.map((l) => l + '\x1b[K').join('\n') + (fits ? '' : '\n make this window taller or the text smaller: the code is cut off\x1b[K') + '\x1b[J');
    i = (i + 1) % fr.length;
  };
  draw(); const timer = setInterval(draw, ms);
  return () => { clearInterval(timer); out.write('\x1b[?7h\x1b[?25h\x1b[2J\x1b[H'); };
}
// The same frames as one offline page, for when no terminal is on screen (csign run by an agent or a script) or
// --qr-window is given. Each frame is an SVG code with a white quiet zone, cycled at the terminal's pace by a few
// lines of script. The page loads nothing: its policy allows only its own script and style, by their hashes.
const esc = (t) => String(t).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const sri = (t) => `'sha256-${createHash('sha256').update(t).digest('base64')}'`;
export function qrHtml(rec, o, footer) {
  const { fr, version } = atChunk(rec, Number(o.chunk || 360)); const ms = Math.max(50, Number(o.ms || 220)) | 0; const Q = 4;
  const svgs = fr.map((t, i) => {
    const q = QRCode.create(t, { errorCorrectionLevel: 'L', version }).modules; const n = q.size; let d = '';
    for (let y = 0; y < n; y++) for (let x = 0; x < n;) { if (!q.data[y * n + x]) { x++; continue; } let r = 1; while (x + r < n && q.data[y * n + x + r]) r++; d += `M${x + Q} ${y + Q}h${r}v1h-${r}z`; x += r; }
    return `<svg class="${i ? 'f' : 'f on'}" viewBox="0 0 ${n + 2 * Q} ${n + 2 * Q}" shape-rendering="crispEdges" role="img" aria-label="frame ${i + 1} of ${fr.length}"><rect width="${n + 2 * Q}" height="${n + 2 * Q}" fill="#fff"/><path fill="#000" d="${d}"/></svg>`;
  });
  const css = 'html,body{margin:0;background:#111;color:#eee;font:16px/1.4 system-ui,sans-serif}main{display:flex;flex-direction:column;align-items:center;padding:1vh 2vw}.f{display:none;width:min(96vw,calc(100vh - 8em));height:auto}.f.on{display:block}p{margin:.4em 0;max-width:60em;text-align:center}';
  const js = fr.length < 2 ? '' : `const f=document.querySelectorAll('.f'),c=document.getElementById('n');let i=0;setInterval(()=>{f[i].classList.remove('on');i=(i+1)%f.length;f[i].classList.add('on');c.textContent=i+1},${ms});`;
  const csp = `default-src 'none'; style-src ${sri(css)}; script-src ${js ? sri(js) : "'none'"}; img-src 'none'; base-uri 'none'; form-action 'none'`;
  return `<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${csp}"><meta name="viewport" content="width=device-width,initial-scale=1"><title>csign ${esc(rec.id)}</title><style>${css}</style></head>
<body><main>${svgs.join('')}<p>${esc(rec.id)}   frame <span id="n">1</span> of ${fr.length}</p><p>${esc(footer)}</p><p>Scan it with the verifier page on the phone. This file is deleted when signing ends.</p></main>${js ? `<script>${js}</script>` : ''}</body></html>
`;
}
// Writes the page to a new private folder, opens it, and returns the function that deletes it. It is deleted however
// signing ends: done, refused, Ctrl-C, or the process being stopped. COUNTERSIGN_OPENER names the program that opens
// it (empty: none, only the path is printed).
function qrWindow(rec, o, footer) {
  const dir = mkdtempSync(join(tmpdir(), 'csign-qr-')); chmodSync(dir, 0o700); const f = join(dir, `qr-${rec.id}.html`);
  let gone = false; const sigs = { SIGINT: 2, SIGTERM: 15, SIGHUP: 1 }; const on = {};
  const clean = () => { if (gone) return; gone = true; try { rmSync(dir, { recursive: true, force: true }); } catch { /* already gone */ } process.removeListener('exit', clean); for (const s in on) process.removeListener(s, on[s]); };
  process.on('exit', clean);
  // Other handlers (the signing route's own Ctrl-C) still run; with none, the process ends as it would have.
  for (const s in sigs) { on[s] = () => { clean(); if (!process.listenerCount(s)) process.exit(128 + sigs[s]); }; process.on(s, on[s]); }
  writeFileSync(f, qrHtml(rec, o, footer), { mode: 0o600 });
  console.log(`   QR window: ${f}\n   (open it if no window appeared; it is deleted when signing ends)`);
  const env = process.env.COUNTERSIGN_OPENER; const [cmd, ...args] = env !== undefined ? (env ? [env, f] : []) : process.platform === 'darwin' ? ['open', f] : process.platform === 'win32' ? ['cmd', '/c', 'start', '', f] : ['xdg-open', f];
  if (cmd) { try { const c = spawn(cmd, args, { stdio: 'ignore', detached: true }); c.on('error', () => console.log(`   (${cmd} could not open it: open the file yourself)`)); c.unref(); } catch { console.log(`   (${cmd} could not open it: open the file yourself)`); } }
  return clean;
}
// Where the QR goes while signing: the terminal when one is on screen; otherwise, or with --qr-window, a page in a
// window; nowhere with --no-show.
const onTerminal = () => !!(process.stdout.isTTY && process.stdin.isTTY);
const qrMode = (o) => (o['no-show'] ? 'none' : o['qr-window'] || !onTerminal() ? 'window' : 'terminal');
const showQr = (rec, o, footer) => { const m = qrMode(o); return m === 'terminal' ? animate(rec, o, footer) : m === 'window' ? qrWindow(rec, o, footer) : () => {}; };
function showLoop(rec, o, footer = 'any key to stop') {
  return new Promise((res) => {
    const stopAnim = o['qr-window'] ? qrWindow(rec, o, footer) : animate(rec, o, footer);
    const end = (d) => { stopAnim(); process.removeListener('SIGINT', end); if (process.stdin.isTTY) process.stdin.setRawMode(false); process.stdin.pause(); res(!!d && (d[0] === 13 || d[0] === 10)); };
    process.on('SIGINT', end);
    if (process.stdin.isTTY) { process.stdin.setRawMode(true); process.stdin.resume(); process.stdin.once('data', end); }
  });
}
// Runs the signing command while the QR stays on screen. Ctrl-C cancels both.
async function runWithQr(rec, o, args, w) {
  if (!w.hardware) {
    // No device screen to gate the signature, and cast may need the keyboard for a password: QR first, Enter, then sign.
    // Without a terminal there is no one to press Enter (cmdSign stops before this unless --no-show).
    if (!o['no-show'] && onTerminal() && !(await showLoop(rec, o, 'No device screen for this signer. Read it on the phone. Enter signs, any other key cancels.'))) stop('cancelled; nothing was signed');
    const r = spawnSync('cast', args, { encoding: 'utf8', stdio: ['inherit', 'pipe', 'pipe'] });
    return { status: r.status, stdout: r.stdout || '', stderr: r.stderr || '' };
  }
  const name = w.kind === 'trezor' ? 'Trezor' : 'Ledger';
  const footer = `On the ${name} now. Compare with the phone. Ctrl-C cancels.`; if (qrMode(o) !== 'terminal') console.log('   ' + footer);
  return new Promise((res) => {
    const stopAnim = showQr(rec, o, footer);
    const child = spawn('cast', args, { stdio: ['ignore', 'pipe', 'pipe'] }); let stdout = '', stderr = '';
    child.stdout.on('data', (d) => (stdout += d)); child.stderr.on('data', (d) => (stderr += d));
    const onInt = () => child.kill('SIGINT'); process.on('SIGINT', onInt);
    child.on('close', (status) => { process.removeListener('SIGINT', onInt); stopAnim(); res({ status, stdout, stderr }); });
  });
}
async function cmdShow(o) {
  const rec = load(o._[0]);
  if (o.frames) { console.log(frames(rec, Number(o.chunk || 360)).join('\n')); return; }
  if (o.once) { console.log(qrText(frames(rec, Number(o.chunk || 360))[0])); return; }
  await showLoop(rec, o); process.exit(0);
}

// ---------- sign ----------
const ledgerPath = (w) => w.path || (w['mnemonic-index'] !== undefined ? `m/44'/60'/${w['mnemonic-index']}'/0/0` : "m/44'/60'/0'/0/0");
const older = (v, than) => { const a = v.split('.').map(Number), b = than.split('.').map(Number); for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] < b[i]; return false; };
// Signs on the Ledger over USB without cast, so the device can first be given Ledger's signed description of the token.
// Returns the signed transaction, or null when the USB library is missing (the caller then uses cast).
async function signOnLedger(rec, o, w) {
  const b = rec.bundle; const raw = rec.local.rawUnsigned; const path = ledgerPath(w.raw);
  if (!(await L.available())) { console.log('   the USB library (node-hid) is not installed: signing through cast, which gives the device no token description'); return null; }
  if (!raw || keccak(raw) !== rec.hash) stop('the staged record does not hold the unsigned transaction it was staged with; stage again');
  let d; try { d = await L.deviceFor(b.from, path); } catch (e) { stop(e.message + '\n   (--via-cast signs through cast as before)'); }
  let note;
  try {
    const cfg = await d.config(); let desc = null;
    if (L.isTokenCall(b.to, b.data)) {
      const t = await L.tokenDescription(b.chainId, b.to, join(DIR, `ledger-tokens-${b.chainId}.json`));
      if (t.state === 'found') { desc = t; note = `The Ledger (app ${cfg.version}) is given Ledger's description of ${t.ticker}: it should show the token, amount and recipient.`; }
      else note = `No Ledger description for this token (${t.state === 'not-listed' ? "not on Ledger's list" : t.state === 'no-list' ? 'Ledger has no list for this chain' : "Ledger's list could not be fetched"}): the Ledger shows less.` + (older(cfg.version, '1.24.0') ? ` App ${cfg.version} does not show the hash for token calls; 1.24.0 does.` : ' Match the hash.');
    } else note = b.data === '0x' ? `On the Ledger (app ${cfg.version}): it shows the recipient and amount.` : `On the Ledger (app ${cfg.version}): a contract call, so match the hash.`;
    if (b.data !== '0x' && !desc && !cfg.blindSigning) note += ' Blind signing is off on the device: it may refuse this call.';
    if (qrMode(o) !== 'terminal') console.log('   ' + note);
    const stopAnim = showQr(rec, o, note + ' Compare with the phone. Ctrl-C cancels.');
    const onInt = () => { stopAnim(); d.close().finally(() => stop('cancelled here; if the Ledger still shows the transaction, reject it there')); }; process.on('SIGINT', onInt);
    try { const r = await L.signTransaction(d, path, raw, desc); stopAnim(); if (desc && !r.described) console.log('   note: the device did not accept the token description'); return r.signed; }
    catch (e) { stopAnim(); stop('not signed: ' + e.message); }
    finally { process.removeListener('SIGINT', onInt); }
  } finally { await d.close(); }
}
// Signs on a Trezor through trezorctl (cli/trezor.mjs): first reads the address at the path, which must be `who`,
// then runs sign(ctx) with the QR on screen. Returns what sign() returns, or null when trezorctl is missing (the caller
// then uses cast, which reaches older Trezors only).
async function signOnTrezor(rec, o, w, who, note, sign) {
  if (!TZ.version()) { console.log('   ' + TZ.MISSING); return null; }
  let ctx; try { ctx = await TZ.prepare(who, TZ.defaultPath(w.raw)); } catch (e) { stop(e.message); }
  const text = note(ctx.model); if (qrMode(o) !== 'terminal') console.log('   ' + text);
  ctx.start = () => showQr(rec, o, text + ' Ctrl-C cancels.');
  try { return await sign(ctx); } catch (e) { stop('not signed: ' + e.message); }
}
// The two halves of a Safe transaction hash. A Trezor Model One signs by them and shows both; newer models are given
// the message hash to show. They must give back the staged hash, or nothing is signed.
function safeHashParts(b, hash) {
  const s = b.safeTx;
  const domainHash = keccak(cast('abi-encode', 'f(bytes32,uint256,address)', '0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218', String(b.chainId), b.safe));
  const messageHash = keccak(cast('abi-encode', 'f(bytes32,address,uint256,bytes32,uint8,uint256,uint256,uint256,address,address,uint256)', '0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8',
    s.to, s.value, keccak(s.data), String(s.operation), s.safeTxGas, s.baseGas, s.gasPrice, s.gasToken, s.refundReceiver, s.nonce));
  if (lc(keccak('0x1901' + domainHash.slice(2) + messageHash.slice(2))) !== lc(hash)) stop('the domain and message hashes do not give the staged Safe transaction hash; stage again');
  return { domainHash, messageHash };
}
// Lists the connected Ledgers: app version, whether blind signing is on, and the address at a path. Reads only.
async function cmdLedger(o) {
  const path = ledgerPath(o); const all = await L.devices(); if (!all.length) stop('no Ledger is connected');
  for (const d of all) {
    const name = d.info.product || 'Ledger';
    if (d.error) { console.log(`${name}: ${d.error}`); continue; }
    try { const cfg = await d.config(); console.log(`${name}: Ethereum app ${cfg.version}, blind signing ${cfg.blindSigning ? 'on' : 'off'}\n   ${path}  ${cast('to-check-sum-address', await d.address(path))}`); if (older(cfg.version, '1.24.0')) console.log('   this app version does not show the transaction hash for token transfers and approvals; 1.24.0 does'); }
    catch (e) { console.log(`${name}: ${e.message}`); }
    await d.close();
  }
}
// cast takes the first Ledger it finds. Check first that a connected one has the signer's address at this path, and
// that it is the only one, so the device asked is the device that holds the key.
async function onlyLedgerWith(addr, w) {
  if (w.kind !== 'ledger' || !(await L.available())) return;
  const d = await L.deviceFor(addr, ledgerPath(w.raw)).catch((e) => stop(e.message)); await d.close();
  const all = await L.devices(); for (const x of all) if (!x.error) await x.close();
  if (all.length > 1) stop('more than one Ledger is connected. Leave only the one that holds ' + addr + ' plugged in: the signing program cannot choose between them.');
}
// Signatures that are not transactions (typed data, a message, a Safe message): signed through cast or trezorctl, checked against
// this machine's own hash, written to a file. A Safe message then goes to Safe's service; the others go nowhere.
const messageBytes = (o) => {
  const given = ['text', 'file', 'hex'].filter((k) => o[k] !== undefined);
  if (given.length !== 1 || o[given[0]] === true) stop('give the message with exactly one of --text "…", --file <path> or --hex 0x…');
  const hex = o.text !== undefined ? '0x' + Buffer.from(String(o.text), 'utf8').toString('hex') : o.file !== undefined ? '0x' + readFileSync(o.file).toString('hex') : String(o.hex).toLowerCase();
  if (!/^0x([0-9a-f]{2})+$/.test(hex)) stop('the message is empty, or --hex is not whole bytes of hex');
  if (hex.length > 2 + 2 * 16384) stop('the message is over 16384 bytes'); return hex;
};
async function signTyped(rec, o, w) {
  const b = rec.bundle; const out = o.out || join(DIR, rec.id + '.signature'); const safe = b.kind === 'safe-message';
  if (rec.signed && !o.force) stop(safe ? (rec.published ? 'already signed and posted' : `already signed; \`csign publish ${rec.id}\` posts it`) : `already signed; the signature is in ${rec.local.signatureFile || 'the record ' + rec.id}`);
  const d = b.typed && T.safeDelegate(b.typed); if (d && Date.now() > d.to.getTime()) console.log(delegateLine(d).split('\n')[1]);
  // What cast is given: the typed data as staged; for a Safe message the SafeMessage around the inner hash; a message as hex, which cast decodes to the bytes.
  const outer = b.kind === 'typed-data' ? b.typed : safe ? T.safeMessageTyped(b.chainId, b.safe, b.typed ? T.typedHashes(b.typed).digest : T.eip191Hash(b.message)) : null;
  if (outer && T.typedHashes(outer).digest !== rec.hash) stop('the record does not match its bundle; stage again');
  const tmp = mkdtempSync(join(tmpdir(), 'csign-')); const tf = join(tmp, 'typed.json'); if (outer) writeFileSync(tf, JSON.stringify(outer));
  try {
    await onlyLedgerWith(b.signer, w);
    // A Trezor through trezorctl: typed data with the message hash for the device to show (by the two hashes on a
    // Model One); a message only as text, since trezorctl takes text and would change other bytes.
    let sig = null;
    if (w.kind === 'trezor' && !o['via-cast']) {
      if (!outer && TZ.messageText(b.message) === null) stop('a Trezor signs a message through trezorctl only as text, and these bytes are not plain UTF-8 text that trezorctl would pass on unchanged. Nothing was signed. Use another signer, or --via-cast (older Trezors only).');
      const h = outer ? T.typedHashes(outer) : null;
      const r = await signOnTrezor(rec, o, w, b.signer, (m) => (outer ? TZ.typedNote(m, { messageHash: !!TZ.pythonOf(TZ.which()) }) : TZ.messageNote(m)),
        (ctx) => (outer ? TZ.signTypedData(tf, ctx, { domainHash: h.domainHash, messageHash: h.messageHash }) : TZ.signMessage(b.message, ctx)));
      sig = r?.signature ?? null;
    }
    if (sig === null) {
      const r = await runWithQr(rec, o, ['wallet', 'sign', ...w.args, ...(outer ? ['--data', '--from-file', tf] : [b.message])], w);
      if (r.status !== 0) stop('not signed' + (r.stderr.trim() ? ':\n' + r.stderr.trim().split('\n').slice(-4).join('\n') : ''));
      sig = r.stdout.trim();
    }
    try { cast('wallet', 'verify', '--address', b.signer, '--no-hash', rec.hash, sig); } catch { stop('the signature is not from the signer over the staged hash. Not kept.'); }
    writeFileSync(out, sig + '\n'); rec.signed = sig; rec.local.signatureFile = out; save(rec);
    console.log(`   signed; the signature is from ${b.signer} over the staged hash\n${sig}\n   written to ${out}.${safe ? '' : ' csign posts it nowhere: send it where it is needed.'}`);
  } finally { rmSync(tmp, { recursive: true, force: true }); }
  if (!safe) return;
  if (o['no-publish']) { console.log(`next:  csign publish ${rec.id}   (posts the signature to Safe's service)`); return; }
  return cmdPublish({ _: [rec.id] });
}
// The request that puts an owner's signature on a Safe message at Safe's service: a new message carries the message
// itself (text, or the typed data) and the service works out the hash; a known one gets the signature added.
export function safeMessageRequest(api, rec, known) {
  const b = rec.bundle;
  return known ? { url: `${api}/v1/messages/${rec.hash}/signatures/`, body: { signature: rec.signed } }
    : { url: `${api}/v1/safes/${b.safe}/messages/`, body: { message: b.typed || T.utf8Text(b.message), signature: rec.signed } };
}
// The signed transaction, decoded by cast, must equal the staged bundle field by field: the sender recovered from the
// signature, every field of the bundle's type, and nothing more (no access list or authorization that was not staged).
// A legacy transaction must carry the chain id in its signature (EIP-155), so it cannot be replayed on another chain.
export function sameAsStaged(signed, b) {
  let t; try { t = JSON.parse(cast('decode-transaction', signed, '--json')); if (typeof t === 'string') t = JSON.parse(t); } catch { return false; }
  const n = (x) => (x === undefined || x === null ? null : BigInt(x).toString()); const ty = b.type ?? 2;
  const common = lc(t.signer || '') === lc(b.from) && lc(t.to || '') === lc(b.to || '') && lc(t.input || '') === b.data && n(t.nonce) === b.nonce && n(t.gas) === b.gasLimit && n(t.chainId) === String(b.chainId) &&
    n(t.value) === b.value && !(t.accessList || []).length;
  if (!common) return false;
  if (ty === 0) return t.type === '0x0' && n(t.gasPrice) === b.gasPrice && t.maxFeePerGas === undefined && !t.authorizationList &&
    [2n * BigInt(b.chainId) + 35n, 2n * BigInt(b.chainId) + 36n].includes(BigInt(t.v));
  const fees = n(t.maxFeePerGas) === b.maxFeePerGas && n(t.maxPriorityFeePerGas) === b.maxPriorityFeePerGas;
  if (ty === 2) return t.type === '0x2' && fees && !(t.authorizationList || []).length;
  if (ty === 4) {
    const got = t.authorizationList || []; const want = b.authorizationList || [];
    return t.type === '0x4' && fees && want.length > 0 && got.length === want.length && want.every((a, i) => { const g = got[i] || {};
      return n(g.chainId) === a.chainId && lc(g.address || '') === lc(a.address) && n(g.nonce) === a.nonce && Number(n(g.yParity)) === a.yParity && n(g.r) === n(a.r) && n(g.s) === n(a.s); });
  }
  return false;
}
async function cmdSign(o) {
  const rec = load(o._[0]); const b = rec.bundle;
  const w = walletOf(o, rec);
  // A hardware wallet is the gate: it waits for the person on its own screen, so an agent may run this and the QR goes
  // to a window. Any other signer is gated by Enter in a terminal; with neither, nothing would stand between the
  // computer and the signature.
  if (!w.hardware && !onTerminal() && !o['no-show']) stop(`this signer (${w.kind}) has no device screen to confirm on, and there is no terminal here to confirm in. Run \`csign sign ${rec.id}\` yourself in a terminal.`);
  if (['typed-data', 'message', 'safe-message'].includes(b.kind)) return signTyped(rec, o, w);
  const c = chainOfRec(rec); const rpc = c.rpc[0];
  if (rec.signed && !o.force) stop(rec.published ? 'already signed and published' : 'already signed; use `csign publish`');
  if (b.kind === 'tx') {
    // Neither hardware wallet signs a set-code transaction here: Ledger's Ethereum app leaves EIP-7702 out of its
    // standard build (1.24.0), and trezorctl and Trezor's library sign legacy and EIP-1559 transactions only.
    if (b.type === 4 && w.kind === 'ledger') stop("a set-code (EIP-7702) transaction cannot be signed on a Ledger: the standard build of Ledger's Ethereum app (1.24.0) leaves EIP-7702 out. Use another signer (see \`csign\` help); the phone is then a reading aid, not a check against this computer.");
    if (b.type === 4 && w.kind === 'trezor') stop("a set-code (EIP-7702) transaction cannot be signed on a Trezor: trezorctl and Trezor's library sign only legacy and EIP-1559 transactions (trezorctl can sign an EIP-7702 authorization, not the transaction that carries one). Use another signer (see \`csign\` help); the phone is then a reading aid, not a check against this computer.");
    if (cast('nonce', '--rpc-url', rpc, b.from) !== b.nonce) stop('the account nonce has moved since staging; stage again');
    let signed = w.kind === 'ledger' && !o['via-cast'] ? await signOnLedger(rec, o, w)
      : w.kind === 'trezor' && !o['via-cast'] ? await signOnTrezor(rec, o, w, b.from, (m) => TZ.txNote(b, m), (ctx) => TZ.signTx(b, ctx)) : null;
    if (signed === null) {
      const fee = b.type === 0 ? ['--legacy', '--gas-price', b.gasPrice] : ['--gas-price', b.maxFeePerGas, '--priority-gas-price', b.maxPriorityFeePerGas, ...(rec.local.auth || []).flatMap((a) => ['--auth', a])];
      const r = await runWithQr(rec, o, ['mktx', '--rpc-url', rpc, '--chain', String(c.id), ...w.args, '--from', b.from, '--nonce', b.nonce, '--gas-limit', b.gasLimit,
        ...fee, '--value', b.value, ...(b.to === null ? ['--create', b.data] : [b.to, ...(b.data !== '0x' ? [b.data] : [])])], w);
      if (r.status !== 0) stop('not signed' + (r.stderr.trim() ? ':\n' + r.stderr.trim().split('\n').slice(-4).join('\n') : ''));
      signed = r.stdout.trim();
    }
    if (!sameAsStaged(signed, b)) stop('the signed transaction differs from the staged one. Not kept, not published.');
    let t = JSON.parse(cast('decode-transaction', signed, '--json')); if (typeof t === 'string') t = JSON.parse(t);
    rec.signed = signed; rec.txid = t.hash; save(rec);
    console.log('   signed; the result equals the staged transaction field by field');
    if (o['no-publish']) { console.log(`next:  csign publish ${rec.id}`); return; }
    return cmdPublish({ _: [rec.id] });
  } else {
    const s = b.safeTx; const tmp = mkdtempSync(join(tmpdir(), 'csign-'));
    const typed = { types: { EIP712Domain: [{ name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }],
      SafeTx: [['to', 'address'], ['value', 'uint256'], ['data', 'bytes'], ['operation', 'uint8'], ['safeTxGas', 'uint256'], ['baseGas', 'uint256'], ['gasPrice', 'uint256'], ['gasToken', 'address'], ['refundReceiver', 'address'], ['nonce', 'uint256']].map(([name, type]) => ({ name, type })) },
      primaryType: 'SafeTx', domain: { chainId: String(b.chainId), verifyingContract: b.safe }, message: { ...s } };
    const tf = join(tmp, 'typed.json'); writeFileSync(tf, JSON.stringify(typed));
    await onlyLedgerWith(b.signer, w);
    try {
      const parts = w.kind === 'trezor' && !o['via-cast'] ? safeHashParts(b, rec.hash) : null;
      let sig = parts ? (await signOnTrezor(rec, o, w, b.signer, (m) => TZ.typedNote(m, { messageHash: !!TZ.pythonOf(TZ.which()) }), (ctx) => TZ.signTypedData(tf, ctx, parts)))?.signature ?? null : null;
      if (sig === null) {
        const r = await runWithQr(rec, o, ['wallet', 'sign', ...w.args, '--data', '--from-file', tf], w);
        if (r.status !== 0) stop('not signed' + (r.stderr.trim() ? ':\n' + r.stderr.trim().split('\n').slice(-4).join('\n') : ''));
        sig = r.stdout.trim();
      }
      try { cast('wallet', 'verify', '--address', b.signer, '--no-hash', rec.hash, sig); } catch { stop('the signature is not from the expected owner over the Safe transaction hash. Not kept.'); }
      rec.signed = sig; save(rec); console.log('   signed; the signature is from the expected owner over the staged hash');
    } finally { rmSync(tmp, { recursive: true, force: true }); }
    // One flow, as for a transaction: the signature goes to Safe's service, where the other owners see it.
    if (o['no-publish']) { console.log(`next:  csign publish ${rec.id}   (posts the signature to Safe's service)`); return; }
    return cmdPublish({ _: [rec.id] });
  }
}

// ---------- send: stage and sign in one command, for a person working without an agent ----------
// The check is the same as in the two-step flow: the phone reads the raw fields and the person approves on the
// device. It needs a person at a terminal, so a script or an agent that reaches for it is told to stage instead.
async function cmdSend(o) {
  if (!process.stdout.isTTY || !process.stdin.isTTY) stop('`send` shows the QR and asks the signer, so it needs a person at a terminal. From a script or an agent, use `csign stage tx`; the person then runs `csign sign <id>`.');
  if (o['no-show']) stop('`send` always shows the QR. To sign without it, stage and use `csign sign <id> --no-show`.');
  const rec = cmdStage({ ...o, _: ['tx', ...o._] }, false);
  await cmdSign({ ...o, _: [rec.id] });
}

// ---------- publish ----------
function cmdPublish(o) {
  const rec = load(o._[0]); const b = rec.bundle;
  if (b.kind === 'typed-data' || b.kind === 'message') stop(`a ${b.kind === 'message' ? 'message' : 'typed data'} signature has no one place to go, so csign does not post it.${rec.signed ? ` It is in ${rec.local.signatureFile}.` : ' Sign it first: csign sign ' + rec.id}`);
  if (b.kind === 'safe-message') {
    if (!rec.signed) stop('not signed yet'); const c = chainOfRec(rec);
    if (!safeApi(c)) stop(`Safe's service does not cover ${rec.local.chain}, so the signature was not posted. It is in ${rec.local.signatureFile}.`);
    const api = `${safeApi(c)}/api`;
    const kept = `The signature is kept in ${rec.local.signatureFile}: \`csign publish ${rec.id}\` tries again.`;
    const head = safeCurl(['-s', '-o', '/dev/null', '-w', '%{http_code}', '-m', '20', `${api}/v1/messages/${rec.hash}/`]).stdout;
    if (head === '429') stop(`Safe's service answered HTTP 429, too many requests. ${tooMany(api)}\n${kept}`);
    const q = safeMessageRequest(api, rec, head === '200');
    const r = safeCurl(['-s', '-m', '30', '-o', '/dev/stderr', '-w', '%{http_code}', '-X', 'POST', '-H', 'content-type: application/json', '--data', JSON.stringify(q.body), q.url]);
    if (r.stdout !== '201') stop(`Safe's service answered HTTP ${r.stdout || 'nothing'}: ${(r.stderr || '').slice(0, 400)}\n${r.stdout === '429' ? tooMany(q.url) + '\n' : ''}${kept}`);
    console.log(head === '200' ? 'signature added to the Safe message' : 'Safe message created with this signature'); rec.published = { at: new Date().toISOString() }; save(rec); return;
  }
  const c = chainOfRec(rec); const rpc = c.rpc[0];
  if (!rec.signed) stop('not signed yet');
  if (b.kind === 'tx') {
    const txid = cast('publish', '--async', '--rpc-url', rpc, rec.signed).replace(/["\s]/g, '');
    if (!/^0x[0-9a-f]{64}$/i.test(txid)) stop('unexpected answer from the node: ' + txid);
    console.log('published ' + txid);
    const r = JSON.parse(cast('receipt', '--rpc-url', rpc, txid, '--confirmations', '1', '--json'));
    console.log(`   status ${r.status === '0x1' ? 'success' : 'FAILED'}   block ${BigInt(r.blockNumber)}   gas used ${BigInt(r.gasUsed)}`);
    if (b.to === null) console.log(lc(r.contractAddress || '') === lc(rec.local.creates) ? `   contract created at ${rec.local.creates}` : `   WARNING: the node reports the contract at ${r.contractAddress}, staging expected ${rec.local.creates}`);
    rec.published = { txid, block: BigInt(r.blockNumber).toString(), status: r.status, ...(b.to === null ? { contract: r.contractAddress } : {}) }; save(rec);
  } else {
    const kept = `The signature is kept: \`csign publish ${rec.id}\` tries again.`;
    if (!safeApi(c)) stop(`Safe's service does not cover ${rec.local.chain}, so the signature was not posted. It is kept under ${rec.id}.`);
    const s = b.safeTx; const api = `${safeApi(c)}/api`;
    const head = safeCurl(['-s', '-o', '/dev/null', '-w', '%{http_code}', '-m', '20', `${api}/v1/multisig-transactions/${rec.hash}/`]).stdout;
    if (head === '429') stop(`Safe's service answered HTTP 429, too many requests. ${tooMany(api)}\n${kept}`);
    const post = (url, body) => safeCurl(['-s', '-m', '30', '-o', '/dev/stderr', '-w', '%{http_code}', '-X', 'POST', '-H', 'content-type: application/json', '--data', JSON.stringify(body), url]);
    const r = head === '200' ? post(`${api}/v1/multisig-transactions/${rec.hash}/confirmations/`, { signature: rec.signed })
      : post(`${api}/v2/safes/${b.safe}/multisig-transactions/`, { safe: b.safe, to: s.to, value: s.value, data: s.data === '0x' ? null : s.data, operation: s.operation, gasToken: s.gasToken,
        safeTxGas: Number(s.safeTxGas), baseGas: Number(s.baseGas), gasPrice: s.gasPrice, refundReceiver: s.refundReceiver, nonce: Number(s.nonce), contractTransactionHash: rec.hash, sender: b.signer, signature: rec.signed });
    if (r.stdout !== '201') stop(`Safe's service answered HTTP ${r.stdout || 'nothing'}: ${(r.stderr || '').slice(0, 400)}\n${r.stdout === '429' ? tooMany(api) + '\n' : ''}${kept}`);
    console.log(head === '200' ? 'signature added to the queued transaction' : 'transaction proposed with this signature'); rec.published = { at: new Date().toISOString() }; save(rec);
  }
}
function cmdList() {
  for (const f of readdirSync(DIR).filter((x) => /^[0-9a-f]{12}\.json$/.test(x))) { const r = JSON.parse(readFileSync(join(DIR, f), 'utf8'));
    console.log(`${r.id}  ${r.bundle.kind.padEnd(12)} ${r.local.chain.padEnd(8)} ${r.published ? 'published' : r.signed ? 'signed   ' : 'staged   '} ${r.local.stagedAt}  ${r.local.call || r.local.safeTxHash || r.local.request || ''}`); }
}

const HELP = `csign stage tx --chain <name|id> --from <addr> --to <addr> [--value 0.1ether] [--sig 'f(type,..)' -- args..] [--data 0x..] [--path "m/44'/60'/1'/0/0"]
csign stage tx --chain <c> --from <addr> --create (--code-file <artifact.json|hex file> | --data 0x..) [--sig 'constructor(type,..)' -- args..]   deploy a contract
csign stage safe-exec --chain <c> --from <addr> [--path ..] <safeTxHash>     execute a fully signed Safe transaction
csign stage safe-sign --signer <owner> [--path ..] <request-payload.json>    sign a Safe transaction as an owner
csign stage typed-data --signer <addr> [--path ..] <typed-data.json>        sign EIP-712 typed data (the JSON eth_signTypedData_v4 takes);
                                                                            the signature is printed and written to a file, not posted
csign stage message --signer <addr> [--path ..] (--text "…" | --file <path> | --hex 0x..)            sign a message (EIP-191, personal_sign)
csign stage safe-message --chain <c> --safe <addr> --signer <owner> [--path ..] (--text "…" | --file <path> | --hex 0x.. | --typed-data <file>)
                                                                            sign a message in a Safe's name as an owner; csign sign posts it to Safe's service
csign send --chain <c> --from <addr> --to <addr> [..as stage tx..]            stage and sign in one command, for a person at a terminal (not for agents)
csign show <id> [--frames] [--chunk n] [--ms 220]                            only the QR (or the frames as text), nothing signed;
                                                                            the code is sized to fit the window unless --chunk is given
csign sign <id> [--no-publish] [--no-show] [--qr-window]                     one flow: QR on screen while the device waits; signs, checks the result, publishes
                                                                            without a terminal on screen (run by an agent or a script), or with --qr-window,
                                                                            the QR opens as a page in a window (deleted afterwards); a signer without a device
                                                                            screen then refuses: run it yourself in a terminal. --no-show: no QR at all, for
                                                                            a person who checks another way. COUNTERSIGN_OPENER=<program> opens the page (empty: none)
csign sign <id> [--out <file>]                                               for typed data and messages: signs, checks, writes the signature (default next to the record)
csign publish <id>
csign list
csign ledger [--path "m/44'/60'/1'/0/0"]   connected Ledgers: app version, blind signing, address at the path (reads only)

chains: ${chainNames(false)}
testnets: ${chainNames(true)}
   any other EVM chain: --chain <id> --rpc-url <url> [--safe-service <url>]
   (--rpc-url and --safe-service also replace a known chain's nodes and Safe service; each is checked to be on the chain)
fees, at stage: --max-fee 2gwei --tip 0.1gwei (defaults per chain; from the node for a chain given by id). --gas-limit n
   --legacy [--gas-price 1gwei]   a legacy (type 0, EIP-155) transaction, for chains or wallets that need one
   --auth <signed authorization>[,..]   a set-code (EIP-7702, type 4) transaction carrying authorizations signed beforehand
      (cast wallet sign-auth). Neither a Ledger (standard build of its Ethereum app) nor a Trezor signs these; another signer must.

With a Ledger, a transaction is sent to the device directly over USB, with Ledger's signed description of the token
when it is a transfer or approval of a listed token, so the device shows token, amount and recipient. --via-cast signs through cast instead.
With --trezor, signing goes through trezorctl (\`uv tool install trezor\`), which reaches every current Trezor including the Safe 7
and fetches Trezor's network and token definitions. Quit Trezor Suite first. --via-cast uses cast (older Trezors only).
Typed data and Safe messages go with the message hash for the Trezor to show; a message must be plain text for trezorctl.

signer, at stage or at sign (default --ledger):  --ledger | --trezor  [--path "m/44'/60'/1'/0/0" | --mnemonic-index n]
   --mnemonic-index n is m/44'/60'/n'/0/0 on a Ledger (Ledger Live account n+1), m/44'/60'/0'/0/n on a Trezor (Trezor Suite "Ethereum #n+1")
   --account <name> | --keystore <file>  [--password-file f]     --aws | --gcp | --turnkey     --interactive
   Only a hardware wallet gives a second screen to compare with the phone. Raw keys and seed phrases on the command line are refused.

Safe's transaction service limits requests without an API key (HTTP 429). SAFE_API_KEY=<key> sends one with every request to it
   (https://api.safe.global only; SAFE_API_KEY_HOSTS=<host>[,..] adds the hosts of a --safe-service). csign never prints or stores it.
QR in the terminal with white gaps between rows: set the terminal's line spacing to 1.0, or use --qr-window.`;
const [cmd, ...rest] = process.argv.slice(2);
if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('csign')) {
  const o = parse(rest);
  try {
    if (cmd === 'stage') cmdStage(o); else if (cmd === 'show') await cmdShow(o); else if (cmd === 'sign') await cmdSign(o); else if (cmd === 'send') await cmdSend(o);
    else if (cmd === 'publish') cmdPublish(o); else if (cmd === 'list') cmdList(); else if (cmd === 'ledger') await cmdLedger(o); else console.log(HELP);
  } catch (e) { stop(e.message); }
}
