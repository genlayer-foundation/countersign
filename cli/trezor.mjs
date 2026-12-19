// Signs on a Trezor through `trezorctl` (the command-line tool of the `trezor` Python package). cast cannot talk to
// the Trezor Safe 7, which speaks the newer Trezor Host Protocol; trezorctl can, and it can also fetch Trezor's signed
// network and token definitions, so the device names the chain's coin and the token instead of "UNKN".
//
// Nothing that comes back is trusted: the caller checks a signed transaction field by field against the staged one,
// and a signature against the expected signer and hash, before anything is kept or published.
//
// One function per operation: signTx (legacy or EIP-1559), signTypedData (a typed-data file), signTypedDataHash (domain and message
// hashes, Model One only), signMessage (personal_sign). Each takes a context from prepare(): the session, the model
// and the start() of the QR animation that runs while the device waits.
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { delimiter, join } from 'node:path';

export const BIN = 'trezorctl';
export const MISSING = 'trezorctl is not installed (`uv tool install trezor` or `pipx install trezor`): signing through cast instead. cast cannot talk to the Trezor Safe 7 or any Trezor on the newer Trezor Host Protocol; those need trezorctl.';

// Trezor's own numbering: "Ethereum #1" in Trezor Suite is m/44'/60'/0'/0/0, "#2" is m/44'/60'/0'/0/1, and so on.
// Ledger Live counts the third part instead (m/44'/60'/n'/0/0). --mnemonic-index n gives Trezor's m/44'/60'/0'/0/n,
// as cast does for --trezor.
export function defaultPath(w = {}) {
  const p = w.path || `m/44'/60'/0'/0/${w['mnemonic-index'] ?? 0}`;
  if (!/^m(\/\d+['h]?){1,10}$/.test(p)) throw new Error('not a derivation path: ' + p);
  return p;
}

// Finds the program on the PATH. Returns its full path, or null.
export function which(name = BIN, path = process.env.PATH || '') {
  for (const d of path.split(delimiter)) { if (!d) continue; const f = join(d, name); try { if (existsSync(f) && statSync(f).isFile()) return f; } catch {} }
  return null;
}
export function version(name = BIN) {
  if (!which(name)) return null;
  const r = spawnSync(name, ['--version'], { encoding: 'utf8', timeout: 30000 });
  return r.status === 0 ? (r.stdout.trim().match(/\d+\.\d+(\.\d+)?/) || [r.stdout.trim()])[0] : null;
}
// The Python that runs trezorctl, read from the first line of its script; null when it is not a Python script.
export function pythonOf(script) {
  try { const m = readFileSync(script, 'utf8').slice(0, 300).split('\n')[0].match(/^#!\s*(\S*python[\d.]*)\s*$/); return m ? m[1] : null; } catch { return null; }
}
// Is Trezor Suite open? It holds the device while it runs, and then trezorctl cannot reach it.
export function suiteRunning() {
  if (!which('pgrep')) return false;
  return spawnSync('pgrep', ['-i', '-x', 'trezor suite|trezor-suite'], { stdio: 'ignore' }).status === 0;
}
export const SUITE = 'Trezor Suite is open, and it holds the Trezor while it runs. Quit it (also from the menu bar or tray), then run this again.';

// ---------- command lines (covered by the tests) ----------
// -j: answers come back as JSON. -a (on the ethereum group): fetch Trezor's signed definitions of the network and
// token from data.trezor.io. Every fee field is given, so trezorctl asks no node for anything.
export function signTxArgs(b, path, { definitions = true } = {}) {
  const ty = b.type ?? 2;
  if (ty !== 0 && ty !== 2) throw new Error(`trezorctl signs legacy (type 0) and EIP-1559 (type 2) transactions, not type ${ty}`);
  if ((b.accessList || []).length) throw new Error('an access list is not passed to trezorctl here');
  const fees = ty === 0 ? [b.gasPrice] : [b.maxFeePerGas, b.maxPriorityFeePerGas];
  if (!/^\d+$/.test(String(b.chainId)) || ![b.nonce, b.gasLimit, ...fees, b.value].every((x) => /^\d+$/.test(String(x)))) throw new Error('transaction fields must be whole numbers');
  // Without -e 2 trezorctl signs a legacy transaction, with the chain id in the signature (EIP-155).
  return ['-j', 'ethereum', ...(definitions ? ['-a'] : []), 'sign-tx', '-c', String(b.chainId), '-n', path, ...(ty === 0 ? [] : ['-e', '2']), '-i', String(b.nonce), '-g', String(b.gasLimit),
    ...(ty === 0 ? ['-G', String(b.gasPrice)] : ['--max-gas-fee', String(b.maxFeePerGas), '--max-priority-fee', String(b.maxPriorityFeePerGas)]), ...(b.data && b.data !== '0x' ? ['-d', b.data] : []), '--', b.to ?? '', String(b.value)];
}
export const signTypedDataArgs = (path, file) => ['-j', 'ethereum', 'sign-typed-data', '-n', path, file];
export const signTypedDataHashArgs = (path, domainHash, messageHash) => ['-j', 'ethereum', 'sign-typed-data-hash', '-n', path, '--', domainHash, messageHash || ''];
export const signMessageArgs = (path, text) => ['-j', 'ethereum', 'sign-message', '-n', path, '--', text];
export const getAddressArgs = (path) => ['-j', 'ethereum', 'get-address', '-n', path];

// trezorctl's own sign-typed-data cannot ask the device to show the message hash. The firmware can (core 2.9.1 and
// later): given the hash, the device computes its own, refuses if they differ, and shows "Confirm message hash".
// This runs trezorctl itself with that one argument added; it exits 3 when the installed library lacks it.
export const HASH_HELPER = [
  'import sys',
  'try:',
  '    from trezorlib import ethereum, messages',
  '    messages.EthereumSignTypedData(address_n=[], primary_type="x", show_message_hash=bytes(32))',
  'except Exception:',
  '    sys.exit(3)',
  'h = bytes.fromhex(sys.argv[1]); sys.argv = ["trezorctl"] + sys.argv[2:]',
  '_sign = ethereum.sign_typed_data',
  'def _with_hash(*a, **k):',
  '    k["show_message_hash"] = h',
  '    return _sign(*a, **k)',
  'ethereum.sign_typed_data = _with_hash',
  'from trezorlib.cli.trezorctl import cli',
  'sys.exit(cli())',
].join('\n');
export const helperArgs = (messageHash, args) => ['-I', '-c', HASH_HELPER, messageHash.replace(/^0x/, ''), ...args];

// ---------- reading the answers (covered by the tests) ----------
export function parseJson(out) {
  const t = String(out).trim(); try { return JSON.parse(t); } catch {}
  const i = t.search(/^[{"]/m); if (i >= 0) { try { return JSON.parse(t.slice(i)); } catch {} }
  return null;
}
export function parseSignedTx(out) {
  const v = parseJson(out); const text = typeof v === 'string' ? v : String(out);
  const m = text.match(/Signed raw transaction:\s*(0x[0-9a-fA-F]+)/); if (!m) throw new Error('no signed transaction in the trezorctl output');
  return m[1].toLowerCase();
}
export function parseSignature(out) {
  const v = parseJson(out); let sig = v && typeof v === 'object' ? v.signature : null, address = v && typeof v === 'object' ? v.address : null;
  if (!sig) { sig = String(out).match(/signature:\s*(0x[0-9a-fA-F]+)/)?.[1]; address = String(out).match(/address:\s*(0x[0-9a-fA-F]{40})/)?.[1]; }
  if (!/^0x[0-9a-fA-F]{130}$/.test(sig || '')) throw new Error('no signature in the trezorctl output');
  return { signature: sig.toLowerCase(), address: address || null };
}
export function parseAddress(out) {
  const v = parseJson(out); const a = typeof v === 'string' ? v : v?.address || String(out).match(/0x[0-9a-fA-F]{40}/)?.[0];
  if (!/^0x[0-9a-fA-F]{40}$/.test(a || '')) throw new Error('no address in the trezorctl output');
  return a;
}
export function modelOf(f = {}) {
  const im = String(f.internal_model || ''), m = String(f.model || '');
  const name = { T1B1: 'Model One', T2T1: 'Model T', T2B1: 'Safe 3', T3B1: 'Safe 3', T3T1: 'Safe 5', T3W1: 'Safe 7' }[im] || (m === '1' ? 'Model One' : m === 'T' ? 'Model T' : /safe/i.test(m) ? m.replace(/^safe/i, 'Safe') : m ? `Trezor ${m}` : 'Trezor');
  return { name, one: name === 'Model One', firmware: f.major_version !== undefined ? `${f.major_version}.${f.minor_version}.${f.patch_version}` : null,
    // Safe 5 and Safe 7 end a data review with a digest of the data (firmware 2.12.4 and later); the others page the hex only.
    dataDigest: name === 'Safe 5' || name === 'Safe 7' };
}
// A failure in words. trezorctl prints some failures on standard output and some on standard error: give it both.
export function explain(out) {
  const t = String(out);
  if (/DeviceIsBusy|in use by another process|LIBUSB_ERROR_(BUSY|ACCESS)|USBError(Busy|Access)|other call in progress|wrong previous session|device is busy/i.test(t)) return 'the Trezor is in use by another program. Quit Trezor Suite (and close any browser tab or wallet using the Trezor), then run this again.';
  if (/No Trezor device found|Could not find device/i.test(t)) return 'no Trezor found. Plug it in and unlock it. If Trezor Suite is open, quit it: it holds the device.';
  if (/Message hash mismatch/i.test(t)) return 'the Trezor computed a different message hash from the staged one. Stop and report this.';
  if ((/Enter code from Trezor|Passphrase required/i.test(t) || /\bPIN\b/.test(t)) && /Abort|Cancel/i.test(t)) return 'the Trezor asked for input here while the code was on screen. Run it again: the code entry, PIN or passphrase comes before the QR.';
  if (/ActionCancelled|Action was cancelled|Cancelled/i.test(t)) return 'rejected on the Trezor, or cancelled here. Nothing was signed.';
  if (/Forbidden key path|Invalid path|path is not allowed/i.test(t)) return 'the Trezor refused the derivation path. Use one of its standard paths, such as m/44\'/60\'/0\'/0/n.';
  if (/PinInvalid|Invalid PIN/i.test(t)) return 'wrong PIN.';
  if (/data\.trezor\.io|ConnectionError|Max retries exceeded|NameResolution|HTTPError|Failed to resolve/i.test(t)) return "Trezor's network and token definitions could not be fetched from data.trezor.io. Check the connection and run this again.";
  if (/UnexpectedMessage|Unknown message/i.test(t)) return 'this Trezor or its firmware does not support this kind of signature.';
  return null;
}

// ---------- running trezorctl ----------
// Before the QR: runs with the keyboard and the error stream on the terminal, so a pairing code, a PIN (Model One)
// or a passphrase can be typed. The answer is read from standard output.
function runOpen(args, env) {
  return new Promise((res) => {
    const child = spawn(BIN, args, { stdio: ['inherit', 'pipe', 'pipe'], env }); let stdout = '', stderr = '';
    child.stdout.on('data', (d) => (stdout += d)); child.stderr.on('data', (d) => { stderr += d; process.stderr.write(d); });
    child.on('error', (e) => res({ status: 127, stdout, stderr: stderr + e.message }));
    child.on('close', (status) => res({ status, stdout, stderr }));
  });
}
// While the device waits: the QR is on screen (start() returns its stop function), the keyboard is not passed on,
// and Ctrl-C stops trezorctl.
export function runUnderQr(cmd, args, ctx) {
  return new Promise((res) => {
    const stopAnim = (ctx.start || (() => () => {}))();
    const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], env: ctx.env }); let stdout = '', stderr = '', cancelled = false;
    child.stdout.on('data', (d) => (stdout += d)); child.stderr.on('data', (d) => (stderr += d));
    const onInt = () => { cancelled = true; child.kill('SIGINT'); }; process.on('SIGINT', onInt);
    const done = (status) => { process.removeListener('SIGINT', onInt); stopAnim(); res({ status, stdout, stderr, cancelled }); };
    child.on('error', (e) => { stderr += e.message; done(127); });
    child.on('close', done);
  });
}
const failure = (r, what) => {
  if (r.cancelled) return new Error('cancelled here. If the Trezor still shows the request, reject it there.');
  const said = (r.stdout + '\n' + r.stderr).trim();
  return new Error(explain(said) || `${what}: ${said.split('\n').slice(-4).join('\n') || 'trezorctl exited with ' + r.status}`);
};

// Before anything is shown: one session (so a passphrase is asked once), the model, and the address at the path,
// which must be the expected one. Throws with a plain message.
export async function prepare(expected, path) {
  if (suiteRunning()) throw new Error(SUITE);
  const env = { ...process.env }; delete env.TREZOR_SESSION_ID;
  const s = await runOpen(['-j', 'get-session'], env);
  if (s.status === 0) { const sid = parseJson(s.stdout); if (typeof sid === 'string' && sid) env.TREZOR_SESSION_ID = sid; }
  else { const why = explain(s.stdout + s.stderr); if (why && !/does not support/.test(why)) throw new Error(why); } // older firmware has no sessions: go on without one
  const f = await runOpen(['-j', 'get-features'], env);
  if (f.status !== 0) throw failure(f, 'could not read the Trezor');
  const model = modelOf(parseJson(f.stdout) || {});
  const a = await runOpen(getAddressArgs(path), env);
  if (a.status !== 0) throw failure(a, 'could not read the address');
  const address = parseAddress(a.stdout);
  if (address.toLowerCase() !== expected.toLowerCase()) throw new Error(`the Trezor has ${address} at ${path}, not ${expected}. Wrong account, path or passphrase wallet; nothing was signed.`);
  return { env, model, path, address };
}

// ---------- the operations ----------
export async function signTx(b, ctx) {
  const r = await runUnderQr(BIN, signTxArgs(b, ctx.path, { definitions: ctx.definitions !== false }), ctx);
  if (r.status !== 0) throw failure(r, 'not signed');
  return parseSignedTx(r.stdout);
}
// Typed data from a file. With hashes given: a Model One signs by the two hashes (it has no full typed-data mode)
// and shows them; a newer model is given the message hash to show next to the fields, when the installed library allows.
export async function signTypedData(file, ctx, { domainHash, messageHash } = {}) {
  if (ctx.model?.one) {
    if (!domainHash) throw new Error('a Model One signs typed data only by its domain and message hashes, and none were given');
    return signTypedDataHash(domainHash, messageHash, ctx);
  }
  const args = signTypedDataArgs(ctx.path, file); let r = null;
  const py = messageHash && which() ? pythonOf(which()) : null;
  if (py) { r = await runUnderQr(py, helperArgs(messageHash, args), ctx); if (r.status === 3 && !r.cancelled) r = null; else if (r.status === 0) r.shownHash = true; }
  if (!r) r = await runUnderQr(BIN, args, ctx);
  if (r.status !== 0) throw failure(r, 'not signed');
  return { ...parseSignature(r.stdout), shownHash: !!r.shownHash };
}
export async function signTypedDataHash(domainHash, messageHash, ctx) {
  const r = await runUnderQr(BIN, signTypedDataHashArgs(ctx.path, domainHash, messageHash), ctx);
  if (r.status !== 0) throw failure(r, 'not signed');
  return { ...parseSignature(r.stdout), shownHash: true };
}
// personal_sign. trezorctl takes the message as text (and normalises it), so only bytes that are already plain,
// normalised text can be signed this way; anything else is refused rather than signed differently.
export function messageText(hex) {
  const buf = Buffer.from(String(hex).replace(/^0x/, ''), 'hex');
  let s; try { s = new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch { return null; }
  if (/\0/.test(s) || s.normalize('NFC') !== s || !Buffer.from(s, 'utf8').equals(buf)) return null;
  return s;
}
export async function signMessage(hex, ctx) {
  const text = messageText(hex); if (text === null) throw new Error('trezorctl signs only text messages, and this message is not plain text');
  const r = await runUnderQr(BIN, signMessageArgs(ctx.path, text), ctx);
  if (r.status !== 0) throw failure(r, 'not signed');
  return parseSignature(r.stdout);
}

// ---------- what to compare on the device (wording follows the firmware's own screens) ----------
const TOKEN_CALLS = ['0xa9059cbb', '0x095ea7b3'];
export function txNote(b, model) {
  const on = `On the Trezor ${model.name}${model.firmware ? ` (firmware ${model.firmware})` : ''}:`;
  if (!b.data || b.data === '0x') return `${on} recipient, amount and maximum fee. It shows no hash; compare these with the phone.`;
  if (b.to === null) return `${on} a new contract, with the code as data. ` + (model.dataDigest ? 'Choose "View data and hash": the digest at the end must equal the phone\'s.' : 'It pages the code in hex; compare it with the phone.');
  if (TOKEN_CALLS.includes(b.data.slice(0, 10)) && b.data.length === 138) return `${on} a token ${b.data.startsWith('0xa9059cbb') ? 'transfer: token, amount and recipient' : 'approval: token, spender and amount'}, when Trezor knows the token; for one it does not, it warns and shows the token contract address and the amount in its smallest unit. Compare with the phone.`;
  return `${on} a contract call to ${b.to}. ` + (model.dataDigest ? 'Choose "View data and hash": the digest at the end must equal the phone\'s. If it shows none, reject.' : 'It pages the data in hex and shows no hash; compare the data with the phone.');
}
export function messageNote(model) {
  return `On the Trezor ${model.name}${model.firmware ? ` (firmware ${model.firmware})` : ''}: the message text, and no hash. Compare the text with the phone.`;
}
export function typedNote(model, { messageHash, hashOnly } = {}) {
  const on = `On the Trezor ${model.name}${model.firmware ? ` (firmware ${model.firmware})` : ''}:`;
  if (model.one || hashOnly) return `${on} "EIP-712 domain hash" and "EIP-712 message hash"; both must equal the phone's.`;
  return `${on} the domain fields, then the message fields if you choose "Show full message".` + (messageHash ? ' Firmware 2.9.1 and later then shows "Confirm message hash": it must equal the phone\'s message hash. Older firmware shows no hash: compare the fields.' : ' Compare them with the phone.');
}
