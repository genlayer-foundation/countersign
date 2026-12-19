// Countersign verifier page. All transaction-derived text is written with textContent, never as HTML.
import jsQR from 'jsqr';
import * as C from './core.js';

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
const store = {
  get(k, d) { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* private mode: nothing is remembered */ } },
};
const seen = () => store.get('cs.seen', {});
const online = () => $('online').checked;
const abiCache = { has: (k) => store.get('cs.cache', {})[k] != null, get: (k) => store.get('cs.cache', {})[k],
  set: (k, v) => { const c = store.get('cs.cache', {}); c[k] = v; store.set('cs.cache', c); } };

// ---------- intake ----------
let collector = new C.Collector(); let stream = null; let raf = 0;
// Each transaction opened gets a number. Work that finishes late for an earlier one is dropped.
let run = 0;
let opening = false; // the camera has been asked for and has not answered yet
function status(msg, kind) { const s = $('status'); s.textContent = msg; s.dataset.kind = kind || ''; }
async function accept(text) {
  const st = collector.add(text);
  if (st.foreign) return false;
  status(`${st.have} of ${st.count} frames read`, '');
  $('meter').max = st.count; $('meter').value = st.have; $('meter').hidden = false;
  if (st.done) { stopCamera(); await open(async () => C.inflatePayload(collector.payload(), C.browserInflateRaw)); }
  return true;
}
async function open(load) {
  try { const b = await load(); await render(b); }
  catch (e) { status('This could not be read as a transaction: ' + e.message, 'bad'); }
}
async function startCamera() {
  if (opening) return; opening = true;
  run++; collector = new C.Collector(); $('result').hidden = true; $('meter').hidden = true;
  try { stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment', width: { ideal: 1280 } }, audio: false }); }
  catch (e) { status('The camera is not available here (' + e.name + '). Paste the frames instead.', 'bad'); return; }
  finally { opening = false; }
  const v = $('video'); v.srcObject = stream; v.hidden = false; await v.play(); $('scan').textContent = 'Stop scanning';
  status('Point the camera at the code on the other screen', '');
  const canvas = document.createElement('canvas'); const ctx = canvas.getContext('2d', { willReadFrequently: true });
  const tick = () => {
    if (!stream) return;
    if (v.videoWidth) {
      const scale = Math.min(1, 800 / v.videoWidth); canvas.width = Math.round(v.videoWidth * scale); canvas.height = Math.round(v.videoHeight * scale);
      ctx.drawImage(v, 0, 0, canvas.width, canvas.height);
      const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const hit = jsQR(img.data, img.width, img.height, { inversionAttempts: 'dontInvert' });
      if (hit && hit.data) accept(hit.data);
    }
    raf = requestAnimationFrame(tick);
  };
  tick();
}
function stopCamera() {
  cancelAnimationFrame(raf); if (stream) stream.getTracks().forEach((t) => t.stop()); stream = null;
  $('video').hidden = true; $('scan').textContent = 'Scan the code';
}
async function fromPaste() {
  const txt = $('paste').value.trim(); if (!txt) return;
  run++; stopCamera(); collector = new C.Collector();
  if (txt.startsWith('{')) return open(async () => C.validateBundle(JSON.parse(txt)));
  let any = false; for (const part of txt.split(/\s+/)) any = (await accept(part)) || any;
  if (!any) status('That is neither a set of frames nor a transaction in JSON form.', 'bad');
}

// ---------- rendering ----------
const fmtUnits = (v, d = 18) => {
  const n = BigInt(v); const base = 10n ** BigInt(d); const whole = n / base; let frac = (n % base).toString().padStart(d, '0').replace(/0+$/, '');
  return whole.toLocaleString('en-US') + (frac ? '.' + frac : '');
};
// An address or hash as one unbroken 0x… string, tinted in alternating groups of four so the eye can keep its place.
function hexEl(hex, cls) {
  const d = el('div', 'mono hex ' + (cls || '')); d.append(el('span', 'ox', '0x'));
  hex.slice(2).match(/.{1,4}/g).forEach((g, i) => d.append(el('span', i % 2 ? 'hb' : 'ha', g)));
  return d;
}
function addressRow(address, role) {
  const row = el('div', 'addr'); const s = seen()[address];
  row.append(el('div', 'role', role));
  row.append(hexEl(address, 'big'));
  const note = el('button', 'tag ' + (s ? 'known' : 'new'), s ? `${s.label || 'no name yet'}, checked ${s.count} time${s.count === 1 ? '' : 's'} on this phone` : 'New to this phone. Compare every character with your source.');
  note.type = 'button';
  note.addEventListener('click', () => {
    const name = prompt('Name for this address, as you verified it from your own source:', s?.label || '');
    if (name === null) return; const all = seen(); all[address] = { label: name.trim().slice(0, 60), count: all[address]?.count || 0, first: all[address]?.first || new Date().toISOString() };
    store.set('cs.seen', all); note.textContent = `${all[address].label || 'no name yet'}, checked ${all[address].count} times on this phone`; note.className = 'tag known';
  });
  row.append(note); return row;
}
// pending: lookups from this phone are still running, so a missing name or amount is not yet final.
function callNode(n, chainId, depth = 0, pending = false) {
  const box = el('div', 'call'); box.style.setProperty('--d', depth);
  const head = el('div', 'callhead');
  head.append(el('span', 'fn', n.name ? (n.args.length || n.selector ? n.name : n.name) : 'Unknown function ' + (n.selector || '')));
  if (n.operation === 1) head.append(el('span', 'flag bad', 'delegate call'));
  if (n.value && n.value !== '0') head.append(el('span', 'flag', `sends ${fmtUnits(n.value)} ${C.CHAINS[chainId]?.coin || 'coin'}`));
  box.append(head);
  box.append(el('div', 'on', 'on contract')); box.append(hexEl(n.to));
  const tk = n.token; const isTk = C.isTokenCall(n);
  const st = n.standing; const vouched = st && (st.state === 'builtin' || st.state === 'listed');
  if (tk && tk.read) box.append(el('div', 'hint', `This contract calls itself ${tk.name ? `"${tk.name}" (${tk.symbol})` : tk.symbol}, ${tk.decimals} decimals.${vouched ? '' : ' Any contract can use that name: the address above is what identifies the token.'}`));
  if (st?.state === 'builtin') box.append(el('div', 'hint good', `Known to this page as ${st.name} (${st.symbol}), ${st.decimals} decimals.`));
  else if (st?.state === 'listed') box.append(el('div', 'hint good', `On CoinGecko's token list at this address as ${st.name ? `"${st.name}" (${st.symbol})` : st.symbol}.`));
  else if (st?.state === 'elsewhere') {
    box.append(el('div', 'note bad', `Not the ${tk.symbol} that ${st.by} knows. ${st.by === 'this page' ? 'This page has' : 'The list has'} ${tk.symbol} at ${st.others.length === 1 ? 'this address' : `${st.others.length} other addresses, the first two`}:`));
    st.others.slice(0, 2).forEach((a) => box.append(hexEl(a)));
  } else if (st?.state === 'unlisted') box.append(el('div', 'hint', "Not on CoinGecko's token list. Many small or new tokens are not."));
  else if (st?.state === 'unchecked' && isTk && !pending) box.append(el('div', 'hint', 'No token list was checked for this contract.'));
  for (const a of n.args) {
    if (n.selector === C.EXEC_SELECTOR && ['data', 'signatures'].includes(a.name)) continue;
    if (n.name === 'multiSend' && a.name === 'transactions') continue;
    const r = el('div', 'arg'); r.append(el('span', 'argname', a.name));
    let shown = a.value; let hint = '';
    if (a.type === 'address') { const h = hexEl(a.value, 'argval'); r.append(h); box.append(r); continue; }
    if (isTk && a.type === 'uint256') {
      if (tk) { shown = BigInt(a.value) === 2n ** 256n - 1n ? `unlimited ${tk.symbol}` : `${fmtUnits(a.value, tk.decimals)} ${tk.symbol}`; hint = `${a.value} in the token's smallest unit`; }
      else hint = pending ? 'In the token\'s smallest unit. Its decimals are being read.' : 'In the token\'s smallest unit. Its decimals were not read, so this is not the amount in whole tokens.';
    } else if (/^uint(256|128|96)$/.test(a.type) && a.value.length > 15) hint = `${fmtUnits(a.value)} if the token has 18 decimals`;
    else if (a.type.startsWith('bytes') && a.value.length > 74) shown = `${a.value.slice(0, 42)}… (${(a.value.length - 2) / 2} bytes)`;
    r.append(el('span', 'mono argval', shown)); if (hint) r.append(el('span', 'hint', hint)); box.append(r);
  }
  const waiting = pending && n.source === 'none' && n.selector;
  box.append(el('div', 'src', waiting ? 'Looking up this function…' : n.source === 'none' ? 'Not decoded' : 'Decoded from: ' + n.source));
  if (!waiting) for (const note of n.notes) box.append(el('div', 'note bad', note));
  if (n.source === 'none' && n.data.length > 2) { const d = el('details'); d.append(el('summary', '', 'Raw data')); d.append(el('div', 'mono raw', n.data)); box.append(d); }
  const kids = n.children;
  if (kids.length > 12) {
    const d = el('details', 'batch'); d.append(el('summary', '', `${kids.length} calls in this batch. Open to read them.`));
    kids.forEach((k, i) => { d.append(el('div', 'idx', `call ${i + 1} of ${kids.length}`)); d.append(callNode(k, chainId, depth + 1, pending)); }); box.append(d);
  } else kids.forEach((k, i) => { if (kids.length > 1) box.append(el('div', 'idx', `call ${i + 1} of ${kids.length}`)); box.append(callNode(k, chainId, depth + 1, pending)); });
  return box;
}
function creationNode(b, created, chainId) {
  const info = C.creationInfo(b.data); const box = el('div', 'call'); box.style.setProperty('--d', 0);
  const head = el('div', 'callhead'); head.append(el('span', 'fn', 'Creates a new contract'));
  if (b.value !== '0') head.append(el('span', 'flag', `sends ${fmtUnits(b.value)} ${C.CHAINS[chainId]?.coin || 'coin'}`));
  box.append(head);
  box.append(el('div', 'on', 'at this address, which follows from the sender and its nonce')); box.append(hexEl(created));
  const size = el('div', 'arg'); size.append(el('span', 'argname', 'code')); size.append(el('span', 'mono argval', `${info.size} bytes`)); box.append(size);
  (info.args || []).slice(0, 24).forEach((w, i) => {
    const r = el('div', 'arg'); r.append(el('span', 'argname', `value ${i + 1}`)); const n = BigInt('0x' + w);
    if (n >> 160n === 0n && n >> 80n !== 0n) r.append(hexEl(C.addressOf(w), 'argval'));
    else if (n >> 128n === 0n) { r.append(el('span', 'mono argval', n.toString())); if (n > 10n ** 15n) r.append(el('span', 'hint', `${fmtUnits(n.toString())} if it counts 18 decimals`)); }
    else r.append(el('span', 'mono argval', '0x' + w));
    box.append(r);
  });
  box.append(el('div', 'src', info.args === null ? 'This page cannot read what the code does, and could not separate the constructor values from it.'
    : info.args.length ? `This page cannot read what the code does. The ${info.args.length} value${info.args.length === 1 ? '' : 's'} above come${info.args.length === 1 ? 's' : ''} after the compiler's end marker, where constructor values sit. Their types are a guess: a value that fits an address is shown as one.`
    : 'This page cannot read what the code does. Nothing follows the compiler\'s end marker, so the constructor takes no values.'));
  return { box, info };
}
// The chain's public token list, fetched by this phone and kept for a day. On a failed fetch an older copy is used.
async function tokenList(chainId) {
  const slug = C.TOKEN_LISTS[chainId]; if (!slug) return null;
  const url = `https://tokens.coingecko.com/${slug}/all.json`; const at = store.get('cs.lists', {});
  let c = null; try { c = await caches.open('cs-lists'); } catch { /* no cache storage: fetch every time */ }
  const kept = async () => { try { const hit = c && (await c.match(url)); return hit ? (await hit.json()).tokens : null; } catch { return null; } };
  if (at[url] && Date.now() - at[url] < 864e5) { const t = await kept(); if (Array.isArray(t)) return t; }
  try {
    const r = await fetch(url, { signal: C.limit() }); if (!r.ok) throw new Error('HTTP ' + r.status);
    const copy = r.clone(); const t = (await r.json()).tokens; if (!Array.isArray(t)) throw new Error('not a token list');
    try { if (c) { await c.put(url, copy); at[url] = Date.now(); store.set('cs.lists', at); } } catch { /* list still usable this once */ }
    return t;
  } catch { return kept(); }
}
// What the transaction type adds: a line for a legacy or access-list transaction, and for a set-code transaction
// (EIP-7702) every authorization, with the account it hands over to contract code, recovered here from its signature.
async function typeNotes(b) {
  const t = C.txType(b); const box = el('section', 'facts'); const extra = []; const s = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
  if (t === 0) box.append(el('p', 'plain', 'Legacy transaction (type 0), with the chain id in its signature.'));
  if (t === 1) box.append(el('p', 'plain', 'Access-list transaction (type 1).'));
  if (b.accessList?.length) box.append(el('p', 'plain', `Access list: ${s(b.accessList.length, 'address')}, ${s(b.accessList.reduce((n, e) => n + e.storageKeys.length, 0), 'storage slot')}. It changes the gas cost, not what the transaction does.`));
  if (t === 4) {
    const auths = await C.authorities(b);
    box.append(el('h2', '', 'Hands accounts over to contract code (EIP-7702)'));
    box.append(el('p', 'note bad', 'Each account below will run the code at its delegate address whenever it is called, until it is changed again. That code can move everything the account holds. Approve only a delegate you have checked yourself.'));
    auths.forEach((a, i) => {
      box.append(el('div', 'idx', `authorization ${i + 1} of ${auths.length}: chain ${a.chainId === '0' ? 'any' : a.chainId}, nonce ${a.nonce}`));
      if (a.authority) { box.append(addressRow(a.authority, 'Account handed over')); extra.push(a.authority); }
      box.append(addressRow(a.delegate, 'Code it will run')); extra.push(a.delegate);
      for (const n of a.notes) box.append(el('p', 'note bad', n));
    });
  }
  return { box: box.childNodes.length ? box : null, extra };
}
// Which device shows which hash. A Ledger signs typed data by its two hashes; a Trezor shows the domain fields and
// can show the message hash; neither shows a transaction hash in the same way (see each block).
const DOMAIN_LEAD = 'Shown by the Ledger. A Trezor shows the domain fields instead, as above.';
const MESSAGE_LEAD = 'Shown by the Ledger, and by a Trezor where it shows a message hash. Every group must match.';
// ref: a hash the device never shows. Drawn smaller, so it is not taken for one to match there.
function hashBlock(title, hash, lead, ref) {
  const b = el('section', ref ? 'hash ref' : 'hash'); b.append(el('h2', '', title)); if (lead) b.append(el('p', 'lead', lead));
  const grid = el('div', 'hashgrid mono'); C.group4(hash).split(' ').forEach((g) => grid.append(el('span', '', g))); b.append(grid); return b;
}
// ---------- typed data ----------
// Text is signed content, so it is shown, but quoted, with characters that hide or reorder text written as codes.
const shownText = (s) => JSON.stringify(s).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, (c) => '\\u{' + c.codePointAt(0).toString(16) + '}');
const utc = (d, a, b) => d.toISOString().slice(a, b);
const hourText = (x) => `${utc(x.from, 11, 16)} to ${utc(x.to, 11, 16)} UTC on ${x.from.toLocaleDateString('en-GB', { timeZone: 'UTC', day: 'numeric', month: 'long', year: 'numeric' })}`;
// One field: name and type, then the value. Structs and lists open into nested boxes; every value is shown in full.
function typedRow(name, type, v, types, depth, hint) {
  const r = el('div', 'arg'); r.append(el('span', 'argname', `${name} (${type})`));
  const arr = /^(.*)\[\d*\]$/.exec(type);
  if (arr) { if (!v.length) r.append(el('span', 'mono argval', 'empty list')); v.forEach((x, i) => r.append(typedRow(`${name}[${i}]`, arr[1], x, types, depth, hint))); return r; }
  if (Array.isArray(types[type])) { r.append(typedBox(type, v, types, depth + 1, hint)); return r; }
  if (type === 'address') r.append(hexEl(C.checksum(v), 'argval'));
  else if (type === 'string') r.append(el('span', 'mono argval', shownText(v)));
  else if (type === 'bytes' && v.length > 130) {
    r.append(el('span', 'mono argval', `${v.slice(0, 66)}… (${(v.length - 2) / 2} bytes)`));
    const d = el('details'); d.append(el('summary', '', 'All of it')); d.append(el('div', 'mono raw', v)); r.append(d);
  } else r.append(el('span', 'mono argval', String(v)));
  const h = hint(name, type, v) || (/^uint(256|128|96)$/.test(type) && v.length > 15 ? `${fmtUnits(v)} if it counts 18 decimals` : '');
  if (h) r.append(el('span', 'hint', h));
  return r;
}
function typedBox(type, v, types, depth, hint, title) {
  const box = el('div', 'call'); box.style.setProperty('--d', depth);
  const head = el('div', 'callhead'); head.append(el('span', 'fn', title || type)); box.append(head);
  for (const f of types[type]) box.append(typedRow(f.name, f.type, v[f.name], types, depth, hint));
  return box;
}
// Times in permits: unix seconds. Zero, the largest value and dates more than a year out are named for what they mean.
const fmtTime = (v, zero) => {
  const n = BigInt(v); if (n === 0n) return zero; if (n >= 2n ** 48n - 1n) return 'no end date (the largest value)';
  const d = new Date(Number(n) * 1000); const s = d.toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
  return n * 1000n < BigInt(Date.now()) ? `${s}, already passed` : Number(n) * 1000 - Date.now() > 365 * 864e5 ? `${s}, more than a year away: in effect no end` : s;
};
const amountText = (x, max) => (x.unlimited ? `an unlimited amount of the token (the largest ${max} value)` : `up to ${x.amount} of the token, counted in its smallest unit (this page does not know its decimals)`);
// What a permit lets the spender do, in plain words, with the addresses shown in full under their roles.
function permitWhat(p, signer, what) {
  const row = (role, a) => { const r = el('div', 'arg'); r.append(el('span', 'argname', role), hexEl(a, 'argval')); return r; };
  if (p.lookalike) { what.append(el('p', 'note bad', `Shaped like a Permit2 permit, but its domain is not Permit2's contract (${C.PERMIT2}). What it allows depends on the contract named in the domain.`)); return; }
  const box = el('div', 'call'); box.style.setProperty('--d', 0);
  if (p.kind === 'erc2612' || p.kind === 'dai') {
    const amount = p.kind === 'dai' ? (p.allowed ? 'an unlimited amount of the token' : null) : amountText(p, 'uint256');
    box.append(el('p', '', amount ? `Lets the spender move ${amount}, from the owner. The allowance has no end date; this signature can be used to set it ${p.kind === 'dai' ? (BigInt(p.expiry) === 0n ? 'at any time (expiry 0: no end date)' : 'until ' + fmtTime(p.expiry)) : 'until ' + fmtTime(p.deadline, '1970-01-01, already passed: the token will refuse it')}.`
      : `Removes the spender's allowance on the token. This signature can be used until ${BigInt(p.expiry) === 0n ? 'any time (expiry 0: no end date)' : fmtTime(p.expiry)}.`));
    box.append(row('Spender', p.spender), row('Token (the contract named in the domain)', p.token), row('Owner', p.owner));
    if (p.owner !== signer) box.append(el('p', 'note bad', 'The owner is not the signer, so the token will refuse this permit.'));
  } else {
    const allow = p.kind === 'permit2-allowance';
    box.append(el('p', '', allow ? `Lets the spender move tokens from the signer through Permit2, for each token below up to the amount and until the date given. This signature can be used until ${fmtTime(p.deadline, '1970-01-01, already passed')}.`
      : `Lets the spender take, once, up to the amount of each token below from the signer through Permit2, and send it where the spender chooses. This signature can be used until ${fmtTime(p.deadline, '1970-01-01, already passed')}.`));
    box.append(row('Spender', p.spender));
    p.items.forEach((x, i) => { box.append(row(p.items.length > 1 ? `Token ${i + 1}` : 'Token', x.token)); box.append(el('div', 'hint', `${amountText(x, allow ? 'uint160' : 'uint256').replace(/^./, (c) => c.toUpperCase())}.${allow ? ` Until ${fmtTime(x.expiration, 'the end of the block it is used in (expiration 0)')}.` : ''}`)); });
  }
  box.append(el('div', 'src', 'Recognised by its exact shape. The token is named by address only.')); what.append(box);
}
// The typed data part of the page: what it does, the domain and the message in full, and the addresses inside.
function typedWhat(t, signer, what) {
  const del = C.safeDelegate(t); const p = !del && C.permitOf(t); const chainName = (id) => (C.CHAINS[id] ? C.CHAINS[id].name : `chain ${id}`);
  if (del) {
    what.append(el('p', 'plain', `Lets Safe's service for ${chainName(del.chainId)} add this address as a delegate of the signer, or remove it. The signature carries the time code for ${hourText(del)}.`));
    what.append(hexEl(del.delegate, 'big'));
  } else if (p) permitWhat(p, signer, what);
  else what.append(el('p', 'plain', 'A signature on the data below. This page shows every field. It cannot tell what the contract or service that receives the signature does with it.'));
  const hint = (name, type, v) => (name === 'chainId' && type === 'uint256' ? (C.CHAINS[v] ? C.CHAINS[v].name : 'a chain this page does not know') : del && name === 'totp' ? hourText(del) : '');
  what.append(typedBox('EIP712Domain', t.domain, t.types, 0, hint, 'Domain'), typedBox(t.primaryType, t.message, t.types, 0, hint));
  const found = []; const walk = (type, v, path) => {
    const arr = /^(.*)\[\d*\]$/.exec(type);
    if (arr) v.forEach((x, i) => walk(arr[1], x, `${path}[${i}]`));
    else if (Array.isArray(t.types[type])) t.types[type].forEach((f) => walk(f.type, v[f.name], `${path}.${f.name}`));
    else if (type === 'address' && !found.some((a) => a.address === C.checksum(v))) found.push({ role: path, address: C.checksum(v) });
  };
  walk('EIP712Domain', t.domain, 'domain'); walk(t.primaryType, t.message, 'message');
  return found;
}
// A message as text when it is plain text, else as hex, and which one it is.
function messageWhat(hex, what) {
  const text = C.messageText(hex); const box = el('div', 'call'); box.style.setProperty('--d', 0);
  box.append(el('div', 'callhead', text !== null ? 'Message, as text' : 'Message, as hex'));
  box.append(el('div', 'mono msg', text !== null ? text : hex));
  box.append(el('div', 'src', text !== null ? `${(hex.length - 2) / 2} bytes of UTF-8 text with no hidden characters. Line breaks are shown as they are.` : `${(hex.length - 2) / 2} bytes that are not plain text (not UTF-8, or holding control or hidden characters), so they are shown as hex.`));
  what.append(box);
}
// Signatures that are not transactions: typed data, a message, a Safe message. Nothing to look up: drawn once.
function renderOffchain(b, out) {
  const kind = b.kind; const signer = C.checksum(b.signer);
  const sm = kind === 'safe-message' ? C.safeMessageHashes(b) : null;
  const h = kind === 'typed-data' ? C.typedHashes(b.typed) : sm;
  const id = kind === 'typed-data' ? b.typed.domain.chainId : kind === 'safe-message' ? String(b.chainId) : undefined;
  const chainName = id === undefined ? null : C.CHAINS[id] ? C.CHAINS[id].name : `chain ${id}`;
  const del = kind === 'typed-data' && C.safeDelegate(b.typed);
  out.append(el('h1', '', kind === 'message' ? 'A signature on a message' : kind === 'safe-message' ? `A Safe message signature, ${chainName}` : del ? `A Safe delegate signature, ${chainName}` : `A signature on typed data${chainName ? ', ' + chainName : ''}`));
  if (kind === 'typed-data' && id === undefined) out.append(el('p', 'note bad', 'The domain names no chain, so this signature is valid on every chain.'));
  else if (id !== undefined && !C.CHAINS[id]) out.append(el('p', 'note bad', 'This page does not know that chain. The hashes below are still correct for the data shown.'));
  if (kind === 'typed-data' && b.typed.domain.verifyingContract === undefined) out.append(el('p', 'note bad', 'The domain names no contract, so this signature is not tied to one contract.'));
  const facts = el('section', 'facts');
  if (sm) facts.append(addressRow(C.checksum(b.safe), 'Safe'));
  facts.append(addressRow(signer, sm ? 'Signing as owner' : 'Signing as')); out.append(facts);
  const what = el('section', 'what'); what.append(el('h2', '', 'What it does'));
  let found = [];
  if (kind === 'message') { what.append(el('p', 'plain', 'Signs this message. Anyone who has the message and the signature can show that the signer signed it.')); messageWhat(b.message, what); }
  else if (sm) {
    what.append(el('p', 'plain', `Signs, as an owner, the message below in the Safe's name. Once enough owners have signed, a contract or app that asks the Safe whether it signed (EIP-1271) is told yes.`));
    if (b.typed) found = typedWhat(b.typed, C.checksum(b.safe), what); else messageWhat(b.message, what);
  } else found = typedWhat(b.typed, signer, what);
  out.append(what);
  const others = found.filter((a) => a.address !== signer && !/^0x0{40}$/.test(a.address));
  if (others.length && others.length <= 12) { const s = el('section', 'facts'); s.append(el('h2', '', 'Addresses named inside')); others.forEach((a) => s.append(addressRow(a.address, a.role))); out.append(s); }
  else if (others.length > 12) out.append(hashBlock(`${others.length} addresses named inside`, C.keccak(new TextEncoder().encode(found.map((a) => a.address).join('\n'))), 'Too many to compare by eye. This fingerprint covers every address in order; match it against the list you trust.'));
  if (kind === 'message') out.append(hashBlock('Message hash (EIP-191)', C.eip191Hash(b.message), 'Devices show the message itself, not this hash. The signature is made over it.', 1));
  else if (sm) {
    out.append(hashBlock('Safe message hash', sm.digest, 'Not on the device. It names this message in the Safe app; the signature is made over it.', 1));
    out.append(hashBlock('Hash of the message inside', sm.inner, b.typed ? 'The signed hash of the typed data above, as the Safe signs it.' : 'The EIP-191 hash of the message above, as the Safe signs it.', 1));
  } else out.append(hashBlock('Signed hash', h.digest, 'Not on the device. The signature is made over this hash, which follows from the two below.', 1));
  const done = el('section', 'confirm'); const btn = el('button', 'primary', 'I checked these addresses'); btn.type = 'button';
  btn.addEventListener('click', () => {
    const all = seen(); const now = new Date().toISOString();
    for (const a of [...(sm ? [C.checksum(b.safe)] : []), signer, ...others.slice(0, 12).map((x) => x.address)]) all[a] = { label: all[a]?.label || '', first: all[a]?.first || now, count: (all[a]?.count || 0) + 1 };
    store.set('cs.seen', all); done.replaceChildren(el('p', 'lead', kind === 'message' ? 'Remembered on this phone. Now compare the message on the device with the one above before approving.' : 'Remembered on this phone. Now match the hashes below on the device before approving.'));
  });
  done.append(btn); out.append(done);
  if (h) out.append(hashBlock('Domain hash', h.domainHash, sm ? 'Shown by the Ledger. A Trezor shows the domain fields instead: the chain and the Safe address above.' : DOMAIN_LEAD), hashBlock('Message hash', h.messageHash, MESSAGE_LEAD));
  const again = el('section', 'confirm'); const fresh = el('button', 'quiet', 'Start a new transaction'); fresh.type = 'button';
  fresh.addEventListener('click', () => { $('paste').value = ''; scrollTo(0, 0); startCamera(); });
  again.append(fresh); out.append(again);
  status('Read and decoded on this phone.', 'good');
  out.scrollIntoView({ behavior: 'smooth', block: 'start' });
}
// The page is drawn twice. First at once, from what the page knows by itself: the hash, the addresses and the
// built-in function names never wait for the network. Then, with lookups on, the part that says what the
// transaction does is drawn again with the names and token details this phone looked up.
async function render(b) {
  const mine = ++run; const live = () => mine === run;
  const out = $('result'); out.replaceChildren(); out.hidden = false; $('meter').hidden = true;
  if (['typed-data', 'message', 'safe-message'].includes(b.kind)) return renderOffchain(b, out);
  const chain = C.CHAINS[b.chainId]; const chainName = chain ? chain.name : `chain ${b.chainId} (not known to this page)`;
  const isSign = b.kind === 'safe-sign';
  const target = isSign ? b.safeTx : b;
  const isCreate = !isSign && b.to === null;
  const created = isCreate ? C.createdAddress(b.from, b.nonce) : null;
  const lookups = online() && !isCreate;
  // The call tree, with token details. Without sources nothing leaves the phone.
  const read = async (sources) => {
    const tree = isCreate ? { to: created, data: b.data, selector: null, name: null, args: [], source: 'none', children: [], notes: [] } : await C.decodeCall(b.chainId, target.to, target.data, sources || {});
    if (isSign) { tree.operation = b.safeTx.operation; tree.value = b.safeTx.value; }
    if (sources) { // token symbol and decimals, read from the token contracts by this phone
      const seenTk = new Map(); const walk = async (n) => {
        if (C.isTokenCall(n)) { if (!seenTk.has(n.to)) { const t = await C.tokenInfo(fetch, b.chainId, n.to); seenTk.set(n.to, t && { ...t, read: true }); } n.token = seenTk.get(n.to); }
        for (const k of n.children) await walk(k);
      }; await walk(tree);
    }
    { // where each token stands: known to this page (works offline), or on the chain's public token list
      let list; const stand = async (n) => {
        if (C.isTokenCall(n)) {
          const own = C.knownToken(b.chainId, n.to);
          if (!own && sources && list === undefined) list = await tokenList(b.chainId);
          n.standing = C.tokenStanding(b.chainId, n.to, n.token?.symbol, list ?? null);
          if (!n.token && own) n.token = own; // offline, the built-in entry still gives symbol and decimals
        }
        for (const k of n.children) await stand(k);
      }; await stand(tree);
    }
    return tree;
  };
  // What it does, and the addresses named inside. Drawn again when the lookups are in.
  let uniq = [];
  const body = (tree, pending, progress) => {
    const box = el('div', 'body'); const what = el('section', 'what'); what.append(el('h2', '', 'What it does')); if (progress) what.append(progress);
    let info = null;
    // A rejection is an empty Safe transaction to the Safe itself: it uses up the nonce so the queued one cannot run.
    const inner = isSign ? b.safeTx : tree.inner; const safe = isSign ? b.safe : b.to;
    if (inner && C.isRejection(safe, inner)) what.append(el('p', 'plain', isSign ? `Rejects Safe transaction nonce ${b.safeTx.nonce}: an empty transaction to the Safe itself that uses up that nonce, so any other transaction with nonce ${b.safeTx.nonce} can no longer run.`
      : 'Executes a rejection: an empty transaction to the Safe itself that uses up the Safe\'s current nonce (below), so any other transaction with that nonce can no longer run.'));
    if (isCreate) { const c = creationNode(b, created, b.chainId); what.append(c.box); info = c.info; } else what.append(callNode(tree, b.chainId, 0, pending));
    box.append(what);
    if (info) box.append(hashBlock('Code fingerprint', info.codeHash, 'keccak256 of everything this transaction deploys, constructor values included. Compare it with a build you trust.'));
    const others = C.collectAddresses(tree).filter((a) => a.role !== 'target' && !/^0x0{40}$/.test(a.address) && ![b.from, b.to, b.safe, b.signer].includes(a.address));
    uniq = [...new Map(others.map((a) => [a.address, a])).values()];
    if (uniq.length && uniq.length <= 12) { const s = el('section', 'facts'); s.append(el('h2', '', 'Addresses named inside')); uniq.forEach((a) => s.append(addressRow(a.address, a.role))); box.append(s); }
    else if (uniq.length > 12) {
      const list = C.collectAddresses(tree).map((a) => a.address).join('\n');
      box.append(hashBlock(`${uniq.length} addresses named inside`, C.keccak(new TextEncoder().encode(list)), 'Too many to compare by eye. This fingerprint covers every address in order; match it against the list you trust.'));
    }
    return box;
  };

  const first = await read(null);
  if (!live()) return;
  const isExec = !isSign && first.selector === C.EXEC_SELECTOR && first.inner;
  out.append(el('h1', '', isSign ? `A signature on a Safe transaction, ${chainName}` : isExec ? `Execution of a Safe transaction, ${chainName}` : isCreate ? `A contract creation on ${chainName}` : C.txType(b) === 4 ? `A set-code transaction on ${chainName}` : `A transaction on ${chainName}`));
  if (!chain) out.append(el('p', 'note bad', 'This page does not know that chain. The hash below is still correct for the data shown.'));

  const facts = el('section', 'facts');
  if (isSign) { facts.append(addressRow(b.safe, 'Safe')); facts.append(addressRow(b.signer, 'Signing as owner')); facts.append(el('p', 'plain', `Safe nonce ${b.safeTx.nonce}`)); }
  else {
    facts.append(addressRow(b.from, 'Sent from')); facts.append(isCreate ? addressRow(created, 'New contract') : addressRow(b.to, isExec ? 'Safe' : 'Sent to'));
    const fee = BigInt(b.gasLimit) * BigInt(C.feeCap(b));
    facts.append(el('p', 'plain', `Carries ${fmtUnits(b.value)} ${chain?.coin || 'coin'}. Account nonce ${b.nonce}. Network fee at most ${fmtUnits(fee)} ${chain?.coin || 'coin'}.`));
  }
  out.append(facts);
  const kinds = isSign ? { box: null, extra: [] } : await typeNotes(b);
  if (!live()) return;
  if (kinds.box) out.append(kinds.box);

  // Contracts whose functions the page does not know by itself: each is asked about once.
  const unknown = new Set(); { const walk = (n) => { if (n.source === 'none' && n.selector) unknown.add(n.to); n.children.forEach(walk); }; walk(first); }
  const progress = lookups && unknown.size ? el('p', 'plain', '') : null;
  const tell = (done) => { if (progress) progress.textContent = `Looking up function names from this phone: ${done} of ${unknown.size} contract${unknown.size === 1 ? '' : 's'}. The hash below does not wait for this.`; };
  tell(0);
  let shown = body(first, lookups, progress); out.append(shown);

  // The order follows the signer's hands: read what it does, say the addresses are checked, then match the hash
  // on the device. So the hashes to match come after the button, and the way to the next transaction after them.
  const toSign = [];
  let nonceRead = Promise.resolve();
  if (isSign) {
    const h = C.safeHashes(b.chainId, b.safe, b.safeTx);
    out.append(hashBlock('Safe transaction hash', h.safeTxHash, 'Not on the device. It names this transaction in the Safe app and in emails.', 1));
    toSign.push(hashBlock('Domain hash', h.domainHash, 'Shown by the Ledger. A Trezor shows the domain fields instead: the chain and the Safe address above.'));
    toSign.push(hashBlock('Message hash', h.messageHash, MESSAGE_LEAD));
  } else {
    if (isExec) {
      const s = el('section', 'facts'); s.append(el('h2', '', 'The Safe transaction being executed')); out.append(s);
      const say = el('p', 'plain', online() ? 'Reading the Safe\'s current nonce from two nodes…' : 'Offline: the Safe transaction hash needs the Safe\'s current nonce, which this page cannot read.'); s.append(say);
      if (online()) nonceRead = (async () => {
        try {
          const r = await C.ethCall(fetch, b.chainId, b.to, '0xaffed0e0'); const nonce = BigInt(r.result).toString();
          const h = C.safeHashes(b.chainId, b.to, { ...first.inner, nonce });
          const signers = await C.recoverSafeSigners(h.safeTxHash, first.signatures);
          if (!live()) return;
          say.textContent = `Safe nonce ${nonce}, read from ${r.nodes} node${r.nodes === 1 ? '' : 's'}. ${signers.length} signature${signers.length === 1 ? '' : 's'} attached:`;
          signers.forEach((x) => s.append(x.owner ? addressRow(x.owner, x.kind) : el('p', 'note bad', x.kind)));
          s.after(hashBlock('Safe transaction hash', h.safeTxHash, 'Not on the device. It should equal the hash the signers approved.', 1));
        } catch (e) { if (live()) { say.textContent = 'The Safe\'s nonce could not be read (' + e.message + '), so the Safe transaction hash is not shown.'; say.className = 'note bad'; } }
      })();
    }
    const setCode = C.txType(b) === 4;
    toSign.push(hashBlock('Transaction hash to sign', C.txSigningHash(b), 'If the device shows a transaction hash, it must be this one; reject if a single group differs. If it shows no hash, it confirms only what it shows itself, and nothing else on this page.' + (setCode ? ' Neither a Ledger nor a Trezor signs a set-code transaction.' : ' A Trezor shows none.')));
    if (b.data !== '0x') toSign.push(hashBlock('Data digest (ERC-8213)', C.calldataDigest(b.data), setCode ? 'For a signer that shows this digest of the data.' : 'Shown by Trezor Safe 5 and 7 under "View data and hash". Not on the Ledger.', 1));
  }

  const done = el('section', 'confirm');
  const btn = el('button', 'primary', 'I checked these addresses'); btn.type = 'button';
  btn.addEventListener('click', () => {
    const all = seen(); const now = new Date().toISOString();
    for (const a of [isSign ? b.safe : b.from, isSign ? b.signer : (b.to || created), ...uniq.slice(0, 12).map((x) => x.address), ...kinds.extra]) all[a] = { label: all[a]?.label || '', first: all[a]?.first || now, count: (all[a]?.count || 0) + 1 };
    store.set('cs.seen', all);
    done.replaceChildren(el('p', 'lead', `Remembered on this phone. Now match the ${isSign ? 'hashes' : 'hash'} below on the device before approving.`));
  });
  done.append(btn); out.append(done, ...toSign);
  const again = el('section', 'confirm'); const fresh = el('button', 'quiet', 'Start a new transaction'); fresh.type = 'button';
  fresh.addEventListener('click', () => { $('paste').value = ''; scrollTo(0, 0); startCamera(); });
  again.append(fresh); out.append(again);
  status(!online() ? 'Read. Working offline: only built-in function names.' : lookups ? 'Read. Names and token details are being looked up from this phone.' : 'Read and decoded on this phone.', 'good');
  out.scrollIntoView({ behavior: 'smooth', block: 'start' });
  if (!lookups) { await nonceRead; return; }

  // Second pass: the same tree with this phone's lookups, swapped in where the first one stands.
  const base = C.onlineSources(fetch, abiCache); let asked = 0; const counted = new Set();
  const sources = { ...base, abiFor: async (c, a) => { try { return await base.abiFor(c, a); } finally { if (unknown.has(a) && !counted.has(a)) { counted.add(a); if (live()) tell(++asked); } } } };
  let full; try { full = await read(sources); } catch (e) { if (live() && progress) { progress.textContent = 'The lookups from this phone failed (' + e.message + '). Shown: what the page knows by itself.'; progress.className = 'note bad'; } await nonceRead; return; }
  if (!live()) return;
  const stopped = base.stopped(); const line = stopped.length ? el('p', 'note bad', stopped.map((x) => `${x.name} ${x.why}`).join('. ') + '. Some functions below were not looked up there.') : null;
  const next = body(full, false, line);
  // Keep the reader's place: batches they had opened stay open, and text above the viewport does not push the page.
  const wasOpen = [...shown.querySelectorAll('details.batch')].map((d) => d.open); const now = [...next.querySelectorAll('details.batch')];
  if (wasOpen.length === now.length) now.forEach((d, i) => { d.open = wasOpen[i]; });
  const above = shown.getBoundingClientRect().bottom < 0; const before = shown.offsetHeight;
  shown.replaceWith(next); if (above) scrollBy(0, next.offsetHeight - before); shown = next;
  status('Read and decoded on this phone.', 'good');
  await nonceRead;
}

$('scan').addEventListener('click', () => (stream ? stopCamera() : startCamera()));
// The camera opens by itself in the home-screen copy, and in a tab where it was already allowed. A first visit
// in a tab waits for the button, so nobody is asked for the camera before they know what the page is. It closes
// when the page goes to the background and opens again on return, unless a transaction is on screen.
async function autoScan() {
  if (stream || !$('result').hidden || $('paste').value || document.visibilityState !== 'visible' || !navigator.mediaDevices) return;
  const standalone = matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
  let allowed = false; try { allowed = (await navigator.permissions.query({ name: 'camera' })).state === 'granted'; } catch { /* this browser does not say */ }
  if ((standalone || allowed) && !stream && document.visibilityState === 'visible') startCamera();
}
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible') autoScan(); else if (stream) stopCamera(); });
autoScan();
$('read').addEventListener('click', fromPaste);
$('online').checked = store.get('cs.online', true);
$('online').addEventListener('change', () => store.set('cs.online', online()));
window.__countersign = { render }; // for a test harness

// ---------- opened from IPFS: the copy never changes, so its version goes into the name ----------
// An IPFS address is a hash of the page. A newer verifier lives at a different address and is installed next to
// this one, so the name under the icon carries the version to tell the copies apart.
const VERSION = $('copy').dataset.version;
const ON_IPFS = /\.ip[fn]s\./.test(location.hostname);
if (ON_IPFS) {
  const name = 'Countersign ' + VERSION; document.title = name;
  const t = document.querySelector('meta[name="apple-mobile-web-app-title"]'); if (t) t.content = name;
  const m = document.querySelector('link[rel="manifest"]'); if (m) m.href = 'manifest-pinned.webmanifest';
}

// ---------- adding the page to the home screen ----------
// Shown only in a browser tab, never in the home-screen copy. Android's browsers let a page offer the install
// itself; on an iPhone only the person can do it, from the Share menu, so there the page explains the steps.
{
  const standalone = matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
  if (!standalone && !store.get('cs.installhint', false)) {
    const ua = navigator.userAgent; const ios = /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1);
    const show = (text) => { $('installhow').textContent = text; $('install').hidden = false; };
    $('installno').addEventListener('click', () => { store.set('cs.installhint', true); $('install').hidden = true; });
    if (ios) show('To keep this page on your phone: tap Share, then "Add to Home Screen". Open it from that icon from then on: it keeps its own copy and your address list.');
    window.addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault(); show('Keep this page on your phone and open it from that icon from then on: it keeps its own copy and your address list.');
      const go = $('installgo'); go.hidden = false;
      go.onclick = async () => { e.prompt(); const r = await e.userChoice.catch(() => null); if (r && r.outcome === 'accepted') $('install').hidden = true; };
    });
    window.addEventListener('appinstalled', () => { $('install').hidden = true; });
  }
}

// ---------- the address list: copy it out of one copy of the page and into another ----------
const ADDR = /^0x[0-9a-fA-F]{40}$/;
function listSummary() { const n = Object.keys(seen()).length; $('listcount').textContent = n === 1 ? 'This phone has checked 1 address.' : `This phone has checked ${n} addresses.`; }
$('listcopy').addEventListener('click', async () => {
  const text = JSON.stringify({ countersignAddresses: 1, list: seen() });
  try { await navigator.clipboard.writeText(text); $('listnote').textContent = 'Copied. Paste it into the other copy of this page.'; }
  catch { $('listbox').value = text; $('listbox').select(); $('listnote').textContent = 'Copy the text in the box.'; }
});
$('listload').addEventListener('click', () => {
  let got; try { got = JSON.parse($('listbox').value.trim()); } catch { $('listnote').textContent = 'That is not an address list.'; return; }
  if (!got || got.countersignAddresses !== 1 || !got.list || typeof got.list !== 'object') { $('listnote').textContent = 'That is not an address list.'; return; }
  const all = seen(); let added = 0;
  for (const [a, v] of Object.entries(got.list)) {
    if (!ADDR.test(a) || !v || typeof v !== 'object') continue;
    const label = typeof v.label === 'string' ? v.label.slice(0, 60) : ''; const count = Number.isSafeInteger(v.count) && v.count >= 0 ? Math.min(v.count, 1e6) : 0;
    const first = typeof v.first === 'string' && v.first.length <= 30 ? v.first : new Date().toISOString();
    if (!all[a]) added++;
    all[a] = { label: all[a]?.label || label, count: Math.max(all[a]?.count || 0, count), first: all[a]?.first || first };
  }
  store.set('cs.seen', all); $('listbox').value = ''; listSummary();
  $('listnote').textContent = added === 1 ? '1 address brought in.' : `${added} addresses brought in.`;
});
listSummary();

// ---------- a newer verifier: say so, and send the person to GitHub to check it ----------
// Only from IPFS, where nothing updates by itself, and only when lookups from this phone are switched on. The
// notice links to the repository and never to the new address, so a false notice cannot lead straight to a false page.
const UPDATE_URL = 'https://raw.githubusercontent.com/genlayer-foundation/countersign/main/web/verifier.json';
const UPDATE_HELP = 'https://github.com/genlayer-foundation/countersign#updating-the-verifier';
// What the repository says the current verifier is: its version, date and page hash. Asked only when lookups are on.
const published = async () => { if (!online()) return null; try { const r = await fetch(UPDATE_URL, { cache: 'no-store', signal: AbortSignal.timeout(8000) }); return r.ok ? await r.json() : null; } catch { return null; } };
async function checkNewer() {
  if (!ON_IPFS || !$('notice').hidden) return;
  try {
    const j = await published(); if (!j || !$('notice').hidden) return; const mine = Number(VERSION);
    if (!Number.isSafeInteger(j.version) || !(j.version > mine)) return;
    const days = /^\d{4}-\d{2}-\d{2}$/.test(j.released) ? Math.max(0, Math.floor((Date.now() - Date.parse(j.released)) / 864e5)) : null;
    const when = days === null ? '' : days === 0 ? ' today' : days === 1 ? ' 1 day ago' : ` ${days} days ago`;
    notice('warn', `Verifier ${j.version} came out${when}`, [`This is verifier ${mine}. A copy opened from IPFS never changes, so moving to a newer one is your choice. Check the new address on GitHub first, then add it to the home screen and copy your address list across.`], []);
    const a = el('a', 'ext', 'How to check and update, on GitHub'); a.href = UPDATE_HELP; a.target = '_blank'; a.rel = 'noopener noreferrer'; const pp = el('p', ''); pp.append(a); $('notice').append(pp);
  } catch { /* offline or blocked: nothing to say */ }
}

// ---------- this copy: saved on the phone, checked against the last one used, updated only when accepted ----------
// A page cannot fully vouch for itself. What this does: the copy already on the phone is the one that reports a
// change, so a changed server cannot replace it without the person seeing a notice first.
const sha256hex = async (buf) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', buf))].map((x) => x.toString(16).padStart(2, '0')).join('');
const askWorker = (w) => new Promise((res) => { const ch = new MessageChannel(); const t = setTimeout(() => res(null), 3000); ch.port1.onmessage = (e) => { clearTimeout(t); res(e.data); }; try { w.postMessage('hash', [ch.port2]); } catch { clearTimeout(t); res(null); } });
// Where the expected hash is published: one line, written by the build and committed with the source it was built from.
const HASH_URL = 'https://github.com/genlayer-foundation/countersign/blob/main/web/page-hash.txt';
const hashLink = () => { const a = el('a', 'ext', 'See the published hash on GitHub'); a.href = HASH_URL; a.target = '_blank'; a.rel = 'noopener noreferrer'; return a; };
function notice(kind, title, lines, hashes, action) {
  const n = $('notice'); n.hidden = false; n.className = 'notice ' + kind; n.replaceChildren(el('h2', '', title));
  for (const l of lines) n.append(el('p', '', l));
  for (const [label, h] of hashes || []) { n.append(el('div', 'lbl', label)); n.append(hexEl('0x' + h)); }
  if (hashes && hashes.length) { const p = el('p', ''); p.append(hashLink()); n.append(p); }
  if (action) { const b = el('button', 'quiet', action.label); b.type = 'button'; b.addEventListener('click', action.run); n.append(b); }
  n.scrollIntoView({ block: 'start' });
}
function copyFooter(hash, state) {
  const f = $('copy'); f.replaceChildren(el('div', '', `Countersign verifier ${f.dataset.version}. ${state}`));
  if (hash) { f.append(el('div', '', 'Hash of this page. It should equal the published one:')); f.append(hexEl('0x' + hash)); f.append(hashLink()); }
  // A website can swap this page; an IPFS address cannot. The page cannot hold its own IPFS address (the address
  // is a hash of the page), so the link goes to the landing page, which carries it.
  if (!ON_IPFS) { const d = el('div', 'pinhint', 'This copy comes from a website, which can replace it. The IPFS copy cannot be replaced. '); const a = el('a', '', 'Get the IPFS copy'); a.href = 'https://countersign.genlayer.foundation/#ipfs'; a.target = '_blank'; a.rel = 'noopener noreferrer'; d.append(a); f.append(d); }
}
async function pinCopy() {
  const sw = navigator.serviceWorker; let controlled = !!(sw && sw.controller); let accepted = false; let hash = null;
  // Opened from an IPFS address, the page keeps no copy of its own: the address is a hash of the page, and the
  // gateway's own worker holds the slot ours would use.
  const onIpfs = ON_IPFS;
  try { hash = controlled && !onIpfs ? (await askWorker(sw.controller))?.hash : await sha256hex(await (await fetch('./', { cache: 'no-store' })).arrayBuffer()); } catch { /* offline first visit */ }
  const prev = store.get('cs.copy', null); const remember = () => store.set('cs.copy', { hash, since: new Date().toISOString() });
  if (hash && !prev) remember();
  // The page changed since last time. It compares itself with the hash in the repository first: a match is an
  // ordinary update and gets one calm line; anything else gets the warning with both hashes.
  else if (hash && prev.hash !== hash) published().then((pub) => {
    if (pub && pub.pageHash === hash) { remember(); notice('ok', `Updated to verifier ${VERSION}`, ['This page matches the hash published on GitHub.'], []); return; }
    notice('warn', 'This page is not the copy this phone used last time', ['Compare the new hash with the published one before relying on it.'],
      [['Last time', prev.hash], ['Now', hash]], { label: 'I compared it. Remember this copy.', run: () => { remember(); $('notice').hidden = true; } });
  });
  if (onIpfs) { copyFooter(hash, 'Opened from IPFS. This address is a hash of the page, so it can only ever show this page.'); return; }
  if (!sw) { copyFooter(hash, 'This browser cannot save a copy, so the page is fetched from the server every time.'); return; }
  copyFooter(hash, controlled ? 'Running from the copy saved on this phone.' : 'Saving a copy on this phone…');
  const offer = async (w) => {
    const next = await askWorker(w); const pub = await published(); const known = !!(pub && next?.hash && pub.pageHash === next.hash);
    notice('warn', known ? `Verifier ${pub.version} is on the server` : 'A different version of this page is on the server',
      [known ? 'It matches the hash published on GitHub. This phone keeps using its saved copy until you accept the new one.' : 'This phone keeps using its saved copy until you accept the new one. Compare the new hash with the published one first.'],
      known ? [] : [['Saved on this phone', hash || 'unknown'], ['On the server', next?.hash || 'unknown']], { label: 'Use the new version', run: () => { accepted = true; store.set('cs.copy', { hash: next?.hash, since: new Date().toISOString() }); w.postMessage('accept'); } });
  };
  // A change of controller is alarming only when a second worker turned up while this page was already running
  // from a saved copy. The first worker taking control is normal, and some browsers (Safari) report it twice.
  let sawUpdate = false;
  sw.addEventListener('controllerchange', () => {
    if (!sawUpdate) { controlled = true; copyFooter(hash, 'A copy is now saved on this phone. It opens without a network and changes only when you accept an update.'); return; }
    if (accepted) { location.reload(); return; }
    notice('bad', 'The saved copy on this phone was replaced without asking', ['That should not happen. Do not rely on this page until you have compared its hash with the published one. Close it and open it again to see the new hash.'], []); $('notice').append(hashLink());
  });
  try {
    const reg = await sw.register('sw.js', { updateViaCache: 'none' });
    const watch = (w) => {
      if (!w) return; const isUpdate = controlled; if (isUpdate) sawUpdate = true;
      w.addEventListener('statechange', () => {
      if (w.state === 'installed' && isUpdate) offer(w);
      if (w.state === 'redundant' && !isUpdate) copyFooter(hash, 'No copy was saved: the page the server sent does not match the hash it was published with.');
      });
    };
    if (reg.waiting && controlled) { sawUpdate = true; offer(reg.waiting); }
    watch(reg.installing); reg.addEventListener('updatefound', () => watch(reg.installing));
    reg.update().catch(() => {});
  } catch (e) { copyFooter(hash, 'No copy was saved (' + e.message + ').'); }
}
pinCopy().then(checkNewer);
