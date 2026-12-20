// Builds the site into web/dist:
//   verify/index.html  the verifier, one self-contained file: no network requests for code, fonts or styles
//   index.html         the landing page: no scripts at all
//   sw.js              removes the worker that earlier builds registered at the top of the site
// and writes web/page-hash.txt and web/ipfs-address.txt, which are committed.
import { build } from 'esbuild';
import QRCode from 'qrcode';
import { readFileSync, writeFileSync, mkdirSync, copyFileSync, rmSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { packFolder } from './ipfs.mjs';
const here = dirname(fileURLToPath(import.meta.url));
const VERIFIER_URL = 'https://countersign.genlayer.foundation/verify/';
// The example on the landing page: the signing hash of a real unsigned transferOwnership call on Base with the addresses shown there.
const EXAMPLE_HASH = '40defafb76a02fa1cb679e5bbf3dfb2313fa31827830479b39839e0f6cf39964';

// jsQR carries a 7,000-entry Shift-JIS table, about a third of the page, used only for QR codes in Kanji mode.
// Countersign frames are plain ASCII and never use that mode, so the table is left out: a Kanji-mode code then reads
// as nonsense, which the frame check refuses. This keeps the page in one IPFS block (see the check at the end).
const noKanji = { name: 'no-kanji', setup(b) {
  b.onLoad({ filter: /[\\/]jsqr[\\/]dist[\\/]jsQR\.js$/ }, (a) => {
    const src = readFileSync(a.path, 'utf8'); const table = /exports\.shiftJISTable = \{[^}]*\};/g; const n = (src.match(table) || []).length;
    if (n !== 1) throw new Error(`jsQR changed: expected its Shift-JIS table once, found it ${n} times`);
    return { contents: src.replace(table, 'exports.shiftJISTable = {};'), loader: 'js' };
  });
} };
const r = await build({ entryPoints: [join(here, 'src/main.js')], bundle: true, format: 'iife', minify: true, target: 'es2020', write: false, legalComments: 'none', plugins: [noKanji] });
const js = r.outputFiles[0].text.replace(/<\/script/gi, '<\\/script');
// The verifier has its own version (web/src/VERSION), raised only when the verifier's source changes. The package
// version is deliberately kept out of the page, so a release of the command leaves the page, its hash and its
// IPFS address as they were.
const version = readFileSync(join(here, 'src/VERSION'), 'utf8').trim();
// The chains' nodes, which the page asks for on-chain checks, are allowed by its content policy from the same list
// the page reads them from (core.js CHAINS), sorted, so a chain added there cannot be left out here.
const { CHAINS } = await import('./src/core.js');
const nodes = [...new Set(Object.values(CHAINS).flatMap((c) => c.rpc.map((u) => new URL(u).origin)))].sort().join(' ');
const html = readFileSync(join(here, 'src/index.html'), 'utf8').replace('__VERSION__', version).replace('__NODES__', nodes).replace('/*__BUNDLE__*/', () => js);
const hash = createHash('sha256').update(html).digest('hex');
const dist = join(here, 'dist'), verify = join(dist, 'verify');
rmSync(dist, { recursive: true, force: true });
mkdirSync(verify, { recursive: true });
writeFileSync(join(verify, 'index.html'), html);
// The service worker carries the page hash: it refuses to save a page that does not match, and a changed page means a changed worker.
writeFileSync(join(verify, 'sw.js'), readFileSync(join(here, 'src/sw.js'), 'utf8').replace('__HASH__', hash).replace('__VERSION__', version));
for (const f of ['manifest.webmanifest', 'icon-180.png', 'icon-512.png']) copyFileSync(join(here, 'src', f), join(verify, f));
// A second manifest with the version in the name. The page switches to it when opened from IPFS, where copies of
// different versions sit side by side on the home screen.
const manifest = JSON.parse(readFileSync(join(here, 'src/manifest.webmanifest'), 'utf8'));
writeFileSync(join(verify, 'manifest-pinned.webmanifest'), JSON.stringify({ ...manifest, name: `Countersign ${version}`, short_name: `Countersign ${version}` }, null, 2) + '\n');
// Published next to the source so anyone can compare it with the hash the page shows.
writeFileSync(join(here, 'page-hash.txt'), hash + '\n');

// The verifier folder's IPFS address: a hash of its contents, published next to the page hash. web/pin.mjs uploads it.
const ipfs = packFolder(verify);
writeFileSync(join(here, 'ipfs-address.txt'), ipfs.cid + '\n');
// What an IPFS copy of the page reads to learn that a newer verifier exists. The date is kept while the version stays the same.
let released = new Date().toISOString().slice(0, 10);
try { const old = JSON.parse(readFileSync(join(here, 'verifier.json'), 'utf8')); if (old.version === Number(version)) released = old.released; } catch { /* first build */ }
writeFileSync(join(here, 'verifier.json'), JSON.stringify({ version: Number(version), released, pageHash: hash, ipfs: ipfs.cid }, null, 2) + '\n');

// The landing page. The QR code for the verifier's address is drawn here, so the page needs no script.
const qr = QRCode.create(VERIFIER_URL, { errorCorrectionLevel: 'M' }).modules;
let d = '';
for (let y = 0; y < qr.size; y++) for (let x = 0; x < qr.size; x++) if (qr.data[y * qr.size + x]) d += `M${x} ${y}h1v1h-1z`;
const qrSvg = `<svg viewBox="0 0 ${qr.size} ${qr.size}" role="img" aria-label="QR code for ${VERIFIER_URL}" shape-rendering="crispEdges"><path fill="#13201b" d="${d}"/></svg>`;
const grid = EXAMPLE_HASH.match(/.{4}/g).map((g) => `<span>${g}</span>`).join('');
const landing = readFileSync(join(here, 'src/landing.html'), 'utf8').replaceAll('__IPFS__', ipfs.cid).replaceAll('__HASH_GRID__', grid).replace('__QR__', qrSvg);
writeFileSync(join(dist, 'index.html'), landing);
copyFileSync(join(here, 'src/root-sw.js'), join(dist, 'sw.js'));

console.log(`web/dist/verify/index.html  ${(html.length / 1024).toFixed(0)} KB  sha256 ${hash}`);
console.log(`web/ipfs-address.txt        ${ipfs.cid}`);
// One IPFS block holds 262,144 bytes. A larger page is split into several. web/ipfs.mjs splits it as the reference
// importer does with 256 KiB pieces (the tests check this), but whether the pinning service splits the same way
// has not been seen: it may use 1 MiB pieces. In one block the address is the same either way.
if (Buffer.byteLength(html) > 262144) console.warn(`WARNING: the verifier is ${Buffer.byteLength(html)} bytes, over one IPFS block (262144). Check the pinned address against web/ipfs-address.txt before publishing it.`);
console.log(`web/dist/index.html         ${(landing.length / 1024).toFixed(0)} KB  landing page`);
