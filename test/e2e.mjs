// End to end without a device: every bundle staged by the CLI (COUNTERSIGN_HOME) is turned into QR frames,
// the frames are decoded from pixels with the page's QR reader, and the verifier core must arrive at the
// same hash and code as the CLI, which computed them with different software (cast).
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { inflateRawSync } from 'node:zlib';
import QRCode from 'qrcode';
import jsQR from 'jsqr';
import * as C from '../web/src/core.js';
import { frames, code, qrVersion } from '../cli/csign.mjs';
const dir = join(process.env.COUNTERSIGN_HOME, 'bundles'); let fail = 0;
function pixels(text, version, scale = 4, quiet = 4) {
  const q = QRCode.create(text, { errorCorrectionLevel: 'L', version }); const n = q.modules.size, w = (n + 2 * quiet) * scale; const px = new Uint8ClampedArray(w * w * 4).fill(255);
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (q.modules.data[y * n + x])
    for (let dy = 0; dy < scale; dy++) for (let dx = 0; dx < scale; dx++) { const o = (((y + quiet) * scale + dy) * w + (x + quiet) * scale + dx) * 4; px[o] = px[o + 1] = px[o + 2] = 0; }
  return { px, w, version: q.version };
}
for (const f of readdirSync(dir).filter((x) => x.endsWith('.json'))) { // signatures of typed data sit there as .signature files
  const rec = JSON.parse(readFileSync(join(dir, f), 'utf8')); if (!rec.bundle) continue; // the token list cache sits in the same folder
  const fr = frames(rec, 360); const col = new C.Collector(); const maxV = qrVersion(fr);
  // Every frame is drawn at one version, as `csign sign` draws them, and must still be readable.
  for (const t of fr) { const { px, w, version } = pixels(t, maxV); if (version !== maxV) { console.log('  FAIL frames differ in size'); fail++; break; } const hit = jsQR(px, w, w); if (!hit) { console.log('  FAIL frame not readable'); fail++; break; } col.add(hit.data); }
  const b = await C.inflatePayload(col.payload(), async (x) => new Uint8Array(inflateRawSync(x)));
  const h = b.kind === 'tx' ? C.txSigningHash(b) : b.kind === 'safe-sign' ? C.safeHashes(b.chainId, b.safe, b.safeTx).safeTxHash : b.kind === 'typed-data' ? C.typedHashes(b.typed).digest : b.kind === 'message' ? C.eip191Hash(b.message) : C.safeMessageHashes(b).digest;
  const good = h === rec.hash && C.confirmCode(h) === code(rec.hash);
  if (!good) fail++;
  const inner = b.safeTx || b; // a contract creation, or typed data, has no destination and nothing to decode as a call
  const node = ['typed-data', 'message', 'safe-message'].includes(b.kind) ? { name: b.kind, children: [] } : inner.to ? await C.decodeCall(b.chainId, inner.to, inner.data) : { name: 'a contract creation', children: [] };
  const count = (n) => 1 + n.children.reduce((a, c) => a + count(c), 0);
  console.log(`  ${good ? 'ok  ' : 'FAIL'} ${rec.id} ${b.kind.padEnd(9)} ${fr.length} frame(s), QR version up to ${maxV}; verifier hash ${good ? 'equals' : 'DIFFERS from'} the CLI's; code ${C.confirmCode(h)}; decodes to ${node.name} with ${count(node) - 1} nested call(s)`);
}
process.exit(fail ? 1 : 0);
