// Draws the icon (two overlapping rings: two parties agreeing on one thing) and writes PNGs. Run once; the PNGs are committed.
import { deflateSync } from 'node:zlib';
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
const here = dirname(fileURLToPath(import.meta.url));
const crcT = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc = (b) => { let c = 0xffffffff; for (const x of b) c = crcT[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const chunk = (t, d) => { const len = Buffer.alloc(4); len.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t), d]); const c = Buffer.alloc(4); c.writeUInt32BE(crc(td)); return Buffer.concat([len, td, c]); };
function png(n) {
  const bg = [15, 21, 19], a = [227, 234, 230], b = [111, 207, 180]; const S = 4;
  const raw = Buffer.alloc(n * (n * 3 + 1));
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) {
    let ca = 0, cb = 0;
    for (let i = 0; i < S; i++) for (let j = 0; j < S; j++) {
      const px = (x + (i + 0.5) / S) / n, py = (y + (j + 0.5) / S) / n;
      const ring = (cx) => Math.abs(Math.hypot(px - cx, py - 0.5) - 0.2) < 0.03;
      if (ring(0.4)) ca++; else if (ring(0.6)) cb++;
    }
    const fa = ca / (S * S), fb = cb / (S * S); const o = y * (n * 3 + 1) + 1 + x * 3;
    for (let k = 0; k < 3; k++) raw[o + k] = Math.round(bg[k] * (1 - fa - fb) + a[k] * fa + b[k] * fb);
  }
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(n, 0); ihdr.writeUInt32BE(n, 4); ihdr[8] = 8; ihdr[9] = 2;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', deflateSync(raw, { level: 9 })), chunk('IEND', Buffer.alloc(0))]);
}
for (const n of [180, 512]) writeFileSync(join(here, `src/icon-${n}.png`), png(n));
