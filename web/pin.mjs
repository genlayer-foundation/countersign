// Pins the built verifier on IPFS through Pinata and checks the result. Run after `npm run build`:
//   PINATA_JWT=… node web/pin.mjs
// The address is worked out locally first (web/ipfs-address.txt). The upload fails unless Pinata returns
// exactly that address, and the files are then fetched back through public gateways and hashed.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { packFolder } from './ipfs.mjs';
const here = dirname(fileURLToPath(import.meta.url));
const stop = (m) => { console.error('STOP: ' + m); process.exit(1); };
const jwt = process.env.PINATA_JWT; if (!jwt) stop('PINATA_JWT is not set');
const dir = join(here, 'dist/verify');
const { cid, car, files } = packFolder(dir);
const published = readFileSync(join(here, 'ipfs-address.txt'), 'utf8').trim();
if (cid !== published) stop(`this build gives ${cid} but web/ipfs-address.txt says ${published}. Run the build and commit the result first.`);
const version = JSON.parse(readFileSync(join(here, '../package.json'), 'utf8')).version;

// Pinata's folder upload: every file is sent with its path under one folder name, and Pinata builds the folder.
// (Sending our own archive would be simpler, but Pinata's free plan refuses archives.) The check below is what
// matters: the address Pinata builds must equal the one worked out here.
const form = new FormData();
for (const f of files) form.append('file', new Blob([readFileSync(join(dir, f))]), `verify/${f}`);
form.append('pinataOptions', JSON.stringify({ cidVersion: 1 }));
form.append('pinataMetadata', JSON.stringify({ name: `countersign-verify-${version}` }));
const res = await fetch('https://api.pinata.cloud/pinning/pinFileToIPFS', { method: 'POST', headers: { Authorization: 'Bearer ' + jwt }, body: form });
const text = await res.text(); if (!res.ok) stop(`Pinata answered ${res.status}: ${text.slice(0, 300)}`);
const got = JSON.parse(text).IpfsHash;
if (got !== cid) stop(`Pinata returned ${got}, expected ${cid}`);
console.log(`pinned ${cid} (${(car.length / 1024).toFixed(0)} KB, ${files.length} files)`);

// Fetch each file back through gateways Pinata does not run. A wrong file is an error; a gateway that has
// not found the content yet is only reported, since that can take a while after the first upload.
const want = Object.fromEntries(files.map((f) => [f, createHash('sha256').update(readFileSync(join(dir, f))).digest('hex')]));
const gateways = [`https://${cid}.ipfs.dweb.link/`, `https://ipfs.io/ipfs/${cid}/`];
let reached = false;
for (let round = 0; round < 6 && !reached; round++) {
  for (const g of gateways) {
    try {
      for (const f of files) {
        const r = await fetch(g + f, { signal: AbortSignal.timeout(30000) }); if (!r.ok) throw new Error(`${f}: HTTP ${r.status}`);
        const h = createHash('sha256').update(Buffer.from(await r.arrayBuffer())).digest('hex');
        if (h !== want[f]) stop(`${g}${f} is not the built file (${h})`);
      }
      console.log(`checked all ${files.length} files through ${g}`); reached = true; break;
    } catch (e) { console.log(`   ${g} not yet: ${e.message}`); }
  }
  if (!reached) await new Promise((r) => setTimeout(r, 30000));
}
if (!reached) console.log('NOTE: pinned, but no public gateway served it yet. Try again later: ' + gateways[0]);
