// Works out the IPFS address of a folder and packs it into one archive (a CAR file), with no outside code.
// The address is a hash of the contents, so it can be computed here, before anything is uploaded, and the
// pinning service must then return exactly this address. Layout follows what `ipfs add -r --cid-version=1`
// produces: each file is one raw block (or, above 256 KiB, raw blocks under a file node); the folder is a
// dag-pb node linking to them by name.
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const CHUNK = 262144, MAX_LINKS = 174, RAW = 0x55, DAG_PB = 0x70;
const sha = (b) => createHash('sha256').update(b).digest();
const varint = (n) => { const out = []; while (n >= 0x80) { out.push((n % 0x80) | 0x80); n = Math.floor(n / 0x80); } out.push(n); return Buffer.from(out); };
const cidBytes = (codec, data) => Buffer.concat([Buffer.from([0x01, codec, 0x12, 0x20]), sha(data)]);
const field = (tag, bytes) => Buffer.concat([Buffer.from([tag]), varint(bytes.length), bytes]);
export function cidText(bytes) {
  const A = 'abcdefghijklmnopqrstuvwxyz234567'; let bits = '', out = '';
  for (const x of bytes) bits += x.toString(2).padStart(8, '0');
  for (let i = 0; i < bits.length; i += 5) out += A[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
  return 'b' + out;
}
// A dag-pb node: the links first, then the data, as the format requires.
const link = (cid, name, tsize) => field(0x12, Buffer.concat([field(0x0a, cid), field(0x12, Buffer.from(name)), Buffer.from([0x18]), varint(tsize)]));
const node = (links, data) => Buffer.concat([...links, field(0x0a, data)]);

// One file: returns its address, the total size of its blocks, and the blocks themselves.
function addFile(bytes, blocks) {
  if (bytes.length <= CHUNK) { const cid = cidBytes(RAW, bytes); blocks.push([cid, bytes]); return { cid, tsize: bytes.length }; }
  const links = [], sizes = []; let total = 0;
  for (let at = 0; at < bytes.length; at += CHUNK) { const piece = bytes.subarray(at, at + CHUNK); const cid = cidBytes(RAW, piece); blocks.push([cid, piece]); links.push(link(cid, '', piece.length)); sizes.push(piece.length); total += piece.length; }
  if (links.length > MAX_LINKS) throw new Error('file too large for this packer');
  // UnixFS: type 2 (file), the file size, then the size of each piece.
  const data = Buffer.concat([Buffer.from([0x08, 0x02, 0x18]), varint(bytes.length), ...sizes.map((s) => Buffer.concat([Buffer.from([0x20]), varint(s)]))]);
  const n = node(links, data); const cid = cidBytes(DAG_PB, n); blocks.push([cid, n]);
  return { cid, tsize: total + n.length };
}

// The folder (files only, no sub-folders). Returns { cid, car }.
export function packFolder(dir) {
  const blocks = []; const names = readdirSync(dir).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  const links = names.map((name) => { const f = addFile(readFileSync(join(dir, name)), blocks); return link(f.cid, name, f.tsize); });
  const root = node(links, Buffer.from([0x08, 0x01])); // UnixFS type 1: a folder
  const rootCid = cidBytes(DAG_PB, root);
  // CAR version 1: a header naming the root, then every block as length, address, bytes.
  const header = Buffer.concat([Buffer.from([0xa2, 0x65]), Buffer.from('roots'), Buffer.from([0x81, 0xd8, 0x2a, 0x58, 0x25, 0x00]), rootCid, Buffer.from([0x67]), Buffer.from('version'), Buffer.from([0x01])]);
  const parts = [varint(header.length), header];
  for (const [cid, data] of [[rootCid, root], ...blocks]) parts.push(varint(cid.length + data.length), cid, data);
  return { cid: cidText(rootCid), car: Buffer.concat(parts), files: names };
}
