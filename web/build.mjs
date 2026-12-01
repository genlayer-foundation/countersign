// Builds the verifier into one self-contained HTML file: no network requests for code, fonts or styles.
import { build } from 'esbuild';
import { readFileSync, writeFileSync, mkdirSync, copyFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
const here = dirname(fileURLToPath(import.meta.url));
const r = await build({ entryPoints: [join(here, 'src/main.js')], bundle: true, format: 'iife', minify: true, target: 'es2020', write: false, legalComments: 'none' });
const js = r.outputFiles[0].text.replace(/<\/script/gi, '<\\/script');
const version = JSON.parse(readFileSync(join(here, '../package.json'), 'utf8')).version;
const html = readFileSync(join(here, 'src/index.html'), 'utf8').replace('__VERSION__', version).replace('/*__BUNDLE__*/', () => js);
const hash = createHash('sha256').update(html).digest('hex');
mkdirSync(join(here, 'dist'), { recursive: true });
writeFileSync(join(here, 'dist/index.html'), html);
// The service worker carries the page hash: it refuses to save a page that does not match, and a changed page means a changed worker.
writeFileSync(join(here, 'dist/sw.js'), readFileSync(join(here, 'src/sw.js'), 'utf8').replace('__HASH__', hash).replace('__VERSION__', version));
for (const f of ['manifest.webmanifest', 'icon-180.png', 'icon-512.png']) copyFileSync(join(here, 'src', f), join(here, 'dist', f));
// Published next to the source so anyone can compare it with the hash the page shows.
writeFileSync(join(here, 'page-hash.txt'), hash + '\n');
console.log(`web/dist/index.html  ${(html.length / 1024).toFixed(0)} KB  sha256 ${hash}`);
