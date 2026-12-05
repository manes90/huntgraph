// Build the GitHub Pages demo: copies app/* into docs/, the current store
// export into docs/data/export.json, the seed Cypher, and the Relate WASM
// vendor bundle (so the page runs real Relate in the browser, no server).
// Usage: node scripts/build-docs.mjs   (run after seed/export)
import { copyFileSync, mkdirSync, cpSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { ROOT } from './lib.mjs';

const exp = spawnSync(process.execPath, [join(ROOT, 'scripts', 'export.mjs')], { encoding: 'utf8' });
if (exp.status !== 0) { console.error(exp.stderr); process.exit(1); }
console.log(exp.stdout.trim());

mkdirSync(join(ROOT, 'docs', 'data'), { recursive: true });
mkdirSync(join(ROOT, 'docs', 'vendor', 'relate-wasm'), { recursive: true });
for (const f of ['index.html', 'app.js', 'style.css']) {
  copyFileSync(join(ROOT, 'app', f), join(ROOT, 'docs', f));
}
copyFileSync(join(ROOT, 'data', 'export.json'), join(ROOT, 'docs', 'data', 'export.json'));
copyFileSync(join(ROOT, 'data', 'seed.cypher'), join(ROOT, 'docs', 'data', 'seed.cypher'));
// Relate WASM vendor bundle (Apache-2.0, @relate/relate-wasm 1.3.0).
const wasmSrc = join(ROOT, 'node_modules', '@relate', 'relate-wasm');
for (const f of ['relate.js', 'relate_bg.wasm']) {
  copyFileSync(join(wasmSrc, f), join(ROOT, 'docs', 'vendor', 'relate-wasm', f));
}
cpSync(join(wasmSrc, 'snippets'), join(ROOT, 'docs', 'vendor', 'relate-wasm', 'snippets'), { recursive: true });
console.log('docs/ built: index.html + app.js + style.css + data/export.json + data/seed.cypher + vendor/relate-wasm/');
console.log('GitHub Pages serves docs/ as the live demo (WASM mode, real Relate in-browser).');
