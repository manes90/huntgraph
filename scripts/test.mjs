// HuntGraph tests — run: npm test  (rebuilds the store first via seed)
// Every assertion below was verified live against the Relate store.
import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { openDb, exposure, radar, attackPath, stats, ROOT } from './lib.mjs';
import { join } from 'node:path';

let pass = 0;
const t = (name, fn) => { fn(); pass++; console.log(`ok ${pass} - ${name}`); };

// Rebuild store fresh.
const seed = spawnSync(process.execPath, [join(ROOT, 'scripts', 'seed.mjs'), '--fresh'], { encoding: 'utf8' });
assert.equal(seed.status, 0, 'seed must exit 0: ' + seed.stderr);
assert.match(seed.stdout, /Program: 16/, 'seed loads 16 programs');

const { db, conn } = openDb();

t('store counts: 49 nodes', () => {
  const s = stats(conn);
  const total = s.labels.reduce((a, r) => a + r.c, 0);
  assert.equal(total, 49);
  assert.equal(s.labels.find((r) => r.label === 'VulnClass').c, 13);
  assert.equal(s.labels.find((r) => r.label === 'Finding').c, 8);
});

t('store counts: 99 relationships', () => {
  const s = stats(conn);
  const total = s.rels.reduce((a, r) => a + r.c, 0);
  assert.equal(total, 99);
  assert.equal(s.rels.find((r) => r.type === 'SCOPE_INCLUDES').c, 61);
});

t('exposure: Reentrancy top program is Uniswap $15.5M', () => {
  const out = exposure(conn, 'Reentrancy');
  assert.equal(out.class.severity, 'Critical');
  assert.equal(out.class.cwe, 'CWE-841');
  assert.equal(out.programs[0].program, 'Uniswap');
  assert.equal(out.programs[0].max_bounty_usd, 15500000);
  assert.ok(out.programs.length >= 5, 'at least 5 programs');
  assert.ok(out.incidents.some((i) => i.incident === 'The DAO'));
});

t('exposure: unknown class returns null class', () => {
  const out = exposure(conn, 'No Such Class');
  assert.equal(out.class, null);
  assert.deepEqual(out.programs, []);
});

t('radar: Morpho reentrancy draft flags F-DEMO-01 LIKELY DUPLICATE score 80', () => {
  const out = radar(conn, { program: 'Morpho', vulnClass: 'Reentrancy', keywords: ['withdraw', 'reentrancy', 'callback', 'vault'] });
  assert.equal(out.hits[0].id, 'F-DEMO-01');
  assert.equal(out.hits[0].verdict, 'LIKELY DUPLICATE');
  assert.equal(out.hits[0].score, 80);
  assert.deepEqual(out.hits[0].shared, ['withdraw', 'reentrancy', 'callback', 'vault']);
});

t('radar: same class other program is RELATED PRECEDENT, not duplicate', () => {
  const out = radar(conn, { program: 'GMX', vulnClass: 'Price oracle manipulation', keywords: ['oracle', 'price', 'amm', 'spot', 'liquidation'] });
  const sky = out.hits.find((h) => h.id === 'F-DEMO-03');
  assert.equal(sky.verdict, 'RELATED PRECEDENT');
  assert.equal(sky.score, 100);
});

t('radar: unrelated keywords return no hits', () => {
  const out = radar(conn, { program: 'ENS', vulnClass: 'Access control', keywords: ['banana', 'xyzzy'] });
  assert.deepEqual(out.hits, []);
});

t('attack path: oracle manipulation -> front-running in 2 hops via flash loan', () => {
  const out = attackPath(conn, 'Price oracle manipulation', 'Front-running');
  assert.equal(out.hops, 2);
  assert.equal(out.path[0].to, 'Flash-loan attack');
  assert.equal(out.path[1].to, 'Front-running');
});

t('attack path: access control -> delegatecall in 1 hop', () => {
  const out = attackPath(conn, 'Access control', 'Delegatecall to untrusted callee');
  assert.equal(out.hops, 1);
  assert.equal(out.path[0].rel, 'OFTEN_WITH');
});

t('attack path: unconnected classes return null path', () => {
  const out = attackPath(conn, 'Weak randomness', 'Signature replay');
  assert.equal(out.path, null);
  assert.equal(out.hops, null);
});

console.log(`\n${pass} tests passed`);
