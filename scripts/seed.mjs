// Seed loader: reads data/seed.cypher and loads it into data/graph.rl
// (single-file Relate store) in one transaction.
// Usage: node scripts/seed.mjs [--fresh]   (default: --fresh, rebuilds store)
import { readFileSync, existsSync, rmSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { Database } from '@relate/relate';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const seedPath = join(root, 'data', 'seed.cypher');
const dbPath = join(root, 'data', 'graph.rl');

const fresh = process.argv.includes('--fresh') || !existsSync(dbPath);
if (fresh && existsSync(dbPath)) rmSync(dbPath);

const raw = readFileSync(seedPath, 'utf8');
// Drop full-line // comments, then split on ";" at end of a statement.
const cleaned = raw.split('\n').filter((l) => !l.trimStart().startsWith('//')).join('\n');
const stmts = cleaned.split(/;\s*\n/).map((s) => s.trim()).filter(Boolean);

const db = Database.open(dbPath);
const conn = db.connect();
let created = 0;
conn.begin();
try {
  for (const s of stmts) {
    const res = conn.query(s);
    created += res.stats?.nodes_created ?? 0;
    created += res.stats?.relationships_created ?? 0;
  }
  conn.commit();
} catch (e) {
  conn.rollback();
  console.error('SEED FAILED:', e.message);
  process.exit(1);
}
db.checkpoint();

const counts = conn.query(
  'MATCH (n) RETURN labels(n)[0] AS label, count(n) AS c ORDER BY label',
).rows;
const rels = conn.query('MATCH ()-[r]->() RETURN type(r) AS type, count(r) AS c ORDER BY type').rows;
console.log(`seed ok: ${stmts.length} statements, ${created} nodes+rels created`);
for (const r of counts) console.log(`  ${r.label}: ${r.c}`);
for (const r of rels) console.log(`  :${r.type}: ${r.c}`);
