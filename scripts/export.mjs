// Export the full graph to data/export.json — the static (GitHub Pages) demo
// loads this file and runs the same three queries client-side over it.
// The live Relate store stays the source of truth; re-run after re-seeding.
import { writeFileSync } from 'node:fs';
import { openDb, ROOT } from './lib.mjs';
import { join } from 'node:path';

const { db, conn } = openDb();
const nodes = conn.query(
  'MATCH (n) RETURN elementId(n) AS id, labels(n) AS labels, properties(n) AS props',
).rows;
const edges = conn.query(
  'MATCH (a)-[r]->(b) RETURN elementId(a) AS from, elementId(b) AS to, type(r) AS type, properties(r) AS props',
).rows;
const out = { generated: new Date().toISOString(), store: 'data/graph.rl (single-file Relate store)', nodes, edges };
writeFileSync(join(ROOT, 'data', 'export.json'), JSON.stringify(out, null, 2));
console.log(`export ok: ${nodes.length} nodes, ${edges.length} edges -> data/export.json`);
