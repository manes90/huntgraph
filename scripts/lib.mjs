// HuntGraph query library — all reads go through Cypher on the Relate store.
// Store: single file data/graph.rl (persisted; opened read-only by default).
import { Database } from '@relate/relate';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const DB_PATH = join(ROOT, 'data', 'graph.rl');

export function openDb(readOnly = true) {
  const db = Database.open(DB_PATH, readOnly ? { readOnly: true } : {});
  return { db, conn: db.connect() };
}

/** 1. Exposure: which programs are in scope for a vuln class, richest first,
 *  plus the class record and its public incident examples. */
export function exposure(conn, vulnClass) {
  const cls = conn.query(
    'MATCH (v:VulnClass {name: $name}) RETURN v.name AS name, v.description AS description, v.cwe AS cwe, v.swc AS swc, v.severity AS severity',
    { name: vulnClass },
  ).rows[0] ?? null;
  const programs = conn.query(
    `MATCH (p:Program)-[:SCOPE_INCLUDES]->(v:VulnClass {name: $name})
     RETURN p.name AS program, p.platform AS platform, p.max_bounty_usd AS max_bounty_usd, p.asset_type AS asset_type
     ORDER BY p.max_bounty_usd DESC`,
    { name: vulnClass },
  ).rows;
  const incidents = conn.query(
    `MATCH (v:VulnClass {name: $name})-[:EXEMPLIFIED_BY]->(i:PublicIncident)
     RETURN i.name AS incident, i.year AS year, i.approx_loss_usd AS approx_loss_usd
     ORDER BY i.year`,
    { name: vulnClass },
  ).rows;
  return { class: cls, programs, incidents };
}

/** 2. Duplicate radar: compare a draft finding (program + class + keywords)
 *  against stored demo findings. Score = shared keywords (Jaccard x100).
 *  Verdicts: LIKELY DUPLICATE (same program + same class + overlap>=2),
 *  RELATED PRECEDENT (same class, other program, overlap>=1), else NO MATCH. */
export function radar(conn, { program, vulnClass, keywords }) {
  const kw = keywords.map((k) => k.toLowerCase().trim()).filter(Boolean);
  const rows = conn.query(
    `MATCH (f:Finding)-[:OF_CLASS]->(v:VulnClass {name: $class})
     MATCH (f)-[:TARGETS]->(p:Program)
     RETURN f.id AS id, f.title AS title, p.name AS program, f.keywords AS keywords, f.status AS status
     ORDER BY f.id`,
    { class: vulnClass },
  ).rows;
  const hits = rows
    .map((r) => {
      const stored = (r.keywords || []).map((k) => String(k).toLowerCase());
      const shared = kw.filter((k) => stored.includes(k));
      const union = new Set([...kw, ...stored]).size;
      const score = union ? Math.round((shared.length / union) * 100) : 0;
      const verdict =
        r.program === program && shared.length >= 2
          ? 'LIKELY DUPLICATE'
          : shared.length >= 1
            ? 'RELATED PRECEDENT'
            : 'NO MATCH';
      return { ...r, shared, score, verdict };
    })
    .filter((h) => h.shared.length >= 1)
    .sort((a, b) => b.score - a.score || b.shared.length - a.shared.length);
  return { draft: { program, vulnClass, keywords: kw }, hits };
}

/** 3. Attack path: chain of classes/patterns from one class to another.
 *  Traverses ENABLES / OFTEN_WITH edges in EITHER direction — an attack
 *  chain can run through a shared enabler (e.g. oracle manipulation and
 *  front-running both hang off the flash-loan pattern). BFS in JS over the
 *  adjacency the graph returns. */
export function attackPath(conn, from, to) {
  const edges = conn.query(
    `MATCH (a)-[r:ENABLES|OFTEN_WITH]->(b)
     RETURN coalesce(a.name, '') AS a, type(r) AS rel, coalesce(b.name, '') AS b`,
  ).rows;
  const adj = new Map();
  const link = (x, y, rel, dir) => {
    if (!adj.has(x)) adj.set(x, []);
    adj.get(x).push({ to: y, rel, dir });
  };
  for (const e of edges) {
    link(e.a, e.b, e.rel, '->');
    link(e.b, e.a, e.rel, '<-');
  }
  // BFS, shortest path first.
  const prev = new Map([[from, null]]);
  const q = [from];
  while (q.length) {
    const cur = q.shift();
    if (cur === to) break;
    for (const { to: nxt, rel, dir } of adj.get(cur) ?? []) {
      if (!prev.has(nxt)) {
        prev.set(nxt, { from: cur, rel, dir });
        q.push(nxt);
      }
    }
  }
  if (!prev.has(to)) return { from, to, path: null, hops: null };
  const steps = [];
  let cur = to;
  while (prev.get(cur)) {
    const { from: f, rel, dir } = prev.get(cur);
    steps.unshift({ from: f, rel, dir, to: cur });
    cur = f;
  }
  return { from, to, path: steps, hops: steps.length };
}

/** Store stats for the demo / README. */
export function stats(conn) {
  const labels = conn.query(
    'MATCH (n) RETURN labels(n)[0] AS label, count(n) AS c ORDER BY label',
  ).rows;
  const rels = conn.query(
    'MATCH ()-[r]->() RETURN type(r) AS type, count(r) AS c ORDER BY type',
  ).rows;
  const topPrograms = conn.query(
    'MATCH (p:Program) RETURN p.name AS program, p.max_bounty_usd AS max_bounty_usd ORDER BY p.max_bounty_usd DESC LIMIT 5',
  ).rows;
  const topClasses = conn.query(
    `MATCH (p:Program)-[:SCOPE_INCLUDES]->(v:VulnClass)
     RETURN v.name AS class, count(p) AS programs ORDER BY programs DESC, class LIMIT 5`,
  ).rows;
  return { labels, rels, topPrograms, topClasses };
}
