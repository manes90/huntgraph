#!/usr/bin/env node
// HuntGraph CLI — bug-bounty knowledge graph on Relate (single-file store).
//   huntgraph seed                                  rebuild data/graph.rl
//   huntgraph exposure "<VulnClass>"                programs exposed to a class
//   huntgraph radar --program X --class Y --keywords a,b,c
//   huntgraph path "<FromClass>" "<ToClass>"        attack-path chain
//   huntgraph stats                                 store overview
//   huntgraph serve [--port 8901]                   web UI + JSON API
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { createServer } from 'node:http';
import { readFileSync, existsSync } from 'node:fs';
import { openDb, exposure, radar, attackPath, stats, ROOT } from '../scripts/lib.mjs';

const [cmd, ...rest] = process.argv.slice(2);
const KNOWN = ['seed', 'exposure', 'radar', 'path', 'stats', 'serve'];
if (!KNOWN.includes(cmd)) {
  console.error('usage: huntgraph <seed|exposure|radar|path|stats|serve>');
  process.exit(2);
}
const flag = (name) => {
  const i = rest.findIndex((a) => a === name);
  return i >= 0 ? rest[i + 1] : undefined;
};

function needStore() {
  if (!existsSync(join(ROOT, 'data', 'graph.rl'))) {
    console.error('No store yet. Run: huntgraph seed');
    process.exit(1);
  }
}

if (cmd === 'seed') {
  const r = spawnSync(process.execPath, [join(ROOT, 'scripts', 'seed.mjs'), '--fresh'], { stdio: 'inherit' });
  process.exit(r.status ?? 0);
}

if (cmd === 'exposure') {
  const name = rest[0];
  if (!name) { console.error('usage: huntgraph exposure "<VulnClass>"'); process.exit(2); }
  needStore();
  const { db, conn } = openDb();
  const out = exposure(conn, name);
  if (!out.class) { console.log(JSON.stringify({ error: `unknown vuln class: ${name}` })); process.exit(1); }
  console.log(JSON.stringify(out, null, 2));
  process.exit(0);
}

if (cmd === 'radar') {
  const program = flag('--program'), vulnClass = flag('--class'), kw = flag('--keywords');
  if (!program || !vulnClass || !kw) {
    console.error('usage: huntgraph radar --program X --class Y --keywords a,b,c');
    process.exit(2);
  }
  needStore();
  const { db, conn } = openDb();
  const out = radar(conn, { program, vulnClass, keywords: kw.split(',') });
  console.log(JSON.stringify(out, null, 2));
  process.exit(0);
}

if (cmd === 'path') {
  const [from, to] = rest;
  if (!from || !to) { console.error('usage: huntgraph path "<From>" "<To>"'); process.exit(2); }
  needStore();
  const { db, conn } = openDb();
  console.log(JSON.stringify(attackPath(conn, from, to), null, 2));
  process.exit(0);
}

if (cmd === 'stats') {
  needStore();
  const { db, conn } = openDb();
  console.log(JSON.stringify(stats(conn), null, 2));
  process.exit(0);
}

if (cmd === 'serve') {
  needStore();
  const port = Number(flag('--port') || 8901);
  const { db, conn } = openDb();
  const uiDir = join(ROOT, 'app');
  const server = createServer((req, res) => {
    const url = new URL(req.url, `http://localhost:${port}`);
    res.setHeader('Access-Control-Allow-Origin', '*');
    const send = (code, obj, type = 'application/json') => {
      res.writeHead(code, { 'Content-Type': type });
      res.end(typeof obj === 'string' ? obj : JSON.stringify(obj));
    };
    try {
      if (url.pathname === '/api/stats') return send(200, stats(conn));
      if (url.pathname === '/api/exposure') {
        const name = url.searchParams.get('class') || '';
        const out = exposure(conn, name);
        return out.class ? send(200, out) : send(404, { error: `unknown vuln class: ${name}` });
      }
      if (url.pathname === '/api/radar') {
        return send(200, radar(conn, {
          program: url.searchParams.get('program') || '',
          vulnClass: url.searchParams.get('class') || '',
          keywords: (url.searchParams.get('keywords') || '').split(',').filter(Boolean),
        }));
      }
      if (url.pathname === '/api/path') {
        return send(200, attackPath(conn, url.searchParams.get('from') || '', url.searchParams.get('to') || ''));
      }
      if (url.pathname === '/api/classes') {
        return send(200, conn.query('MATCH (v:VulnClass) RETURN v.name AS name ORDER BY v.name').rows);
      }
      if (url.pathname === '/api/programs') {
        return send(200, conn.query('MATCH (p:Program) RETURN p.name AS name, p.platform AS platform, p.max_bounty_usd AS max_bounty_usd ORDER BY p.max_bounty_usd DESC').rows);
      }
      if (url.pathname === '/api/export') {
        // Full graph (nodes + edges) for the SVG panel — same shape as data/export.json.
        const nodes = conn.query('MATCH (n) RETURN elementId(n) AS id, labels(n) AS labels, properties(n) AS props').rows;
        const edges = conn.query('MATCH (a)-[r]->(b) RETURN elementId(a) AS from, elementId(b) AS to, type(r) AS type, properties(r) AS props').rows;
        return send(200, { nodes, edges });
      }
      // Static UI (app/); default to index.html.
      let file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
      if (file.includes('..')) return send(400, 'bad path', 'text/plain');
      const path = join(uiDir, file);
      if (!existsSync(path)) return send(404, 'not found', 'text/plain');
      const type = file.endsWith('.html') ? 'text/html' : file.endsWith('.js') ? 'text/javascript' : file.endsWith('.css') ? 'text/css' : 'application/octet-stream';
      return send(200, readFileSync(path, 'utf8'), type);
    } catch (e) {
      return send(500, { error: e.message });
    }
  });
  server.listen(port, () => console.log(`HuntGraph demo at http://localhost:${port}/  (store: data/graph.rl, read-only)`));
  process.on('SIGINT', () => { server.close(); process.exit(0); });
}
// serve keeps the process alive via the listening server; all other
// commands exit explicitly above.
