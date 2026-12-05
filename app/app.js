// HuntGraph web UI.
// Three data modes, in order:
//   1. server — talks to the live Relate store through the local server
//      (/api/*, backed by data/graph.rl). Reached via `npm start`.
//   2. wasm   — Relate itself, compiled to WebAssembly, running in this tab:
//      the seed graph is built live from data/seed.cypher. Reached on
//      GitHub Pages (static hosting, no server).
//   3. static — queries run in the browser over data/export.json (an export
//      of the same store). Fallback if WebAssembly cannot load.
'use strict';

const $ = (id) => document.getElementById(id);
let mode = 'server';
let g = null; // full graph {nodes, edges} for the SVG panel (all modes)
let wasmDb = null;

const CYPHER = {
  exposure: (c) => `MATCH (p:Program)-[:SCOPE_INCLUDES]->(v:VulnClass {name: '${c}'})\nRETURN p.name, p.platform, p.max_bounty_usd ORDER BY p.max_bounty_usd DESC`,
  radar: (c) => `MATCH (f:Finding)-[:OF_CLASS]->(v:VulnClass {name: '${c}'})\nMATCH (f)-[:TARGETS]->(p:Program)\nRETURN f.id, f.title, p.name, f.keywords`,
  path: (a, b) => `MATCH (a)-[r:ENABLES|OFTEN_WITH]->(b)\n-- BFS over ENABLES / OFTEN_WITH edges from '${a}' to '${b}' --`,
};

async function api(path) {
  const r = await fetch(path);
  if (!r.ok) throw new Error(`${path} -> ${r.status}`);
  return r.json();
}

async function fetchFirst(paths) {
  for (const p of paths) {
    try {
      const r = await fetch(p);
      if (r.ok) return r;
    } catch { /* try next */ }
  }
  throw new Error('none of ' + paths.join(', ') + ' loaded');
}

async function loadExport() {
  return (await fetchFirst(['./data/export.json', '../data/export.json'])).json();
}

// ---- shared scoring / path logic (used by wasm + static modes) ----
function scoreRadarRows(rows, program, keywords) {
  const kw = keywords.map((k) => k.toLowerCase().trim()).filter(Boolean);
  return rows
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
}

function bfsPathEdges(triples, from, to) {
  const adj = new Map();
  const link = (x, y, rel, dir) => { if (!adj.has(x)) adj.set(x, []); adj.get(x).push({ to: y, rel, dir }); };
  for (const e of triples) { link(e.a, e.b, e.rel, '->'); link(e.b, e.a, e.rel, '<-'); }
  const prev = new Map([[from, null]]);
  const q = [from];
  while (q.length) {
    const cur = q.shift();
    if (cur === to) break;
    for (const { to: nxt, rel, dir } of adj.get(cur) ?? []) {
      if (!prev.has(nxt)) { prev.set(nxt, { from: cur, rel, dir }); q.push(nxt); }
    }
  }
  if (!prev.has(to)) return { from, to, path: null, hops: null };
  const steps = [];
  let cur = to;
  while (prev.get(cur)) { const { from: f, rel, dir } = prev.get(cur); steps.unshift({ from: f, rel, dir, to: cur }); cur = f; }
  return { from, to, path: steps, hops: steps.length };
}

// ---- WASM mode: real Relate (Cypher) in the browser ----
function wasmQuery(cypher, params) {
  const env = JSON.parse(wasmDb.execute(cypher, params ? JSON.stringify(params) : null));
  if (env.error) throw new Error(env.error);
  return env.rows;
}

async function initWasm() {
  const mod = await import('./vendor/relate-wasm/relate.js');
  await mod.default();
  wasmDb = new mod.RelateDb();
  const seed = await (await fetchFirst(['./data/seed.cypher', '../data/seed.cypher'])).text();
  const cleaned = seed.split('\n').filter((l) => !l.trimStart().startsWith('//')).join('\n');
  const stmts = cleaned.split(/;\s*\n/).map((s) => s.trim()).filter(Boolean);
  for (const s of stmts) {
    const env = JSON.parse(wasmDb.execute(s, null));
    if (env.error) throw new Error('seed failed: ' + env.error + ' @ ' + s.slice(0, 80));
  }
  // Full graph for the SVG panel.
  const nodes = wasmQuery('MATCH (n) RETURN elementId(n) AS id, labels(n) AS labels, properties(n) AS props');
  const edges = wasmQuery('MATCH (a)-[r]->(b) RETURN elementId(a) AS from, elementId(b) AS to, type(r) AS type, properties(r) AS props');
  g = { nodes, edges };
  return stmts.length;
}

function wasmExposure(className) {
  const cls = wasmQuery(
    'MATCH (v:VulnClass {name: $name}) RETURN v.name AS name, v.description AS description, v.cwe AS cwe, v.swc AS swc, v.severity AS severity',
    { name: className },
  )[0] ?? null;
  if (!cls) return { class: null, programs: [], incidents: [] };
  const programs = wasmQuery(
    `MATCH (p:Program)-[:SCOPE_INCLUDES]->(v:VulnClass {name: $name})
     RETURN p.name AS program, p.platform AS platform, p.max_bounty_usd AS max_bounty_usd, p.asset_type AS asset_type
     ORDER BY p.max_bounty_usd DESC`,
    { name: className },
  );
  const incidents = wasmQuery(
    `MATCH (v:VulnClass {name: $name})-[:EXEMPLIFIED_BY]->(i:PublicIncident)
     RETURN i.name AS incident, i.year AS year, i.approx_loss_usd AS approx_loss_usd
     ORDER BY i.year`,
    { name: className },
  );
  return { class: cls, programs, incidents };
}

function wasmRadar(program, vulnClass, keywords) {
  const rows = wasmQuery(
    `MATCH (f:Finding)-[:OF_CLASS]->(v:VulnClass {name: $class})
     MATCH (f)-[:TARGETS]->(p:Program)
     RETURN f.id AS id, f.title AS title, p.name AS program, f.keywords AS keywords, f.status AS status
     ORDER BY f.id`,
    { class: vulnClass },
  );
  return { draft: { program, vulnClass, keywords: keywords.map((k) => k.toLowerCase().trim()).filter(Boolean) }, hits: scoreRadarRows(rows, program, keywords) };
}

function wasmPath(from, to) {
  const rows = wasmQuery(
    'MATCH (a)-[r:ENABLES|OFTEN_WITH]->(b) RETURN coalesce(a.name, \'\') AS a, type(r) AS rel, coalesce(b.name, \'\') AS b',
  );
  return bfsPathEdges(rows, from, to);
}

// ---- static mode: same queries over the export JSON ----
const label = (n) => n.labels[0];
const nameOf = (n) => n.props.name;
function staticExposure(className) {
  const cls = g.nodes.find((n) => label(n) === 'VulnClass' && nameOf(n) === className);
  if (!cls) return { class: null, programs: [], incidents: [] };
  const classId = cls.id;
  const programs = g.edges
    .filter((e) => e.type === 'SCOPE_INCLUDES' && e.to === classId)
    .map((e) => g.nodes.find((n) => n.id === e.from).props)
    .map((p) => ({ program: p.name, platform: p.platform, max_bounty_usd: p.max_bounty_usd, asset_type: p.asset_type }))
    .sort((a, b) => b.max_bounty_usd - a.max_bounty_usd);
  const incidents = g.edges
    .filter((e) => e.type === 'EXEMPLIFIED_BY' && e.from === classId)
    .map((e) => g.nodes.find((n) => n.id === e.to).props)
    .map((i) => ({ incident: i.name, year: i.year, approx_loss_usd: i.approx_loss_usd }))
    .sort((a, b) => a.year - b.year);
  return { class: { name: cls.props.name, description: cls.props.description, cwe: cls.props.cwe, swc: cls.props.swc, severity: cls.props.severity }, programs, incidents };
}
function staticRadar(program, vulnClass, keywords) {
  const cls = g.nodes.find((n) => label(n) === 'VulnClass' && nameOf(n) === vulnClass);
  const rows = g.edges
    .filter((e) => e.type === 'OF_CLASS' && e.to === cls.id)
    .map((e) => g.nodes.find((n) => n.id === e.from))
    .map((f) => {
      const target = g.edges.find((e) => e.type === 'TARGETS' && e.from === f.id);
      return { id: f.props.id, title: f.props.title, program: g.nodes.find((n) => n.id === target.to).props.name, keywords: f.props.keywords, status: f.props.status };
    });
  return { draft: { program, vulnClass, keywords: keywords.map((k) => k.toLowerCase().trim()).filter(Boolean) }, hits: scoreRadarRows(rows, program, keywords) };
}
function staticPath(from, to) {
  const triples = g.edges
    .filter((e) => e.type === 'ENABLES' || e.type === 'OFTEN_WITH')
    .map((e) => ({
      a: g.nodes.find((n) => n.id === e.from).props.name,
      rel: e.type,
      b: g.nodes.find((n) => n.id === e.to).props.name,
    }));
  return bfsPathEdges(triples, from, to);
}

// ---- graph drawing (plain SVG, deterministic circular layout) ----
const COLORS = { Program: '#2563eb', VulnClass: '#dc2626', PublicIncident: '#6b7280', Pattern: '#7c3aed', Finding: '#059669' };
function drawGraph(nodes, edges) {
  const svg = $('graph');
  const W = 760, H = 420, cx = W / 2, cy = H / 2;
  const uniq = [...new Map(nodes.map((n) => [n.id, n])).values()];
  const pos = new Map();
  uniq.forEach((n, i) => {
    const a = (2 * Math.PI * i) / Math.max(uniq.length, 1) - Math.PI / 2;
    const r = uniq.length === 1 ? 0 : 150;
    pos.set(n.id, { x: cx + r * Math.cos(a), y: cy + r * Math.sin(a) });
  });
  let s = '';
  for (const e of edges) {
    const a = pos.get(e.from), b = pos.get(e.to);
    if (!a || !b) continue;
    const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
    s += `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="#9ca3af" stroke-width="1.5"/>`;
    s += `<text x="${mx}" y="${my - 4}" font-size="10" fill="#4b5563" text-anchor="middle">${e.type}</text>`;
  }
  for (const n of uniq) {
    const p = pos.get(n.id);
    const color = COLORS[n.labels[0]] || '#374151';
    s += `<g><circle cx="${p.x}" cy="${p.y}" r="26" fill="${color}" fill-opacity="0.9"/><text x="${p.x}" y="${p.y + 4}" font-size="10" fill="#fff" text-anchor="middle">${(n.props.name || n.props.id || '?').slice(0, 10)}</text><text x="${p.x}" y="${p.y + 42}" font-size="10" fill="#111827" text-anchor="middle">${(n.props.name || n.props.id || '').slice(0, 22)}</text></g>`;
  }
  svg.innerHTML = s || '<text x="380" y="210" text-anchor="middle" fill="#6b7280">No graph to show yet — run a query.</text>';
}
const nodeOf = (name) => (g ? g.nodes.find((n) => n.props.name === name) : null);
function graphFor(nodes, edges) { drawGraph(nodes, edges); }

// ---- rendering ----
const money = (n) => '$' + Number(n).toLocaleString('en-US');
function renderExposure(out) {
  const el = $('exposure-result');
  if (!out.class) { el.innerHTML = '<p class="warn">Unknown vulnerability class.</p>'; drawGraph([], []); return; }
  const c = out.class;
  let h = `<div class="card"><strong>${c.name}</strong> · ${c.severity} · ${c.cwe}${c.swc ? ' / ' + c.swc : ''}<br>${c.description}</div>`;
  h += '<table><tr><th>Program</th><th>Platform</th><th>Max bounty</th></tr>';
  for (const p of out.programs) h += `<tr><td>${p.program}</td><td>${p.platform}</td><td>${money(p.max_bounty_usd)}</td></tr>`;
  h += '</table>';
  if (out.incidents.length) {
    h += '<h3>Public incidents exemplifying this class</h3><ul>';
    for (const i of out.incidents) h += `<li>${i.incident} (${i.year}) — approx. ${money(i.approx_loss_usd)} lost</li>`;
    h += '</ul>';
  }
  el.innerHTML = h;
  if (g) {
    const cls = nodeOf(c.name);
    const pnodes = out.programs.map((p) => nodeOf(p.program)).filter(Boolean);
    const inodes = out.incidents.map((i) => nodeOf(i.incident)).filter(Boolean);
    const edges = g.edges.filter((e) => (e.type === 'SCOPE_INCLUDES' && e.to === cls.id) || (e.type === 'EXEMPLIFIED_BY' && e.from === cls.id));
    graphFor([cls, ...pnodes, ...inodes], edges);
  } else drawGraph([], []);
}
function renderRadar(out) {
  const el = $('radar-result');
  const top = out.hits[0];
  const banner = top
    ? top.verdict === 'LIKELY DUPLICATE'
      ? `<div class="banner bad">⚠ ${top.verdict} — ${top.id} shares ${top.shared.length} keywords (score ${top.score}). File only if you can prove yours is different or first.</div>`
      : `<div class="banner warn">● ${top.verdict} — closest match ${top.id} (score ${top.score}). Read it before filing.</div>`
    : '<div class="banner good">✓ NO MATCH — no stored finding shares keywords with this draft.</div>';
  let h = banner;
  if (out.hits.length) {
    h += '<table><tr><th>ID</th><th>Finding</th><th>Program</th><th>Shared keywords</th><th>Score</th><th>Verdict</th></tr>';
    for (const f of out.hits) h += `<tr><td>${f.id}</td><td>${f.title}</td><td>${f.program}</td><td>${f.shared.join(', ')}</td><td>${f.score}</td><td>${f.verdict}</td></tr>`;
    h += '</table><p class="hint">Stored findings are synthetic demo data, not real reports.</p>';
  }
  el.innerHTML = h;
  if (g) {
    const fnodes = out.hits.map((f) => g.nodes.find((n) => n.props.id === f.id)).filter(Boolean);
    const cls = nodeOf(out.draft.vulnClass);
    const edges = g.edges.filter((e) => (e.type === 'OF_CLASS' && fnodes.some((n) => n.id === e.from)) || (e.type === 'TARGETS' && fnodes.some((n) => n.id === e.from)));
    graphFor([...fnodes, cls].filter(Boolean), edges);
  } else drawGraph([], []);
}
function renderPath(out) {
  const el = $('path-result');
  if (!out.path) {
    el.innerHTML = `<p class="warn">No chain found between <strong>${out.from}</strong> and <strong>${out.to}</strong> via ENABLES / OFTEN_WITH edges.</p>`;
    drawGraph([], []);
    return;
  }
  let h = `<p>Shortest chain: <strong>${out.hops} hop${out.hops > 1 ? 's' : ''}</strong></p><div class="chain">`;
  out.path.forEach((s, i) => {
    h += `${i === 0 ? `<span class="node">${s.from}</span>` : ''}<span class="edge">—[${s.rel} ${s.dir}]→</span><span class="node">${s.to}</span>`;
  });
  h += '</div>';
  el.innerHTML = h;
  if (g) {
    const names = [out.from, ...out.path.map((s) => s.to)];
    const nodes = names.map((n) => nodeOf(n)).filter(Boolean);
    const edges = g.edges.filter((e) => {
      const a = g.nodes.find((n) => n.id === e.from)?.props.name;
      const b = g.nodes.find((n) => n.id === e.to)?.props.name;
      return (e.type === 'ENABLES' || e.type === 'OFTEN_WITH') && names.includes(a) && names.includes(b);
    });
    graphFor(nodes, edges);
  } else drawGraph([], []);
}

// ---- query dispatch by mode ----
function runExposure(className) {
  if (mode === 'server') return api('/api/exposure?class=' + encodeURIComponent(className));
  if (mode === 'wasm') return Promise.resolve(wasmExposure(className));
  return Promise.resolve(staticExposure(className));
}
function runRadar(program, vulnClass, keywords) {
  if (mode === 'server') {
    const q = `program=${encodeURIComponent(program)}&class=${encodeURIComponent(vulnClass)}&keywords=${encodeURIComponent(keywords.join(','))}`;
    return api('/api/radar?' + q);
  }
  if (mode === 'wasm') return Promise.resolve(wasmRadar(program, vulnClass, keywords));
  return Promise.resolve(staticRadar(program, vulnClass, keywords));
}
function runPath(from, to) {
  if (mode === 'server') return api(`/api/path?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
  if (mode === 'wasm') return Promise.resolve(wasmPath(from, to));
  return Promise.resolve(staticPath(from, to));
}

// ---- init ----
async function init() {
  document.querySelectorAll('.tabs button').forEach((b) => b.addEventListener('click', () => {
    document.querySelectorAll('.tabs button').forEach((x) => x.classList.toggle('active', x === b));
    document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.id === 'tab-' + b.dataset.tab));
  }));

  let classes = [], programs = [];
  try {
    const st = await api('/api/stats');
    mode = 'server';
    $('mode').textContent = 'Live mode: queries run against the Relate store (data/graph.rl) via the local server.';
    const labels = Object.fromEntries(st.labels.map((r) => [r.label, r.c]));
    $('stats').innerHTML = `<strong>${labels.Program || 0}</strong> programs · <strong>${labels.VulnClass || 0}</strong> vuln classes · <strong>${labels.PublicIncident || 0}</strong> public incidents · <strong>${labels.Finding || 0}</strong> demo findings · <strong>${labels.Pattern || 0}</strong> attack pattern`;
    classes = (await api('/api/classes')).map((r) => r.name);
    programs = (await api('/api/programs')).map((r) => r.name);
    g = await api('/api/export'); // full graph for the SVG panel
  } catch {
    try {
      const n = await initWasm();
      mode = 'wasm';
      $('mode').textContent = `WASM mode: Relate runs in your browser (WebAssembly) — the seed graph (${n} Cypher statements) was built live from data/seed.cypher. No server, no signup.`;
      const count = (l) => g.nodes.filter((n) => n.labels[0] === l).length;
      $('stats').innerHTML = `<strong>${count('Program')}</strong> programs · <strong>${count('VulnClass')}</strong> vuln classes · <strong>${count('PublicIncident')}</strong> public incidents · <strong>${count('Finding')}</strong> demo findings · <strong>${count('Pattern')}</strong> attack pattern`;
      classes = g.nodes.filter((n) => n.labels[0] === 'VulnClass').map((n) => n.props.name).sort();
      programs = g.nodes.filter((n) => n.labels[0] === 'Program').map((n) => n.props.name).sort();
    } catch (e) {
      mode = 'static';
      g = await loadExport();
      $('mode').textContent = 'Static mode: no server and WebAssembly could not load (' + e.message + ') — queries run in your browser over data/export.json (an export of the same Relate store). Run `npm start` for the live store.';
      const count = (l) => g.nodes.filter((n) => n.labels[0] === l).length;
      $('stats').innerHTML = `<strong>${count('Program')}</strong> programs · <strong>${count('VulnClass')}</strong> vuln classes · <strong>${count('PublicIncident')}</strong> public incidents · <strong>${count('Finding')}</strong> demo findings · <strong>${count('Pattern')}</strong> attack pattern`;
      classes = g.nodes.filter((n) => n.labels[0] === 'VulnClass').map((n) => n.props.name).sort();
      programs = g.nodes.filter((n) => n.labels[0] === 'Program').map((n) => n.props.name).sort();
    }
  }

  const fill = (el, items, first) => { el.innerHTML = items.map((v) => `<option${v === first ? ' selected' : ''}>${v}</option>`).join(''); };
  fill($('exposure-class'), classes, 'Reentrancy');
  fill($('radar-class'), classes, 'Reentrancy');
  fill($('radar-program'), programs, 'Morpho');
  fill($('path-from'), classes, 'Price oracle manipulation');
  fill($('path-to'), classes, 'Front-running');

  $('exposure-run').addEventListener('click', async () => {
    const c = $('exposure-class').value;
    $('exposure-cypher').textContent = CYPHER.exposure(c);
    renderExposure(await runExposure(c));
  });
  $('radar-run').addEventListener('click', async () => {
    const program = $('radar-program').value, vulnClass = $('radar-class').value;
    const keywords = $('radar-keywords').value.split(',').map((k) => k.trim()).filter(Boolean);
    $('radar-cypher').textContent = CYPHER.radar(vulnClass);
    renderRadar(await runRadar(program, vulnClass, keywords));
  });
  $('path-run').addEventListener('click', async () => {
    const from = $('path-from').value, to = $('path-to').value;
    $('path-cypher').textContent = CYPHER.path(from, to);
    renderPath(await runPath(from, to));
  });

  // Run the exposure demo query on load so the page is never empty.
  $('exposure-run').click();
}
init().catch((e) => { $('stats').textContent = 'Failed to load: ' + e.message; });
