# HuntGraph

A knowledge graph for bug-bounty hunters, powered by Relate.

Bounties pay the **first** valid report — so before you file, it pays to know
three things: which programs are exposed to the vulnerability class you found,
whether someone already reported something like it, and how your class
connects to other classes. HuntGraph answers all three as graph queries.

## Use case

A hunter with a draft finding opens HuntGraph and:

1. **Exposure** — picks a vulnerability class (e.g. Reentrancy) and sees every
   public program in scope for it, ranked by max bounty, with the public
   incidents that exemplify the class.
2. **Duplicate radar** — pastes the draft (program + class + keywords) and
   gets a verdict: `LIKELY DUPLICATE`, `RELATED PRECEDENT`, or `NO MATCH`,
   scored by keyword overlap (Jaccard) against stored findings.
3. **Attack path** — asks how two vulnerability classes connect (e.g. oracle
   manipulation → front-running) and gets the shortest chain of
   `ENABLES` / `OFTEN_WITH` edges through classes and attack patterns.

The relationships are the point: programs, classes, incidents, patterns and
findings are nodes; scope, examples, enablers and similarity are edges. A
table could list programs; only a graph can show that oracle manipulation and
front-running both hang off the flash-loan pattern.

## How it uses Relate

- **Mode: single file.** The graph lives in one persisted Relate store,
  `data/graph.rl`. We chose single-file over in-memory (judges cannot inspect
  data that disappears when the app stops) and over a directory store (one
  file is trivial to ship, copy and verify).
- **Why this mode:** the whole dataset is small (49 nodes, 99 relationships)
  and read-mostly; a single file is the most portable artifact — it sits in
  the repo, it opens with one CLI call, and the demo page can rebuild the
  same graph from `data/seed.cypher`.
- **What the graph models:**
  - `Program {name, platform, max_bounty_usd, asset_type}` — 16 public
    bounty programs (Immunefi + Cantina).
  - `VulnClass {name, description, cwe, swc, severity}` — 13 public
    vulnerability classes (SWC Registry / CWE / OWASP).
  - `PublicIncident {name, year, approx_loss_usd}` — 11 famous public
    incidents (The DAO, Wormhole, Euler, …).
  - `Pattern {name, description}` — attack patterns (flash-loan).
  - `Finding {id, title, keywords, demo}` — 8 **synthetic demo findings**
    for the duplicate radar (clearly marked; not real reports).
  - Relationships: `SCOPE_INCLUDES`, `EXEMPLIFIED_BY`, `ENABLES`,
    `OFTEN_WITH`, `TARGETS`, `OF_CLASS`, `SIMILAR_TO`.
- **Every read is Cypher.** The CLI, the local server and the browser demo
  all run the same queries (`scripts/lib.mjs`, `app/app.js`):
  `MATCH (p:Program)-[:SCOPE_INCLUDES]->(v:VulnClass …)` for exposure,
  `MATCH (f:Finding)-[:OF_CLASS]->(v:VulnClass …)` for the radar, and a BFS
  over `ENABLES | OFTEN_WITH` edges for attack paths.
- **Three ways to run it:**
  - `relate` CLI v1.3.0 against `data/graph.rl`
    (`relate query "MATCH (n) RETURN count(n)" --database data/graph.rl`).
  - Node: `npm start` serves the web UI + a JSON API backed by the live
    store (`@relate/relate` 1.3.0, embedded, in-process).
  - Browser: the `docs/` demo runs Relate itself as WebAssembly
    (`@relate/relate-wasm` 1.3.0) and builds the graph live from
    `data/seed.cypher` — no server. If WebAssembly cannot load, the page
    falls back to `data/export.json`.

## Setup and run

Prerequisites: Node.js 18+ and the `relate` CLI
(`curl -sSfL https://relatedb.ai/install.sh | bash`).

```bash
git clone https://github.com/manes90/huntgraph.git
cd huntgraph
npm install

npm test          # rebuilds the store from seed + runs 10 assertions
npm run seed      # rebuild data/graph.rl from data/seed.cypher
npm start         # demo at http://localhost:8901/ (live Relate store)
```

CLI:

```bash
node bin/huntgraph.mjs exposure "Reentrancy"
node bin/huntgraph.mjs radar --program Morpho --class Reentrancy --keywords withdraw,reentrancy,callback,vault
node bin/huntgraph.mjs path "Price oracle manipulation" "Front-running"
node bin/huntgraph.mjs stats
```

Static demo (GitHub Pages): `node scripts/build-docs.mjs` rebuilds `docs/`
from `app/` + the current store export + the WASM vendor bundle. Enable
GitHub Pages on the `docs/` folder.

## Where the data lives

- `data/seed.cypher` — the whole dataset as readable Cypher (sources in the
  file header: Immunefi explore, Cantina program tracker, SWC Registry,
  CWE/MITRE, OWASP Smart Contract Top 10, public incident reports).
- `data/graph.rl` — the persisted single-file Relate store (rebuilt by
  `npm run seed`; committed so judges can open it directly).
- `data/export.json` — a JSON export of the same graph (fallback for the
  static page).

All seed data is public. The stored findings are synthetic demo examples —
no private findings, reports, or credentials are in this repo.

## Demo

- Live demo (GitHub Pages, WASM mode): https://manes90.github.io/huntgraph/
- Screenshots: `screenshots/` (exposure, duplicate radar, attack path, in
  live-server and WASM modes).

## AI use disclosure

This project was built with significant AI assistance (Muse, Meta's agent):
code, seed data assembly, tests, UI and documentation were drafted by the
agent and verified by running them — `npm test` (10 assertions), live CLI
queries, and headless-browser screenshots of both demo modes. The human
entrant reviewed the design and owns the submission. No AI-generated finding
or report is presented as real: all findings in the graph are labeled
synthetic demo data.

## License

MIT. Relate itself is Apache-2.0; `@relate/relate-wasm` is vendored under
`docs/vendor/relate-wasm/` under its Apache-2.0 license.
