# HuntGraph — BUILD NOTES

Project: Relate by Neo4j Hackathon (Devpost), theme "Context, Connected".
Started: 26 Nov 2026 (inside the contest period 11 Nov–11 Dec 2026).
Workdir: `~/workspace/hackathons/relate-neo4j-2026/`

## What it is

HuntGraph — a knowledge graph for bug-bounty hunters on Relate. Three
features, all real Cypher over one persisted single-file store
(`data/graph.rl`, 49 nodes, 99 relationships):

1. **Exposure** — programs in scope for a vuln class, ranked by max bounty.
2. **Duplicate radar** — a draft finding checked against stored findings
   (Jaccard keyword overlap; verdicts LIKELY DUPLICATE / RELATED PRECEDENT /
   NO MATCH). The creative differentiator: bounties pay the first valid
   report, so checking before filing is the highest-value step.
3. **Attack path** — shortest chain between two vuln classes over
   `ENABLES` / `OFTEN_WITH` edges (e.g. oracle manipulation → flash-loan →
   front-running).

## Design decisions

- **Single-file store (`data/graph.rl`)**, not in-memory (judges can't
  inspect vanished data) and not a directory store (one file ships easiest).
  Opened read-only by the CLI/server; rebuilt by `npm run seed`.
- **Node.js + `@relate/relate` 1.3.0** for the CLI/server (embedded,
  in-process, synchronous `conn.query` with `$params`). No extra deps.
- **Static demo = real Relate via WASM** (`@relate/relate-wasm` 1.3.0,
  vendored in `docs/vendor/`). The page builds the graph live from
  `data/seed.cypher` (148 statements) in the visitor's browser — no server.
  Fallback to `data/export.json` if WASM can't load. This was verified in
  headless Chromium: the static page reports "WASM mode" and returns
  identical results to the live server.
- **Seed data is public only**: 16 programs (Immunefi explore, fetched
  26 Nov 2026; Cantina via the smartcontractshacking.com tracker, checked
  26 Nov 2026 — direct Cantina page fetch returns no program table), 13
  vuln classes (SWC Registry / CWE / OWASP; SWC-116 corrected to timestamp
  dependence, oracle manipulation has no SWC ID), 11 famous public incidents.
  The 8 stored findings are **synthetic demo data**, clearly labeled.
  NO private findings, PoCs, drafts, credentials or anything from
  `~/workspace/bugbounty/` are in this repo.
- **No-duplication check vs relate-ideas**: read the repo (26 Nov 2026).
  Nearest neighbors are Attack-Path Simulator (MITRE ATT&CK + asset
  inventory, purple-team drills) and Dependency Radar (SBOM↔CVE). HuntGraph
  is different: public bounty programs × vuln classes × public incidents,
  with a pre-filing duplicate radar. No overlap.
- **No video**: video generation is unavailable for this account, so the
  demo is a working link (GitHub Pages, WASM mode) + screenshots, which the
  rules explicitly allow ("a video … or a link to a working demo").

## Verified (all run, not claimed)

- `npm test` — **10/10 pass** (rebuilds store from seed, then asserts:
  49 nodes / 99 rels, exposure top = Uniswap $15.5M, radar flags F-DEMO-01
  LIKELY DUPLICATE score 80, RELATED PRECEDENT for other-program matches,
  empty result for unrelated keywords, 2-hop oracle→front-running path via
  flash-loan, 1-hop access-control→delegatecall, null path for unconnected
  classes, unknown class handled).
- CLI: `exposure`, `radar`, `path`, `stats` all return correct JSON
  (checked against the store by hand).
- `huntgraph serve` on :8901 — all 6 API endpoints return 200
  (`/api/stats|exposure|radar|path|classes|programs|export`) + static files.
- Headless Chromium (Playwright) screenshots, 6 files in `screenshots/`:
  live-server mode and static/WASM mode, exposure + radar + path tabs.
  Both modes return identical results; WASM mode label confirmed on-page.
  One expected console 404 in static mode: the `/api/stats` probe (the
  app tries the server API first, then falls back) — harmless.
- Bugs found and fixed during the build: `relate query` is the CLI
  subcommand (not bare `relate --database`); no `Database.close()` in the
  Node API (only `checkpoint()`); a second open of the same store in one
  process fails (verify counts on the same connection); `serve` had a
  stray `process.exit(0)` + fall-through to usage (fixed with command
  validation up front); tab buttons had white-on-white text (missing
  `color`); the SVG panel was empty in live mode (added `/api/export`).
- Relate CLI v1.3.0 verified; `@relate/relate` + `@relate/relate-wasm`
  1.3.0 installed from npm; `relate-db` 1.3.0 exists on PyPI (not used —
  the build is Node-only).

## Not yet done — parent's job (browser-only, do NOT do here)

1. **GitHub repo** (public, under manes90): create repo (suggested name
   `huntgraph`), push this workdir, add topics **`relate`** (required)
   and **`relate-neo4j-hackathon`** (recommended). Do NOT include
   `node_modules/` (`.gitignore` covers it). The `docs/` folder is the
   GitHub Pages demo — enable Pages on `docs/` after pushing.
2. **Devpost submit** (https://relate.devpost.com/): register + submit
   before **12 Dec 2026 09:00 WIB** — title, description, repo link, setup
   instructions, demo link (Pages URL) + the 3+ screenshots from
   `screenshots/`. README already discloses AI use. Judging 12–16 Dec,
   winners 17 Dec.
3. **Demo link in README**: the README has a placeholder
   `<owner>.github.io/<repo>/` — fill in the real Pages URL after step 1.

## Open risks / honest caveats

- Only 3 prizes, judged subjectively by a Neo4j panel; entry count is
  unknown, so win probability cannot be estimated.
- The Pages demo loads a ~7 MB WASM binary on first visit — fine on
  broadband, slow on weak mobile data; the export.json fallback covers
  no-WASM browsers.
- Seed scope edges (`SCOPE_INCLUDES`) are plausible-by-asset-type, not
  per-program verified scope — the README does not claim otherwise, and
  the seed file header says so. Max-bounty figures were verified
  26 Nov 2026 and will drift over time.
- The duplicate radar is keyword-overlap only (Jaccard), not semantic
  similarity — stated in the UI and README, not oversold.

## Independent confirmation (research subagent, 26 Nov 2026)

- **relate-ideas full scan** (~196 ideas, 17 sections): the word "bounty"
  appears **zero times** in the whole vault. Closest neighbours confirmed:
  Attack-Path Simulator, Dependency Radar, gallery item "Cyber Security
  Threat Detection" (a dataset, not an app), GEDCOM dedup (genealogy, not
  bounty reports). Verdict: **no duplicate**. Caution adopted: pitch
  HuntGraph as hunter-side bounty triage, not generic threat detection
  (README already does this).
- **WASM API check** (docs + package 1.3.0): browser build **cannot open
  a `.rl` file** — durable browser storage is OPFS only, and only inside a
  dedicated worker. So the Pages demo builds the graph from `data/seed.cypher`
  at load, exactly as implemented. In-memory `new RelateDb()` on the page
  thread is explicitly supported (package README) and is what the demo uses
  — verified working in headless Chromium. No transactions in WASM (every
  statement auto-commits); `execute()` errors arrive in `envelope.error`,
  never as throws — the demo checks that. `executeScript()` exists as an
  alternative to per-statement replay; the demo replays statements one by
  one (148), which is equivalent and gives a precise failure location.
  Server must send `application/wasm` for the `.wasm` file (GitHub Pages
  does; local test server did).

## File map

```
README.md  LICENSE  .gitignore  package.json
bin/huntgraph.mjs            # CLI: seed | exposure | radar | path | stats | serve
scripts/lib.mjs              # query library (Cypher + radar scoring + BFS)
scripts/seed.mjs             # seed.cypher -> data/graph.rl
scripts/test.mjs             # npm test (10 assertions)
scripts/export.mjs           # store -> data/export.json
scripts/build-docs.mjs       # app/ + export + seed + WASM vendor -> docs/
scripts/screenshot.py        # Playwright screenshots, both demo modes
data/seed.cypher             # 148 statements, public data only
data/graph.rl                # persisted single-file store (committed)
data/export.json             # JSON export of the store
app/index.html  app/app.js  app/style.css   # web UI (3 modes)
docs/                        # GitHub Pages build (generated, do not edit by hand)
screenshots/                  # 6 PNGs (live + WASM modes x 3 tabs)
```
