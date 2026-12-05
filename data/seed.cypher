// HuntGraph seed data — PUBLIC data only.
// Sources: Immunefi explore (fetched 26 Nov 2026), Cantina program tracker
// (smartcontractshacking.com, checked 26 Nov 2026), SWC Registry, CWE/MITRE,
// OWASP Smart Contract Top 10, and famous public incidents. No private
// findings, no non-public data. Demo findings are SYNTHETIC examples.
// Each statement ends with ";" on its own line; the loader splits on that.

// ── Programs (16) ──────────────────────────────────────────────────────────
CREATE (:Program {name: 'Ethena', platform: 'Immunefi', max_bounty_usd: 3000000, asset_type: 'Smart contract', platform_url: 'https://immunefi.com/explore'});
CREATE (:Program {name: 'Lombard Finance', platform: 'Immunefi', max_bounty_usd: 500000, asset_type: 'Smart contract', platform_url: 'https://immunefi.com/explore'});
CREATE (:Program {name: 'DeXe Protocol', platform: 'Immunefi', max_bounty_usd: 500000, asset_type: 'Smart contract', platform_url: 'https://immunefi.com/explore'});
CREATE (:Program {name: 'SSV Network', platform: 'Immunefi', max_bounty_usd: 250000, asset_type: 'Smart contract', platform_url: 'https://immunefi.com/explore'});
CREATE (:Program {name: 'ENS', platform: 'Immunefi', max_bounty_usd: 250000, asset_type: 'Smart contract', platform_url: 'https://immunefi.com/explore'});
CREATE (:Program {name: 'StackingDAO', platform: 'Immunefi', max_bounty_usd: 100000, asset_type: 'Smart contract', platform_url: 'https://immunefi.com/explore'});
CREATE (:Program {name: 'Cosmos', platform: 'Immunefi', max_bounty_usd: 50000, asset_type: 'Smart contract', platform_url: 'https://immunefi.com/explore'});
CREATE (:Program {name: 'Hedera', platform: 'Immunefi', max_bounty_usd: 30000, asset_type: 'Smart contract', platform_url: 'https://immunefi.com/explore'});
CREATE (:Program {name: 'Sky', platform: 'Immunefi', max_bounty_usd: 10000000, asset_type: 'Smart contract', platform_url: 'https://immunefi.com/explore'});
CREATE (:Program {name: 'GMX', platform: 'Immunefi', max_bounty_usd: 5000000, asset_type: 'Smart contract', platform_url: 'https://immunefi.com/explore'});
CREATE (:Program {name: 'Spark', platform: 'Immunefi', max_bounty_usd: 5000000, asset_type: 'Smart contract', platform_url: 'https://immunefi.com/explore'});
CREATE (:Program {name: 'Lido', platform: 'Immunefi', max_bounty_usd: 2000000, asset_type: 'Smart contract', platform_url: 'https://immunefi.com/explore'});
CREATE (:Program {name: 'Uniswap', platform: 'Cantina', max_bounty_usd: 15500000, asset_type: 'Smart contract', platform_url: 'https://cantina.xyz/bounties'});
CREATE (:Program {name: 'Reserve Protocol', platform: 'Cantina', max_bounty_usd: 10000000, asset_type: 'Smart contract', platform_url: 'https://cantina.xyz/bounties'});
CREATE (:Program {name: 'Polymarket', platform: 'Cantina', max_bounty_usd: 5000000, asset_type: 'Smart contract', platform_url: 'https://cantina.xyz/bounties'});
CREATE (:Program {name: 'Morpho', platform: 'Cantina', max_bounty_usd: 2500000, asset_type: 'Smart contract', platform_url: 'https://cantina.xyz/bounties'});

// ── Vulnerability classes (13) ────────────────────────────────────────────
CREATE (:VulnClass {name: 'Reentrancy', description: 'External call hands control to the callee before caller state is updated, so the callee re-enters and drains funds', cwe: 'CWE-841', swc: 'SWC-107', severity: 'Critical'});
CREATE (:VulnClass {name: 'Price oracle manipulation', description: 'A price the contract trusts, for example a spot AMM price, is moved within one transaction and then used for valuation or liquidation', cwe: 'CWE-345', swc: '', severity: 'Critical'});
CREATE (:VulnClass {name: 'Access control', description: 'Privileged functions such as withdraw, mint, upgrade or pause lack a caller check, so anyone can call them', cwe: 'CWE-862', swc: 'SWC-105', severity: 'Critical'});
CREATE (:VulnClass {name: 'Unchecked external call', description: 'Return value of a low-level call, send or token transfer is ignored, so failures pass silently', cwe: 'CWE-252', swc: 'SWC-104', severity: 'High'});
CREATE (:VulnClass {name: 'Integer overflow / underflow', description: 'Arithmetic wraps past type bounds, creating huge balances or bypassing checks', cwe: 'CWE-191', swc: 'SWC-101', severity: 'High'});
CREATE (:VulnClass {name: 'Signature replay', description: 'A signed message such as permit, meta-transaction or vote has no nonce or domain separation, so it can be replayed', cwe: 'CWE-347', swc: 'SWC-121', severity: 'High'});
CREATE (:VulnClass {name: 'Improper signature verification', description: 'Signatures are not checked, or an ecrecover result is unchecked, letting anyone forge authorization', cwe: 'CWE-345', swc: 'SWC-122', severity: 'Critical'});
CREATE (:VulnClass {name: 'Front-running', description: 'An attacker sees a pending transaction and inserts their own first, for example sandwiching a DEX swap', cwe: 'CWE-362', swc: 'SWC-114', severity: 'High'});
CREATE (:VulnClass {name: 'Logic error', description: 'The code does exactly what it says, and what it says is wrong: bad formula, wrong branch, missing check', cwe: 'CWE-682', swc: '', severity: 'High'});
CREATE (:VulnClass {name: 'Delegatecall to untrusted callee', description: 'Delegatecall runs another contract code in the caller storage and balance context', cwe: 'CWE-829', swc: 'SWC-112', severity: 'Critical'});
CREATE (:VulnClass {name: 'Authorization via tx.origin', description: 'Auth compares tx.origin, which any intermediary contract can carry along, so it is phishable', cwe: 'CWE-477', swc: 'SWC-115', severity: 'High'});
CREATE (:VulnClass {name: 'Weak randomness', description: 'Randomness or timing derived from block timestamp or blockhash, which validators can influence', cwe: 'CWE-330', swc: 'SWC-120', severity: 'High'});
CREATE (:VulnClass {name: 'Denial of service', description: 'Loops over user-growable data or external calls that can fail eventually exceed the block gas limit and brick the function', cwe: 'CWE-400', swc: 'SWC-128', severity: 'Medium'});

// ── Attack pattern (1) ────────────────────────────────────────────────────
CREATE (:Pattern {name: 'Flash-loan attack', description: 'Uncollateralised capital borrowed and repaid in one transaction breaks any assumption that size implies commitment', kind: 'attack pattern'});

// ── Public incidents (11) ─────────────────────────────────────────────────
CREATE (:PublicIncident {name: 'The DAO', year: 2016, approx_loss_usd: 60000000, description: 'Reentrancy drained the DAO fund'});
CREATE (:PublicIncident {name: 'Curve Vyper pools', year: 2023, approx_loss_usd: 70000000, description: 'Reentrancy in Vyper compiler affected pools'});
CREATE (:PublicIncident {name: 'bZx', year: 2020, approx_loss_usd: 1000000, description: 'Flash-loan oracle manipulation, twice in one week'});
CREATE (:PublicIncident {name: 'Mango Markets', year: 2022, approx_loss_usd: 114000000, description: 'Oracle price manipulation to borrow against inflated collateral'});
CREATE (:PublicIncident {name: 'Parity multi-sig freeze', year: 2017, approx_loss_usd: 150000000, description: 'Delegatecall library takeover froze wallets'});
CREATE (:PublicIncident {name: 'Nomad bridge', year: 2022, approx_loss_usd: 190000000, description: 'Missing authorization check let anyone mint and withdraw'});
CREATE (:PublicIncident {name: 'BEC Token', year: 2018, approx_loss_usd: 0, description: 'Integer overflow allowed an unbounded token mint'});
CREATE (:PublicIncident {name: 'Euler Finance', year: 2023, approx_loss_usd: 197000000, description: 'Flash-loan plus logic flaw drained the lending protocol'});
CREATE (:PublicIncident {name: 'Wormhole bridge', year: 2022, approx_loss_usd: 326000000, description: 'Forged guardian signature minted wrapped ETH'});
CREATE (:PublicIncident {name: 'Compound', year: 2021, approx_loss_usd: 80000000, description: 'Logic error over-distributed COMP rewards'});
CREATE (:PublicIncident {name: 'Cream Finance', year: 2021, approx_loss_usd: 130000000, description: 'Flash-loan attack on the lending markets'});

// ── Scope: which programs are exposed to which classes ────────────────────
// (plausible scope by asset type: DEX/AMM -> oracle + front-running,
// lending -> oracle + reentrancy, bridges/registries -> access control)
MATCH (p:Program {name: 'Ethena'}), (v:VulnClass {name: 'Price oracle manipulation'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Ethena'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Ethena'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Ethena'}), (v:VulnClass {name: 'Signature replay'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Lombard Finance'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Lombard Finance'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Lombard Finance'}), (v:VulnClass {name: 'Signature replay'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Lombard Finance'}), (v:VulnClass {name: 'Reentrancy'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'DeXe Protocol'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'DeXe Protocol'}), (v:VulnClass {name: 'Reentrancy'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'DeXe Protocol'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'SSV Network'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'SSV Network'}), (v:VulnClass {name: 'Signature replay'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'SSV Network'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'SSV Network'}), (v:VulnClass {name: 'Denial of service'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'ENS'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'ENS'}), (v:VulnClass {name: 'Signature replay'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'ENS'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'StackingDAO'}), (v:VulnClass {name: 'Reentrancy'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'StackingDAO'}), (v:VulnClass {name: 'Price oracle manipulation'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'StackingDAO'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'StackingDAO'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Cosmos'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Cosmos'}), (v:VulnClass {name: 'Denial of service'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Cosmos'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Cosmos'}), (v:VulnClass {name: 'Weak randomness'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Hedera'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Hedera'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Hedera'}), (v:VulnClass {name: 'Denial of service'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Sky'}), (v:VulnClass {name: 'Price oracle manipulation'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Sky'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Sky'}), (v:VulnClass {name: 'Reentrancy'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Sky'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Sky'}), (v:VulnClass {name: 'Signature replay'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'GMX'}), (v:VulnClass {name: 'Price oracle manipulation'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'GMX'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'GMX'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'GMX'}), (v:VulnClass {name: 'Front-running'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Spark'}), (v:VulnClass {name: 'Price oracle manipulation'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Spark'}), (v:VulnClass {name: 'Reentrancy'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Spark'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Spark'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Lido'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Lido'}), (v:VulnClass {name: 'Signature replay'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Lido'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Lido'}), (v:VulnClass {name: 'Reentrancy'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Uniswap'}), (v:VulnClass {name: 'Price oracle manipulation'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Uniswap'}), (v:VulnClass {name: 'Front-running'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Uniswap'}), (v:VulnClass {name: 'Reentrancy'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Uniswap'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Reserve Protocol'}), (v:VulnClass {name: 'Price oracle manipulation'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Reserve Protocol'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Reserve Protocol'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Polymarket'}), (v:VulnClass {name: 'Price oracle manipulation'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Polymarket'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Polymarket'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Polymarket'}), (v:VulnClass {name: 'Front-running'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Morpho'}), (v:VulnClass {name: 'Reentrancy'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Morpho'}), (v:VulnClass {name: 'Price oracle manipulation'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Morpho'}), (v:VulnClass {name: 'Access control'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);
MATCH (p:Program {name: 'Morpho'}), (v:VulnClass {name: 'Logic error'}) CREATE (p)-[:SCOPE_INCLUDES]->(v);

// ── Class -> public incident examples ─────────────────────────────────────
MATCH (v:VulnClass {name: 'Reentrancy'}), (i:PublicIncident {name: 'The DAO'}) CREATE (v)-[:EXEMPLIFIED_BY]->(i);
MATCH (v:VulnClass {name: 'Reentrancy'}), (i:PublicIncident {name: 'Curve Vyper pools'}) CREATE (v)-[:EXEMPLIFIED_BY]->(i);
MATCH (v:VulnClass {name: 'Price oracle manipulation'}), (i:PublicIncident {name: 'bZx'}) CREATE (v)-[:EXEMPLIFIED_BY]->(i);
MATCH (v:VulnClass {name: 'Price oracle manipulation'}), (i:PublicIncident {name: 'Mango Markets'}) CREATE (v)-[:EXEMPLIFIED_BY]->(i);
MATCH (v:VulnClass {name: 'Access control'}), (i:PublicIncident {name: 'Parity multi-sig freeze'}) CREATE (v)-[:EXEMPLIFIED_BY]->(i);
MATCH (v:VulnClass {name: 'Access control'}), (i:PublicIncident {name: 'Nomad bridge'}) CREATE (v)-[:EXEMPLIFIED_BY]->(i);
MATCH (v:VulnClass {name: 'Integer overflow / underflow'}), (i:PublicIncident {name: 'BEC Token'}) CREATE (v)-[:EXEMPLIFIED_BY]->(i);
MATCH (v:VulnClass {name: 'Logic error'}), (i:PublicIncident {name: 'Euler Finance'}) CREATE (v)-[:EXEMPLIFIED_BY]->(i);
MATCH (v:VulnClass {name: 'Logic error'}), (i:PublicIncident {name: 'Compound'}) CREATE (v)-[:EXEMPLIFIED_BY]->(i);
MATCH (v:VulnClass {name: 'Improper signature verification'}), (i:PublicIncident {name: 'Wormhole bridge'}) CREATE (v)-[:EXEMPLIFIED_BY]->(i);

// ── Pattern links ─────────────────────────────────────────────────────────
MATCH (p:Pattern {name: 'Flash-loan attack'}), (v:VulnClass {name: 'Price oracle manipulation'}) CREATE (p)-[:ENABLES]->(v);
MATCH (p:Pattern {name: 'Flash-loan attack'}), (v:VulnClass {name: 'Integer overflow / underflow'}) CREATE (p)-[:ENABLES]->(v);
MATCH (p:Pattern {name: 'Flash-loan attack'}), (v:VulnClass {name: 'Front-running'}) CREATE (p)-[:ENABLES]->(v);
MATCH (p:Pattern {name: 'Flash-loan attack'}), (i:PublicIncident {name: 'Euler Finance'}) CREATE (p)-[:EXEMPLIFIED_BY]->(i);
MATCH (p:Pattern {name: 'Flash-loan attack'}), (i:PublicIncident {name: 'Cream Finance'}) CREATE (p)-[:EXEMPLIFIED_BY]->(i);
MATCH (p:Pattern {name: 'Flash-loan attack'}), (i:PublicIncident {name: 'bZx'}) CREATE (p)-[:EXEMPLIFIED_BY]->(i);

// ── Classes that often appear together ────────────────────────────────────
MATCH (a:VulnClass {name: 'Reentrancy'}), (b:VulnClass {name: 'Unchecked external call'}) CREATE (a)-[:OFTEN_WITH]->(b);
MATCH (a:VulnClass {name: 'Access control'}), (b:VulnClass {name: 'Delegatecall to untrusted callee'}) CREATE (a)-[:OFTEN_WITH]->(b);
MATCH (a:VulnClass {name: 'Signature replay'}), (b:VulnClass {name: 'Improper signature verification'}) CREATE (a)-[:OFTEN_WITH]->(b);
MATCH (a:VulnClass {name: 'Logic error'}), (b:VulnClass {name: 'Integer overflow / underflow'}) CREATE (a)-[:OFTEN_WITH]->(b);
MATCH (a:VulnClass {name: 'Price oracle manipulation'}), (b:VulnClass {name: 'Logic error'}) CREATE (a)-[:OFTEN_WITH]->(b);

// ── Synthetic DEMO findings (for the duplicate radar — NOT real reports) ──
CREATE (:Finding {id: 'F-DEMO-01', title: 'Reentrancy in vault withdraw allows a second withdrawal before balance update', status: 'demo', demo: true, note: 'Synthetic demo finding, not a real report', keywords: ['withdraw', 'reentrancy', 'callback', 'vault', 'balance']});
CREATE (:Finding {id: 'F-DEMO-02', title: 'Reentrancy in vault withdraw via callback during token transfer', status: 'demo', demo: true, note: 'Synthetic demo finding, not a real report', keywords: ['withdraw', 'reentrancy', 'callback', 'borrow', 'token']});
CREATE (:Finding {id: 'F-DEMO-03', title: 'Spot AMM price used for liquidation lets an attacker move the price first', status: 'demo', demo: true, note: 'Synthetic demo finding, not a real report', keywords: ['oracle', 'price', 'amm', 'spot', 'liquidation']});
CREATE (:Finding {id: 'F-DEMO-04', title: 'Keeper-reported price accepted without staleness check', status: 'demo', demo: true, note: 'Synthetic demo finding, not a real report', keywords: ['oracle', 'price', 'keeper', 'staleness', 'chainlink']});
CREATE (:Finding {id: 'F-DEMO-05', title: 'Admin mint function missing role check', status: 'demo', demo: true, note: 'Synthetic demo finding, not a real report', keywords: ['admin', 'mint', 'role', 'onlyowner', 'upgrade']});
CREATE (:Finding {id: 'F-DEMO-06', title: 'Permit signature can be replayed across chains, no domain separator', status: 'demo', demo: true, note: 'Synthetic demo finding, not a real report', keywords: ['permit', 'signature', 'nonce', 'replay', 'eip-2612']});
CREATE (:Finding {id: 'F-DEMO-07', title: 'Subdomain registrar lets anyone overwrite an existing name', status: 'demo', demo: true, note: 'Synthetic demo finding, not a real report', keywords: ['owner', 'registrar', 'subdomain', 'controller', 'name']});
CREATE (:Finding {id: 'F-DEMO-08', title: 'Market settlement pays out on a stale resolution value', status: 'demo', demo: true, note: 'Synthetic demo finding, not a real report', keywords: ['market', 'resolution', 'payout', 'settlement', 'accounting']});
MATCH (f:Finding {id: 'F-DEMO-01'}), (p:Program {name: 'Morpho'}) CREATE (f)-[:TARGETS]->(p);
MATCH (f:Finding {id: 'F-DEMO-01'}), (v:VulnClass {name: 'Reentrancy'}) CREATE (f)-[:OF_CLASS]->(v);
MATCH (f:Finding {id: 'F-DEMO-02'}), (p:Program {name: 'Morpho'}) CREATE (f)-[:TARGETS]->(p);
MATCH (f:Finding {id: 'F-DEMO-02'}), (v:VulnClass {name: 'Reentrancy'}) CREATE (f)-[:OF_CLASS]->(v);
MATCH (f:Finding {id: 'F-DEMO-03'}), (p:Program {name: 'Sky'}) CREATE (f)-[:TARGETS]->(p);
MATCH (f:Finding {id: 'F-DEMO-03'}), (v:VulnClass {name: 'Price oracle manipulation'}) CREATE (f)-[:OF_CLASS]->(v);
MATCH (f:Finding {id: 'F-DEMO-04'}), (p:Program {name: 'GMX'}) CREATE (f)-[:TARGETS]->(p);
MATCH (f:Finding {id: 'F-DEMO-04'}), (v:VulnClass {name: 'Price oracle manipulation'}) CREATE (f)-[:OF_CLASS]->(v);
MATCH (f:Finding {id: 'F-DEMO-05'}), (p:Program {name: 'Reserve Protocol'}) CREATE (f)-[:TARGETS]->(p);
MATCH (f:Finding {id: 'F-DEMO-05'}), (v:VulnClass {name: 'Access control'}) CREATE (f)-[:OF_CLASS]->(v);
MATCH (f:Finding {id: 'F-DEMO-06'}), (p:Program {name: 'Lido'}) CREATE (f)-[:TARGETS]->(p);
MATCH (f:Finding {id: 'F-DEMO-06'}), (v:VulnClass {name: 'Signature replay'}) CREATE (f)-[:OF_CLASS]->(v);
MATCH (f:Finding {id: 'F-DEMO-07'}), (p:Program {name: 'ENS'}) CREATE (f)-[:TARGETS]->(p);
MATCH (f:Finding {id: 'F-DEMO-07'}), (v:VulnClass {name: 'Access control'}) CREATE (f)-[:OF_CLASS]->(v);
MATCH (f:Finding {id: 'F-DEMO-08'}), (p:Program {name: 'Polymarket'}) CREATE (f)-[:TARGETS]->(p);
MATCH (f:Finding {id: 'F-DEMO-08'}), (v:VulnClass {name: 'Logic error'}) CREATE (f)-[:OF_CLASS]->(v);
MATCH (a:Finding {id: 'F-DEMO-01'}), (b:Finding {id: 'F-DEMO-02'}) CREATE (a)-[:SIMILAR_TO {score: 0.8, reason: 'Same program, same class, 3 shared keywords: withdraw, reentrancy, callback'}]->(b);
