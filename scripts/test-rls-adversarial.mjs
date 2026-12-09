import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const localCfg = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'amplify.local.json'), 'utf8'));
const ENDPOINT = process.env.AMPLIFY_BACKEND_URL || localCfg.local.endpoint;
const API_KEY = process.env.AMPLIFY_BACKEND_PUBLISHABLE_KEY || 'hpk_v1.local';
const DEMO_PASSWORD = process.env.TIERZERO_DEMO_PASSWORD || 'TierZero2027!';

async function loginJwt(email) {
  const si = await fetch(`${ENDPOINT}/auth/sign-in/email`, {
    method: 'POST',
    headers: { apikey: API_KEY, 'content-type': 'application/json', origin: new URL(ENDPOINT).origin },
    body: JSON.stringify({ email, password: DEMO_PASSWORD }),
  });
  assert.equal(si.status, 200, `Login failed for ${email}`);
  const cookies = si.headers.getSetCookie?.() || [si.headers.get('set-cookie')].filter(Boolean);
  const cookieHeader = cookies.map((c) => c.split(';')[0]).join('; ');
  const tok = await fetch(`${ENDPOINT}/auth/token`, {
    headers: { apikey: API_KEY, cookie: cookieHeader, origin: new URL(ENDPOINT).origin },
  });
  assert.equal(tok.status, 200, `Token exchange failed for ${email}`);
  const { token } = await tok.json();
  assert.ok(token, `Empty JWT for ${email}`);
  return token;
}

async function pgRest(route, { jwt, method = 'GET', body, prefer } = {}) {
  const headers = { apikey: API_KEY };
  if (jwt) headers.authorization = `Bearer ${jwt}`;
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (prefer) headers.Prefer = prefer;
  const res = await fetch(`${ENDPOINT}/rest${route}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { json = text; }
  return { status: res.status, data: json };
}

let passed = 0;
let failed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed++;
    console.error(`  FAIL  ${name}\n        -> ${err.message}`);
  }
}

async function main() {
  console.log(`\n=== TierZero Adversarial RLS & PG17 Security Suite (${ENDPOINT}) ===\n`);

  const jwts = {
    oem: await loginJwt('oem@nordvolt-mobility.example'),
    t1: await loginJwt('tier1@alpinpack.example'),
    t2Cell: await loginJwt('tier2-cell@balticcell.example'),
    t2Rival: await loginJwt('tier2-rival@rhinecell.example'),
    t3Bms: await loginJwt('tier3-bms@helios-bms.example'),
    auditor: await loginJwt('auditor@tuv-notified.example'),
  };

  // 1. ANON (Unauthenticated Public QR Passport)
  await test('01. anon reads published QR passports & blind rollup without login', async () => {
    const r = await pgRest('/rpc/get_passport_rollup', { method: 'POST', body: { p_passport_code: 'EU-BAT-2027-NX840' } });
    assert.equal(r.status, 200);
    assert.equal(r.data.found, true);
    assert.equal(r.data.blind_rollup.hash_chain_valid, true);
    assert.ok(r.data.blind_rollup.total_carbon_kg_co2e > 5000, `Unexpected carbon: ${r.data.blind_rollup.total_carbon_kg_co2e}`);
    assert.equal(r.data.blind_rollup.sealed_bom_nodes, 5);
    assert.equal(r.data.blind_rollup.verified_sbom_packages, 5);
  });

  await test('02. anon is DENIED table access to supplier_trade_secrets, compliance_attestations, sbom_packages', async () => {
    for (const tbl of ['/supplier_trade_secrets', '/compliance_attestations', '/sbom_packages']) {
      const r = await pgRest(tbl);
      assert.ok(r.status === 401 || r.status === 403, `Expected 401/403 on ${tbl} for anon, got ${r.status}`);
    }
  });

  await test('03. anon sees ONLY public Tier-0 BOM nodes and public issuers (zero Tier-1/2/3 leakage)', async () => {
    const bom = await pgRest('/bom_nodes?select=component_code,tier_depth');
    assert.equal(bom.status, 200);
    assert.ok(bom.data.every((n) => n.tier_depth === 0), `Anon leaked non-zero tier: ${JSON.stringify(bom.data)}`);
    const orgs = await pgRest('/organizations?select=slug,is_public_issuer');
    assert.equal(orgs.status, 200);
    assert.equal(orgs.data.length, 1);
    assert.equal(orgs.data[0].slug, 'nordvolt-oem');
  });

  // 2. OEM (Tier-0) BLINDNESS
  await test('04. OEM gets 0 rows from supplier_trade_secrets (cannot see supplier unit costs/margins)', async () => {
    const r = await pgRest('/supplier_trade_secrets?select=*', { jwt: jwts.oem });
    assert.equal(r.status, 200);
    assert.equal(r.data.length, 0, `OEM leaked trade secrets: ${JSON.stringify(r.data)}`);
  });

  await test('05. OEM sees direct Tier-1 AlpinPack, CANNOT see blind Tier-2/Tier-3 NX-840 suppliers or SBOMs', async () => {
    const bom = await pgRest('/bom_nodes?select=component_code,tier_depth&passport_id=eq.1', { jwt: jwts.oem });
    assert.equal(bom.status, 200);
    const codes = bom.data.map((x) => x.component_code);
    assert.ok(codes.includes('NX840-PACK') && codes.includes('AP-THERM-800'));
    assert.ok(!codes.includes('BC-NMC811-120AH'), 'OEM leaked Tier-2 BalticCell BOM node!');
    assert.ok(!codes.includes('RC-NMC811-AUX'), 'OEM leaked Tier-2 RhineCell BOM node!');
    assert.ok(!codes.includes('HL-BMS-RTOS-42'), 'OEM leaked Tier-3 Helios BOM node!');
    const sbom = await pgRest('/sbom_packages?select=*', { jwt: jwts.oem });
    assert.equal(sbom.data.length, 0, 'OEM leaked Tier-3 SBOM packages!');
  });

  // 3. RIVAL HORIZONTAL ISOLATION (Tier-2 BalticCell vs Tier-2 RhineCell)
  await test('06. Rival Tier-2 suppliers see strictly own trade secret (0 cross-rival rows)', async () => {
    const bc = await pgRest('/supplier_trade_secrets?select=contract_ref,unit_cost_eur', { jwt: jwts.t2Cell });
    const rc = await pgRest('/supplier_trade_secrets?select=contract_ref,unit_cost_eur', { jwt: jwts.t2Rival });
    assert.equal(bc.data.length, 1);
    assert.equal(bc.data[0].contract_ref, 'CONF-BC-2026-3109');
    assert.equal(rc.data.length, 1);
    assert.equal(rc.data[0].contract_ref, 'CONF-RC-2026-9042');
  });

  await test('07. Rival Tier-2 RhineCell sees 0 BalticCell BOM/attestation/org rows', async () => {
    const bom = await pgRest('/bom_nodes?select=component_code', { jwt: jwts.t2Rival });
    const codes = bom.data.map((x) => x.component_code);
    assert.ok(codes.includes('RC-NMC811-AUX'));
    assert.ok(!codes.includes('BC-NMC811-120AH'), 'Rival leaked BalticCell BOM node!');
    assert.ok(!codes.includes('HL-BMS-RTOS-42'), 'Rival leaked Helios BMS node!');
    const orgs = await pgRest('/organizations?select=slug', { jwt: jwts.t2Rival });
    assert.ok(!orgs.data.some((o) => o.slug === 'balticcell-t2'), 'Rival leaked BalticCell org identity!');
  });

  // 4. FORGED WRITE & IMPERSONATION ATTACKS
  await test('08. Forged INSERT by RhineCell into BalticCell trade secrets is REJECTED by Postgres RLS', async () => {
    const r = await pgRest('/supplier_trade_secrets', {
      jwt: jwts.t2Rival,
      method: 'POST',
      body: {
        bom_node_id: 3,
        supplier_org_id: 3,
        unit_cost_eur: 999,
        internal_margin_pct: 50,
        upstream_sub_supplier_name: 'FORGED',
        proprietary_spec: 'FORGED',
        contract_ref: 'FORGED',
      },
    });
    assert.ok(r.status === 403 || r.status === 409, `Expected 403/409 on forged insert, got ${r.status}`);
  });

  await test('09. Forged SBOM ingestion by OEM against Tier-3 Helios node is REJECTED (42501)', async () => {
    const r = await pgRest('/rpc/ingest_cyclonedx_sbom', {
      jwt: jwts.oem,
      method: 'POST',
      body: { p_bom_node_id: 5, p_sbom: { bomFormat: 'CycloneDX', components: [{ name: 'evil', version: '1.0' }] } },
    });
    assert.ok(r.status === 403 || r.status === 400 || r.status === 409, `Expected rejection, got ${r.status}`);
  });

  // 5. APPEND-ONLY CRYPTOGRAPHIC HASH CHAIN IMMUTABILITY
  await test('10. Cryptographic SHA-256 hash chain verifies 100% intact across all tiers', async () => {
    const r = await pgRest('/rpc/verify_hash_chain', { method: 'POST', body: { p_passport_code: 'EU-BAT-2027-NX840' } });
    assert.equal(r.status, 200);
    assert.equal(r.data.chain_valid, true);
    assert.ok(r.data.links.length >= 6);
    assert.ok(r.data.links.every((l) => l.valid === true));
  });

  await test('11. Attempting DELETE/UPDATE on sealed compliance_attestations is REJECTED', async () => {
    const del = await pgRest('/compliance_attestations?id=eq.1', { jwt: jwts.oem, method: 'DELETE' });
    assert.ok(del.status === 401 || del.status === 403, `Expected 401/403 on DELETE, got ${del.status}`);
    const upd = await pgRest('/compliance_attestations?id=eq.1', {
      jwt: jwts.oem,
      method: 'PATCH',
      body: { carbon_kg_co2e_per_unit: 0 },
    });
    assert.ok(upd.status === 401 || upd.status === 403, `Expected 401/403 on PATCH, got ${upd.status}`);
  });

  // 6. RECURSIVE BOM CVE BLAST RADIUS + ANONYMIZED TOPOLOGY
  await test('12. Recursive BOM CTE propagates Tier-3 mbedTLS CVE 3 hops to finished NX-840 Pack without leaking supplier names to anon', async () => {
    const r = await pgRest('/rpc/compute_cve_blast_radius', { method: 'POST', body: { p_passport_code: 'EU-BAT-2027-NX840' } });
    assert.equal(r.status, 200);
    assert.equal(r.data.blast_radius_impacts.length, 1);
    assert.equal(r.data.blast_radius_impacts[0].cve_id, 'CVE-2024-28960');
    assert.equal(r.data.blast_radius_impacts[0].hops_to_finished_product, 3);
    assert.deepEqual(r.data.blast_radius_impacts[0].propagation_path, ['HL-BMS-RTOS-42', 'BC-NMC811-120AH', 'AP-THERM-800', 'NX840-PACK']);
    const t3 = r.data.topology.find((n) => n.component_code === 'HL-BMS-RTOS-42');
    assert.equal(t3.supplier_visible, false);
    assert.ok(t3.supplier_display.includes('RLS BLINDED'), `Leaked T3 name to anon: ${t3.supplier_display}`);
  });

  // 7. TIME-BOUNDED REVOCABLE EU AUDITOR GRANT (LIVE REVOKE + RE-GRANT!)
  await test('13. Active EU Auditor sees all NX-840 attestations & SBOMs, STILL gets 0 supplier_trade_secrets', async () => {
    const att = await pgRest('/compliance_attestations?select=id&passport_id=eq.1', { jwt: jwts.auditor });
    const sbom = await pgRest('/sbom_packages?select=id&passport_id=eq.1', { jwt: jwts.auditor });
    const sec = await pgRest('/supplier_trade_secrets?select=*', { jwt: jwts.auditor });
    assert.ok(att.data.length >= 6, `Auditor expected >=6 attestations, got ${att.data.length}`);
    assert.equal(sbom.data.length, 5);
    assert.equal(sec.data.length, 0, 'Auditor leaked commercial trade secrets!');
  });

  await test('14. OEM revokes EU Auditor grant -> Auditor immediately drops to 0 attestations & 0 SBOMs, then re-grants cleanly', async () => {
    // Revoke
    const rev = await pgRest('/auditor_grants?passport_id=eq.1', {
      jwt: jwts.oem,
      method: 'PATCH',
      body: { revoked_at: new Date().toISOString() },
      prefer: 'return=representation',
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.data.length, 1);

    const attAfter = await pgRest('/compliance_attestations?select=id&passport_id=eq.1', { jwt: jwts.auditor });
    const sbomAfter = await pgRest('/sbom_packages?select=id&passport_id=eq.1', { jwt: jwts.auditor });
    assert.equal(attAfter.data.length, 0, `Revoked auditor still saw ${attAfter.data.length} attestations!`);
    assert.equal(sbomAfter.data.length, 0, `Revoked auditor still saw ${sbomAfter.data.length} SBOM packages!`);

    // Re-grant for live demo
    const restore = await pgRest('/auditor_grants?passport_id=eq.1', {
      jwt: jwts.oem,
      method: 'PATCH',
      body: { revoked_at: null },
      prefer: 'return=representation',
    });
    assert.equal(restore.status, 200);
    const attRestored = await pgRest('/compliance_attestations?select=id&passport_id=eq.1', { jwt: jwts.auditor });
    assert.ok(attRestored.data.length >= 6);
  });

  // 8. LIVE RLS ISOLATION PROBE & HYBRID FTS+TRGM SEARCH
  await test('15. Live rls_isolation_probe() reports exact PG role & enforcement mode per caller', async () => {
    const pAnon = await pgRest('/rpc/rls_isolation_probe', { method: 'POST', body: {} });
    assert.equal(pAnon.data.pg_current_user, 'anon');
    assert.equal(pAnon.data.visible_counts.supplier_trade_secrets.enforcement, 'DENIED_BY_GRANT');
    const pOem = await pgRest('/rpc/rls_isolation_probe', { jwt: jwts.oem, method: 'POST', body: {} });
    assert.equal(pOem.data.pg_current_user, 'authenticated');
    assert.equal(pOem.data.visible_counts.supplier_trade_secrets.rows, 0);
    assert.equal(pOem.data.visible_counts.supplier_trade_secrets.enforcement, 'FILTERED_BY_RLS');
    const pT2 = await pgRest('/rpc/rls_isolation_probe', { jwt: jwts.t2Cell, method: 'POST', body: {} });
    assert.equal(pT2.data.visible_counts.supplier_trade_secrets.rows, 1);
  });

  await test('16. Hybrid pg_trgm + tsvector search finds passports & CRA advisories cleanly', async () => {
    const s = await pgRest('/rpc/search_passports_and_advisories', { method: 'POST', body: { p_query: 'mbedtls' } });
    assert.equal(s.status, 200);
    assert.equal(s.data.advisories.length, 1);
    assert.equal(s.data.advisories[0].cve_id, 'CVE-2024-28960');
  });

  console.log(`\n=== RESULT: ${passed}/${passed + failed} PASSED (${failed} FAILED) ===\n`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
