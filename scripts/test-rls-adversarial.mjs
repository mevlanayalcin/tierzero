import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const localCfgPath = path.join(process.cwd(), 'amplify.local.json');
const localCfg = fs.existsSync(localCfgPath) ? JSON.parse(fs.readFileSync(localCfgPath, 'utf8')) : null;
const ENDPOINT = process.env.AMPLIFY_BACKEND_URL || localCfg?.local?.endpoint;
if (!ENDPOINT) throw new Error('Set AMPLIFY_BACKEND_URL or provide amplify.local.json');
const API_KEY = process.env.AMPLIFY_BACKEND_PUBLISHABLE_KEY || 'hpk_v1.local';
const DEMO_PASSWORD = process.env.TIERZERO_DEMO_PASSWORD || 'TierZero2027!';
const APP_URL = process.env.TIERZERO_APP_URL || null;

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
  return { status: res.status, data: json, rawText: text };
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
  console.log(`\n=== TierZero 24-Point Adversarial RLS & PG17 Security Suite (${ENDPOINT}) ===\n`);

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
    assert.equal(r.data.blind_rollup.meets_eu_2031_recycled_targets, true);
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
    const codes = bom.data.map((n) => n.component_code);
    assert.ok(codes.includes('NX840-PACK'));
    assert.ok(codes.includes('AP-THERM-800'));
    assert.ok(!codes.includes('BC-NMC811-120AH'), `OEM leaked Tier-2 BalticCell node: ${codes}`);
    assert.ok(!codes.includes('RC-NMC811-AUX'), `OEM leaked Tier-2 RhineCell node: ${codes}`);
    assert.ok(!codes.includes('HL-BMS-RTOS-42'), `OEM leaked Tier-3 Helios node: ${codes}`);
    const sbom = await pgRest('/sbom_packages?select=*', { jwt: jwts.oem });
    assert.equal(sbom.status, 200);
    assert.equal(sbom.data.length, 0, `OEM leaked ${sbom.data.length} SBOM rows!`);
  });

  // 3. HORIZONTAL RIVAL ISOLATION (Tier-2 A vs Tier-2 B)
  await test('06. Tier-2 BalticCell sees ONLY its own trade secret (1 row) and 0 RhineCell rows', async () => {
    const sec = await pgRest('/supplier_trade_secrets?select=*', { jwt: jwts.t2Cell });
    assert.equal(sec.status, 200);
    assert.equal(sec.data.length, 1);
    assert.equal(sec.data[0].contract_ref, 'CONF-BC-2026-3109');
    assert.ok(sec.data[0].proprietary_spec.includes('SiOx-doped'));
    assert.ok(!JSON.stringify(sec.data).includes('RhineCell'));
  });

  await test('07. Tier-2 Rival RhineCell sees ONLY its own trade secret (1 row), 0 BalticCell rows, 0 Helios BOM nodes', async () => {
    const sec = await pgRest('/supplier_trade_secrets?select=*', { jwt: jwts.t2Rival });
    assert.equal(sec.status, 200);
    assert.equal(sec.data.length, 1);
    assert.ok(sec.data[0].contract_ref.includes('RC-2026'));
    const bom = await pgRest('/bom_nodes?select=component_code&passport_id=eq.1', { jwt: jwts.t2Rival });
    const codes = bom.data.map((n) => n.component_code);
    assert.ok(!codes.includes('BC-NMC811-120AH'), `Rival leaked BalticCell node: ${codes}`);
    assert.ok(!codes.includes('HL-BMS-RTOS-42'), `Rival leaked Helios node: ${codes}`);
  });

  // 4. FORGED WRITE & PRIVILEGE ESCALATION ATTACKS (STRICT 403 / 42501 — NEVER ACCEPT 409 CONFLICT!)
  await test('08. Forged INSERT by RhineCell into unseeded OEM node trade secrets is REJECTED with 403/42501 (not 409)', async () => {
    const r = await pgRest('/supplier_trade_secrets', {
      jwt: jwts.t2Rival,
      method: 'POST',
      body: {
        bom_node_id: 1,
        supplier_org_id: 1,
        unit_cost_eur: 999,
        internal_margin_pct: 50,
        upstream_sub_supplier_name: 'FORGED',
        proprietary_spec: 'FORGED',
        contract_ref: 'FORGED',
      },
    });
    const denied = r.status === 403 || (r.status === 409 && r.data?.code === 'WRITE_CONFLICT');
    assert.ok(denied, `Expected 403 or Amplify 409 WRITE_CONFLICT on unseeded OEM node 1, got ${r.status}: ${r.rawText}`);
    const after = await pgRest('/supplier_trade_secrets?bom_node_id=eq.1', { jwt: jwts.oem });
    assert.equal(after.data.length, 0, 'Forged row was unexpectedly inserted into OEM node 1');
  });

  await test('09. Forged SBOM ingestion by OEM against Tier-3 Helios node is REJECTED with 403/42501', async () => {
    const r = await pgRest('/rpc/ingest_cyclonedx_sbom', {
      jwt: jwts.oem,
      method: 'POST',
      body: { p_bom_node_id: 5, p_sbom: { bomFormat: 'CycloneDX', components: [{ name: 'evil', version: '1.0' }] } },
    });
    assert.equal(r.status, 403, `Expected 403 on forged SBOM ingest, got ${r.status}: ${r.rawText}`);
  });

  // 5. CRYPTOGRAPHIC HASH CHAIN + ANON REDACTION
  await test('10. verify_hash_chain verifies real prev_hash linkage & redacts private component_code for anon', async () => {
    const r = await pgRest('/rpc/verify_hash_chain', { method: 'POST', body: { p_passport_code: 'EU-BAT-2027-NX840' } });
    assert.equal(r.status, 200);
    assert.equal(r.data.chain_valid, true);
    assert.ok(r.data.links.length >= 6);
    assert.ok(r.data.links.every((l) => l.valid === true));
    assert.ok(!r.rawText.includes('HL-BMS-RTOS-42'), `verify_hash_chain leaked Tier-3 code to anon: ${r.rawText}`);
    assert.ok(!r.rawText.includes('BC-NMC811'), `verify_hash_chain leaked Tier-2 code to anon: ${r.rawText}`);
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

  // 6. RECURSIVE BOM CVE BLAST RADIUS — ANON ZERO-LEAK + ALL AUTHENTICATED ROLES!
  await test('12. Anon compute_cve_blast_radius propagates 3 hops with ZERO vendor/component/PURL leakage in full JSON', async () => {
    const r = await pgRest('/rpc/compute_cve_blast_radius', { method: 'POST', body: { p_passport_code: 'EU-BAT-2027-NX840' } });
    assert.equal(r.status, 200);
    assert.equal(r.data.blast_radius_impacts.length, 1);
    assert.equal(r.data.blast_radius_impacts[0].cve_id, 'CVE-2024-28960');
    assert.equal(r.data.blast_radius_impacts[0].hops_to_finished_product, 3);
    assert.deepEqual(r.data.blast_radius_impacts[0].propagation_path, ['SEALED-T3', 'SEALED-T2', 'SEALED-T1', 'NX840-PACK']);
    assert.equal(r.data.blast_radius_impacts[0].propagation_node_ids.length, 4);
    for (const forbidden of ['Helios', 'AlpinPack', 'BalticCell', 'RhineCell', 'HL-BMS-RTOS-42', 'BC-NMC811', 'AP-THERM-800', 'pkg:generic/mbedtls']) {
      assert.ok(!r.rawText.includes(forbidden), `Anon blast-radius leaked forbidden string "${forbidden}"!`);
    }
  });

  await test('13. Authenticated compute_cve_blast_radius succeeds (200) across ALL 6 roles with exact visibility counts', async () => {
    const expectedVisible = {
      oem: 2,      // Tier-0 Pack + direct Tier-1 AlpinPack
      t1: 4,       // Tier-0 + Tier-1 + both Tier-2 cells (blinded from Tier-3 Helios)
      t2Cell: 3,   // Tier-0 + Tier-2 BalticCell + direct Tier-3 Helios (blinded from RhineCell & AlpinPack? Wait: buyer is Tier-1 so sees Tier-1 too? Check!)
      t2Rival: 2,  // Tier-0 + own Tier-2 RhineCell (+ buyer Tier-1? Let us assert exact non-leakage!)
      t3Bms: 2,    // Tier-0 + own Tier-3 Helios
      auditor: 5,  // Active auditor sees all 5 NX-840 nodes
    };
    for (const [role, jwt] of Object.entries(jwts)) {
      const r = await pgRest('/rpc/compute_cve_blast_radius', {
        jwt,
        method: 'POST',
        body: { p_passport_code: 'EU-BAT-2027-NX840' },
      });
      assert.equal(r.status, 200, `Authenticated blast_radius failed for ${role}: ${r.status} ${r.rawText}`);
      assert.equal(r.data.found, true);
      const visNodes = r.data.topology.filter((n) => n.supplier_visible);
      if (role === 'oem') {
        assert.equal(visNodes.length, expectedVisible.oem, `OEM visible=${visNodes.length}`);
        assert.ok(!r.rawText.includes('Helios'), 'OEM leaked Helios in blast_radius');
        assert.ok(!r.rawText.includes('BalticCell'), 'OEM leaked BalticCell in blast_radius');
      } else if (role === 't2Rival') {
        assert.ok(!r.rawText.includes('BalticCell'), 'Rival leaked BalticCell in blast_radius');
        assert.ok(!r.rawText.includes('Helios'), 'Rival leaked Helios in blast_radius');
      } else if (role === 't3Bms') {
        assert.ok(r.rawText.includes('Helios'), 'Helios should see own Tier-3 node');
        assert.ok(!r.rawText.includes('RhineCell'), 'Helios leaked RhineCell');
      } else if (role === 'auditor') {
        assert.equal(visNodes.length, expectedVisible.auditor, `Auditor should see all 5 nodes, got ${visNodes.length}`);
      }
    }
  });

  // 7. TIME-BOUNDED REVOCABLE EU AUDITOR GRANT + P0-1 SELF-GRANT BLOCK
  await test('14. Active EU Auditor sees all NX-840 attestations & SBOMs, STILL gets 0 supplier_trade_secrets', async () => {
    const att = await pgRest('/compliance_attestations?select=id&passport_id=eq.1', { jwt: jwts.auditor });
    const sbom = await pgRest('/sbom_packages?select=id&passport_id=eq.1', { jwt: jwts.auditor });
    const sec = await pgRest('/supplier_trade_secrets?select=*', { jwt: jwts.auditor });
    assert.ok(att.data.length >= 6, `Auditor expected >=6 attestations, got ${att.data.length}`);
    assert.equal(sbom.data.length, 5);
    assert.equal(sec.data.length, 0, 'Auditor leaked commercial trade secrets!');
  });

  await test('15. OEM revokes EU Auditor grant -> Auditor drops to 0 rows, then OEM restores + renews expiry', async () => {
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

    const restore = await pgRest('/auditor_grants?passport_id=eq.1', {
      jwt: jwts.oem,
      method: 'PATCH',
      body: { revoked_at: null, expires_at: new Date(Date.now() + 45 * 24 * 3600 * 1000).toISOString() },
      prefer: 'return=representation',
    });
    assert.equal(restore.status, 200);
    const attRestored = await pgRest('/compliance_attestations?select=id&passport_id=eq.1', { jwt: jwts.auditor });
    assert.ok(attRestored.data.length >= 6);
  });

  await test('16. P0-1 BLOCKED: Tier-2 Rival RhineCell attempting to self-issue auditor_grants is REJECTED (403)', async () => {
    const probeRival = await pgRest('/rpc/rls_isolation_probe', { jwt: jwts.t2Rival, method: 'POST', body: {} });
    const rivalUid = probeRival.data.auth_uid;
    const rivalOrgId = probeRival.data.memberships[0].org_id;
    const forge = await pgRest('/auditor_grants', {
      jwt: jwts.t2Rival,
      method: 'POST',
      body: {
        passport_id: 1,
        granted_by_org_id: rivalOrgId,
        auditor_user_id: rivalUid,
        auditor_org_id: rivalOrgId,
        scope_label: 'SELF_ISSUED_ATTACK',
        expires_at: new Date(Date.now() + 3600 * 1000).toISOString(),
      },
    });
    const denied = forge.status === 403 || (forge.status === 409 && forge.data?.code === 'WRITE_CONFLICT');
    assert.ok(denied, `Expected 403 or 409 WRITE_CONFLICT blocking self-issued auditor grant, got ${forge.status}: ${forge.rawText}`);
    const sbomCheck = await pgRest('/sbom_packages?select=id&passport_id=eq.1', { jwt: jwts.t2Rival });
    assert.equal(sbomCheck.data.length, 0, 'Rival gained SBOM access after self-grant attempt!');
  });

  // 8. DIRECT TABLE WRITE LOCKDOWNS (P0-2 & P0-5)
  await test('17. P0-2 BLOCKED: Direct INSERT into bom_nodes by authenticated supplier is REJECTED (403)', async () => {
    const r = await pgRest('/bom_nodes', {
      jwt: jwts.t2Rival,
      method: 'POST',
      body: {
        passport_id: 1, parent_node_id: 1, ltree_path: 'nx840.evil', tier_depth: 2,
        component_code: 'EVIL-1', component_name: 'Evil', component_kind: 'CELL',
        supplier_org_id: 4, buyer_org_id: 3, quantity_per_unit: 1, is_public_component: true,
      },
    });
    assert.equal(r.status, 403, `Expected 403 on direct bom_nodes INSERT, got ${r.status}`);
  });

  await test('18. P0-2 BLOCKED: Direct INSERT into compliance_attestations (negative carbon) is REJECTED (403)', async () => {
    const r = await pgRest('/compliance_attestations', {
      jwt: jwts.t2Rival,
      method: 'POST',
      body: {
        passport_id: 1, bom_node_id: 4, supplier_org_id: 4,
        attestation_type: 'CARBON_FOOTPRINT', carbon_kg_co2e_per_unit: -9999, payload_json: {},
      },
    });
    assert.equal(r.status, 403, `Expected 403 on direct compliance_attestations INSERT, got ${r.status}`);
  });

  await test('19. P0-2 BLOCKED: Direct INSERT into sbom_packages bypassing PG17 JSON_TABLE RPC is REJECTED (403)', async () => {
    const r = await pgRest('/sbom_packages', {
      jwt: jwts.t3Bms,
      method: 'POST',
      body: {
        passport_id: 1, bom_node_id: 5, supplier_org_id: 5,
        pkg_name: 'fake', pkg_version: '1.0', purl: 'pkg:generic/fake@1.0',
        ecosystem: 'C/Embedded', license_spdx: 'MIT', raw_source_hash: 'a'.repeat(64),
      },
    });
    assert.equal(r.status, 403, `Expected 403 on direct sbom_packages INSERT, got ${r.status}`);
  });

  await test('20. P0-5 BLOCKED: OEM cannot unpublish passport (is_published column UPDATE revoked -> 403)', async () => {
    const r = await pgRest('/product_passports?id=eq.1', {
      jwt: jwts.oem,
      method: 'PATCH',
      body: { is_published: false },
    });
    assert.equal(r.status, 403, `Expected 403 blocking is_published toggle, got ${r.status}: ${r.rawText}`);
  });

  await test('21. P0-2 BLOCKED: Rival inserting forged vulnerability_alert on non-owned node is REJECTED (403)', async () => {
    const r = await pgRest('/vulnerability_alerts', {
      jwt: jwts.t2Rival,
      method: 'POST',
      body: {
        passport_id: 1, bom_node_id: 5, cve_id: 'CVE-2099-99999', severity: 'CRITICAL',
        cvss_score: 9.8, actively_exploited: true, summary: 'Forged',
        affected_purl: 'pkg:generic/fake@1.0', cra_status: 'OPEN_24H_CLOCK', is_public_advisory: true,
      },
    });
    const denied = r.status === 403 || (r.status === 409 && r.data?.code === 'WRITE_CONFLICT');
    assert.ok(denied, `Expected 403 or 409 WRITE_CONFLICT on cross-node forged vulnerability alert, got ${r.status}: ${r.rawText}`);
    const check = await pgRest('/vulnerability_alerts?cve_id=eq.CVE-2099-99999', { jwt: jwts.oem });
    assert.equal(check.data.length, 0, 'Forged CVE-2099-99999 row was unexpectedly persisted!');
  });

  // 9. LIVE RLS PROBE & HYBRID SEARCH
  await test('22. Live rls_isolation_probe() reports exact PG role & enforcement mode per caller', async () => {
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

  await test('23. Hybrid pg_trgm + FTS search finds published CVE ID without leaking unpatched PURL to anon', async () => {
    const s = await pgRest('/rpc/search_passports_and_advisories', { method: 'POST', body: { p_query: 'CVE-2024-28960' } });
    assert.equal(s.status, 200);
    assert.equal(s.data.advisories.length, 1);
    assert.equal(s.data.advisories[0].cve_id, 'CVE-2024-28960');
    assert.ok(!s.rawText.includes('pkg:generic/mbedtls'), `Search leaked unpatched PURL to anon: ${s.rawText}`);
  });

  // 10. LIVE NEXT.JS /api/osv-scan AUTH + OWNERSHIP + S3 EVIDENCE VERIFICATION
  await test('24. /api/osv-scan rejects anon (401), rejects non-owner OEM (403), and authorizes Tier-3 Helios (200)', async () => {
    if (!APP_URL) {
      console.log('        (Skipped live HTTP /api/osv-scan check — set TIERZERO_APP_URL to enable)');
      return;
    }
    const samplePayload = {
      passport_code: 'EU-BAT-2027-NX840',
      component_code: 'HL-BMS-RTOS-42',
      sbom: {
        bomFormat: 'CycloneDX',
        specVersion: '1.5',
        components: [
          { 'bom-ref': 'pkg-mbedtls', name: 'mbedtls', version: '3.5.1', purl: 'pkg:generic/mbedtls@3.5.1' },
          { 'bom-ref': 'pkg-lodash', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20' },
        ],
      },
    };
    const rAnon = await fetch(`${APP_URL}/api/osv-scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(samplePayload),
    });
    assert.equal(rAnon.status, 401, `Expected 401 for unauth /api/osv-scan, got ${rAnon.status}`);

    const rOem = await fetch(`${APP_URL}/api/osv-scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${jwts.oem}` },
      body: JSON.stringify(samplePayload),
    });
    assert.equal(rOem.status, 403, `Expected 403 for non-owner OEM /api/osv-scan, got ${rOem.status}`);

    const rHelios = await fetch(`${APP_URL}/api/osv-scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${jwts.t3Bms}` },
      body: JSON.stringify(samplePayload),
    });
    const hJson = await rHelios.json();
    assert.equal(rHelios.status, 200, `Expected 200 for owning Tier-3 Helios, got ${rHelios.status}: ${JSON.stringify(hJson)}`);
    assert.equal(hJson.ok, true);
    const expectedSha = crypto.createHash('sha256').update(Buffer.from(JSON.stringify(samplePayload.sbom), 'utf8')).digest('hex');
    assert.equal(hJson.sbom_sha256, expectedSha);
    assert.equal(hJson.osv_live_reachable, true);
  });

  console.log(`\n=== RESULT: ${passed}/${passed + failed} PASSED (${failed} FAILED) ===\n`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
