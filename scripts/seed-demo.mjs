import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const localCfgPath = path.join(process.cwd(), 'amplify.local.json');
const localCfg = fs.existsSync(localCfgPath) ? JSON.parse(fs.readFileSync(localCfgPath, 'utf8')) : null;
const ENDPOINT = process.env.AMPLIFY_BACKEND_URL || localCfg?.local?.endpoint;
if (!ENDPOINT) throw new Error('Set AMPLIFY_BACKEND_URL or create amplify.local.json');
const API_KEY = process.env.AMPLIFY_BACKEND_PUBLISHABLE_KEY || 'hpk_v1.local';
const DEMO_PASSWORD = process.env.TIERZERO_DEMO_PASSWORD || 'TierZero2027!';

const USERS = [
  { email: 'oem@nordvolt-mobility.example', name: 'Elena Lindqvist (OEM)', orgSlug: 'nordvolt-oem', role: 'admin', title: 'VP Product Compliance' },
  { email: 'tier1@alpinpack.example', name: 'Lukas Weber (Tier-1)', orgSlug: 'alpinpack-t1', role: 'compliance', title: 'Pack Integration Lead' },
  { email: 'tier2-cell@balticcell.example', name: 'Katriin Tamm (Tier-2 Cell)', orgSlug: 'balticcell-t2', role: 'compliance', title: 'Electrochem Compliance Lead' },
  { email: 'tier2-rival@rhinecell.example', name: 'Jonas Richter (Tier-2 Rival)', orgSlug: 'rhinecell-t2', role: 'compliance', title: 'Commercial Operations Lead' },
  { email: 'tier3-bms@helios-bms.example', name: 'Matteo Conti (Tier-3 BMS)', orgSlug: 'helios-bms-t3', role: 'engineer', title: 'Principal Firmware Security Engineer' },
  { email: 'auditor@tuv-notified.example', name: 'Dr. Clara Novak (EU Auditor)', orgSlug: 'eurocert-auditor', role: 'auditor', title: 'EU Notified Body 2941 Lead Assessor' },
];

const CLOUD_ENV = process.env.TIERZERO_CLOUD_ENV || null;
const ALLOWED_CLOUD_ENVS = new Set(['preview', 'production']);
if (CLOUD_ENV) {
  if (!ALLOWED_CLOUD_ENVS.has(CLOUD_ENV)) {
    throw new Error(`Unsupported TIERZERO_CLOUD_ENV: ${CLOUD_ENV}`);
  }
  if (CLOUD_ENV === 'production' && process.env.TIERZERO_ALLOW_PROD_RESEED !== '1') {
    throw new Error('Refusing destructive production reseed without TIERZERO_ALLOW_PROD_RESEED=1');
  }
}

function dbQuery(sql) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tierzero-seed-'));
  const tmpSql = path.join(dir, 'query.sql');
  const env = { ...process.env, PATH: `${os.homedir()}/.local/bin:/usr/local/bin:${process.env.PATH || ''}` };
  try {
    fs.writeFileSync(tmpSql, sql, { encoding: 'utf8', mode: 0o600 });
    const args = CLOUD_ENV
      ? ['amplifygen3', 'db', 'query', '--app', 'tierzero', '--env', CLOUD_ENV, '--file', tmpSql, '--profile', 'tierzero', '--region', 'us-east-1']
      : ['amplifygen3', 'local', 'db', 'query', sql];
    return execFileSync('aws', args, { encoding: 'utf8', env, stdio: ['pipe', 'pipe', 'pipe'] });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function ensureUser(u) {
  const res = await fetch(`${ENDPOINT}/auth/sign-up/email`, {
    method: 'POST',
    headers: {
      apikey: API_KEY,
      'content-type': 'application/json',
      origin: new URL(ENDPOINT).origin,
    },
    body: JSON.stringify({ email: u.email, password: DEMO_PASSWORD, name: u.name }),
  });
  const body = await res.json().catch(() => ({}));
  if (res.ok && body?.user?.id) {
    return body.user.id;
  }
  const si = await fetch(`${ENDPOINT}/auth/sign-in/email`, {
    method: 'POST',
    headers: {
      apikey: API_KEY,
      'content-type': 'application/json',
      origin: new URL(ENDPOINT).origin,
    },
    body: JSON.stringify({ email: u.email, password: DEMO_PASSWORD }),
  });
  const siBody = await si.json().catch(() => ({}));
  if (!si.ok || !siBody?.user?.id) {
    throw new Error(`Failed ensuring user ${u.email}: signup=${res.status} ${JSON.stringify(body)} signin=${si.status} ${JSON.stringify(siBody)}`);
  }
  return siBody.user.id;
}

async function main() {
  console.log(`[seed] Target endpoint: ${ENDPOINT}`);
  const userIds = {};
  for (const u of USERS) {
    const uid = await ensureUser(u);
    if (!/^[A-Za-z0-9_-]{8,128}$/.test(uid)) throw new Error(`Unexpected Better Auth user ID format: ${uid}`);
    userIds[u.orgSlug] = uid;
    console.log(`[seed] User ready: ${u.email} -> ${userIds[u.orgSlug]}`);
  }

  const seedSql = `
    alter table public.compliance_attestations disable trigger user;
    truncate table
      public.vulnerability_alerts,
      public.sbom_packages,
      public.compliance_attestations,
      public.supplier_trade_secrets,
      public.bom_nodes,
      public.auditor_grants,
      public.product_passports,
      public.org_memberships,
      public.organizations
    restart identity cascade;
    alter table public.compliance_attestations enable trigger user;

    insert into public.organizations (slug, name, tier_level, tier_label, country_code, eu_eori, is_public_issuer) values
      ('nordvolt-oem', 'NordVolt Mobility GmbH', 0, 'Tier-0 OEM', 'DE', 'DE814920451000', true),
      ('alpinpack-t1', 'AlpinPack Thermal Systems AG', 1, 'Tier-1 Pack Integrator', 'AT', 'AT703182940000', false),
      ('balticcell-t2', 'BalticCell Electrochem OU', 2, 'Tier-2 Cell Manufacturer', 'EE', 'EE102948120000', false),
      ('rhinecell-t2', 'RhineCell Energy GmbH', 2, 'Tier-2 Cell Manufacturer', 'DE', 'DE491827360000', false),
      ('helios-bms-t3', 'Helios Embedded Controls S.r.l.', 3, 'Tier-3 BMS & Firmware', 'IT', 'IT084729101520', false),
      ('eurocert-auditor', 'EuroCert Notified Body 2941', 9, 'EU Notified Body Auditor', 'BE', 'BE041928374600', false);

    insert into public.org_memberships (org_id, user_id, role_code, display_title) values
      ((select id from public.organizations where slug='nordvolt-oem'), '${userIds['nordvolt-oem']}', 'admin', 'VP Product Compliance'),
      ((select id from public.organizations where slug='alpinpack-t1'), '${userIds['alpinpack-t1']}', 'compliance', 'Pack Integration Lead'),
      ((select id from public.organizations where slug='balticcell-t2'), '${userIds['balticcell-t2']}', 'compliance', 'Electrochem Compliance Lead'),
      ((select id from public.organizations where slug='rhinecell-t2'), '${userIds['rhinecell-t2']}', 'compliance', 'Commercial Operations Lead'),
      ((select id from public.organizations where slug='helios-bms-t3'), '${userIds['helios-bms-t3']}', 'engineer', 'Principal Firmware Security Engineer'),
      ((select id from public.organizations where slug='eurocert-auditor'), '${userIds['eurocert-auditor']}', 'auditor', 'EU Notified Body 2941 Lead Assessor');

    insert into public.product_passports (
      passport_code, product_name, product_category, gtin, batch_lot,
      issuer_org_id, battery_capacity_kwh, chemistry_spec, eu_dpp_deadline, cra_category, public_summary, is_published
    ) values
      (
        'EU-BAT-2027-NX840',
        'NordVolt NX-840 Traction Battery Pack',
        'EV_BATTERY',
        '04064982008401',
        'LOT-2026-W49-DE04',
        (select id from public.organizations where slug='nordvolt-oem'),
        84.20,
        'NMC-811 Cathode / Si-Graphite Anode (800V Architecture)',
        '2027-02-18',
        'EU CRA Class I (Connected BMS Telemetry)',
        '800V EV traction battery pack subject to EU Battery Regulation (EU) 2023/1542 mandatory Digital Product Passport (Feb 18, 2027) and EU Cyber Resilience Act (EU) 2024/2847 continuous vulnerability reporting.',
        true
      ),
      (
        'EU-IOT-2026-GW910',
        'NordVolt GridEdge GW-910 V2G Controller',
        'IOT_CONTROLLER',
        '04064982009101',
        'LOT-2026-W48-DE02',
        (select id from public.organizations where slug='nordvolt-oem'),
        null,
        'ARM Cortex-M55 + Hardware Root of Trust (OCPP 2.0.1 / ISO 15118)',
        '2027-12-11',
        'EU CRA Class II Important Product (Smart Grid & Industrial IoT)',
        'Bidirectional V2G smart-grid controller governed by EU Cyber Resilience Act 24-hour ENISA active-exploitation reporting (effective Sept 11, 2026) with zero-leak multi-tier SBOM verification.',
        true
      );

    insert into public.auditor_grants (passport_id, granted_by_org_id, auditor_user_id, auditor_org_id, scope_label, expires_at)
    values (
      (select id from public.product_passports where passport_code='EU-BAT-2027-NX840'),
      (select id from public.organizations where slug='nordvolt-oem'),
      '${userIds['eurocert-auditor']}',
      (select id from public.organizations where slug='eurocert-auditor'),
      'EU_BAT_2023_1542_AND_CRA_AUDIT',
      now() + interval '45 days'
    );

    insert into public.bom_nodes (passport_id, parent_node_id, ltree_path, tier_depth, component_code, component_name, component_kind, supplier_org_id, buyer_org_id, quantity_per_unit, is_public_component)
    values (
      (select id from public.product_passports where passport_code='EU-BAT-2027-NX840'),
      null, 'nx840', 0, 'NX840-PACK', 'NX-840 Finished 800V Battery Pack', 'PACK',
      (select id from public.organizations where slug='nordvolt-oem'),
      null, 1, true
    );

    insert into public.bom_nodes (passport_id, parent_node_id, ltree_path, tier_depth, component_code, component_name, component_kind, supplier_org_id, buyer_org_id, quantity_per_unit, is_public_component)
    values (
      (select id from public.product_passports where passport_code='EU-BAT-2027-NX840'),
      (select id from public.bom_nodes where component_code='NX840-PACK'),
      'nx840.t1_enclosure', 1, 'AP-THERM-800', 'AlpinPack Liquid-Cooled Structural Module Frame', 'MODULE',
      (select id from public.organizations where slug='alpinpack-t1'),
      (select id from public.organizations where slug='nordvolt-oem'),
      8, false
    );

    insert into public.bom_nodes (passport_id, parent_node_id, ltree_path, tier_depth, component_code, component_name, component_kind, supplier_org_id, buyer_org_id, quantity_per_unit, is_public_component)
    values (
      (select id from public.product_passports where passport_code='EU-BAT-2027-NX840'),
      (select id from public.bom_nodes where component_code='AP-THERM-800'),
      'nx840.t1_enclosure.t2_cell_a', 2, 'BC-NMC811-120AH', 'Prismatic NMC-811 High-Density Cell (Lot A)', 'CELL',
      (select id from public.organizations where slug='balticcell-t2'),
      (select id from public.organizations where slug='alpinpack-t1'),
      192, false
    );

    insert into public.bom_nodes (passport_id, parent_node_id, ltree_path, tier_depth, component_code, component_name, component_kind, supplier_org_id, buyer_org_id, quantity_per_unit, is_public_component)
    values (
      (select id from public.product_passports where passport_code='EU-BAT-2027-NX840'),
      (select id from public.bom_nodes where component_code='AP-THERM-800'),
      'nx840.t1_enclosure.t2_cell_b', 2, 'RC-NMC811-AUX', 'Auxiliary Peak-Shaving Buffer Cell (Lot B)', 'CELL',
      (select id from public.organizations where slug='rhinecell-t2'),
      (select id from public.organizations where slug='alpinpack-t1'),
      16, false
    );

    insert into public.bom_nodes (passport_id, parent_node_id, ltree_path, tier_depth, component_code, component_name, component_kind, supplier_org_id, buyer_org_id, quantity_per_unit, is_public_component)
    values (
      (select id from public.product_passports where passport_code='EU-BAT-2027-NX840'),
      (select id from public.bom_nodes where component_code='BC-NMC811-120AH'),
      'nx840.t1_enclosure.t2_cell_a.t3_bms', 3, 'HL-BMS-RTOS-42', 'Helios Cell-Balancing BMS Telemetry Firmware v4.2', 'FIRMWARE',
      (select id from public.organizations where slug='helios-bms-t3'),
      (select id from public.organizations where slug='balticcell-t2'),
      8, false
    );

    insert into public.bom_nodes (passport_id, parent_node_id, ltree_path, tier_depth, component_code, component_name, component_kind, supplier_org_id, buyer_org_id, quantity_per_unit, is_public_component)
    values (
      (select id from public.product_passports where passport_code='EU-IOT-2026-GW910'),
      null, 'gw910', 0, 'GW910-UNIT', 'GridEdge GW-910 V2G Controller Assembly', 'PACK',
      (select id from public.organizations where slug='nordvolt-oem'),
      null, 1, true
    );

    insert into public.bom_nodes (passport_id, parent_node_id, ltree_path, tier_depth, component_code, component_name, component_kind, supplier_org_id, buyer_org_id, quantity_per_unit, is_public_component)
    values (
      (select id from public.product_passports where passport_code='EU-IOT-2026-GW910'),
      (select id from public.bom_nodes where component_code='GW910-UNIT'),
      'gw910.t3_ocpp_fw', 2, 'HL-OCPP-STACK-21', 'Helios ISO-15118 / OCPP 2.0.1 TLS Firmware Stack', 'FIRMWARE',
      (select id from public.organizations where slug='helios-bms-t3'),
      (select id from public.organizations where slug='nordvolt-oem'),
      1, false
    );

    insert into public.supplier_trade_secrets (bom_node_id, supplier_org_id, unit_cost_eur, internal_margin_pct, upstream_sub_supplier_name, proprietary_spec, contract_ref) values
      (
        (select id from public.bom_nodes where component_code='AP-THERM-800'),
        (select id from public.organizations where slug='alpinpack-t1'),
        142.5000, 18.40, 'Salzburg Hydro-Extrusion GmbH (6061-T6 Alloy)',
        'Brazed micro-channel manifold tolerance +/-0.04mm; glycol flow 9.2 L/min',
        'NDA-AP-2026-8841'
      ),
      (
        (select id from public.bom_nodes where component_code='BC-NMC811-120AH'),
        (select id from public.organizations where slug='balticcell-t2'),
        21.8500, 14.20, 'Kokkola Refined Precursor Oy + Pilbara Spodumene Lot #77',
        'Proprietary 3.4% SiOx-doped graphite anode + fluoroethylene carbonate additive blend',
        'CONF-BC-2026-3109'
      ),
      (
        (select id from public.bom_nodes where component_code='RC-NMC811-AUX'),
        (select id from public.organizations where slug='rhinecell-t2'),
        24.1000, 21.75, 'Antwerp Hydromet Recovery NV (Recycled Black Mass Batch 19)',
        'High-rate 6C tabless wound jellyroll + ceramic-coated separator 12um',
        'CONF-RC-2026-9042'
      ),
      (
        (select id from public.bom_nodes where component_code='HL-BMS-RTOS-42'),
        (select id from public.organizations where slug='helios-bms-t3'),
        11.4000, 34.50, 'Milan Silicon Foundry (STM32H7 + Custom HSM Bootloader)',
        'Zero-wait deterministic CAN-FD isolation scheduler + ECDSA-P256 secure boot keys',
        'CONF-HL-2026-5501'
      ),
      (
        (select id from public.bom_nodes where component_code='HL-OCPP-STACK-21'),
        (select id from public.organizations where slug='helios-bms-t3'),
        29.8000, 38.00, 'Turin Embedded Crypto Lab (ISO-15118 Plug&Charge Cert Stack)',
        'Hardware-backed TLS 1.3 mutual auth + dual-bank OTA rollback verifier',
        'CONF-HL-2026-5590'
      );

    insert into public.compliance_attestations (passport_id, bom_node_id, supplier_org_id, attestation_type, carbon_kg_co2e_per_unit, recycled_cobalt_pct, recycled_lithium_pct, recycled_nickel_pct, s3_evidence_key, payload_json, created_by) values
      (
        (select id from public.product_passports where passport_code='EU-BAT-2027-NX840'),
        (select id from public.bom_nodes where component_code='NX840-PACK'),
        (select id from public.organizations where slug='nordvolt-oem'),
        'CARBON_FOOTPRINT', 310.0000, null, null, null,
        'evidence/nx840/oem-final-assembly-iso14067.pdf',
        '{"methodology":"EU_2023_1542_Annex_II","facility":"Leipzig_Plant_2","renewable_electricity_pct":94.2}'::jsonb,
        '${userIds['nordvolt-oem']}'
      ),
      (
        (select id from public.product_passports where passport_code='EU-BAT-2027-NX840'),
        (select id from public.bom_nodes where component_code='AP-THERM-800'),
        (select id from public.organizations where slug='alpinpack-t1'),
        'CARBON_FOOTPRINT', 84.5000, null, null, null,
        'evidence/nx840/alpinpack-module-lca-2026.pdf',
        '{"methodology":"ISO_14067","secondary_aluminum_pct":78.0,"verified_by":"BureauVeritas"}'::jsonb,
        '${userIds['alpinpack-t1']}'
      ),
      (
        (select id from public.product_passports where passport_code='EU-BAT-2027-NX840'),
        (select id from public.bom_nodes where component_code='BC-NMC811-120AH'),
        (select id from public.organizations where slug='balticcell-t2'),
        'RECYCLED_CONTENT', 20.6500, 18.40, 7.20, 8.10,
        'evidence/nx840/balticcell-nmc811-recycled-2026.json',
        '{"eu_2031_targets_met":true,"cobalt_min_16pct":true,"lithium_min_6pct":true,"nickel_min_6pct":true,"oecd_due_diligence":"PASS"}'::jsonb,
        '${userIds['balticcell-t2']}'
      ),
      (
        (select id from public.product_passports where passport_code='EU-BAT-2027-NX840'),
        (select id from public.bom_nodes where component_code='RC-NMC811-AUX'),
        (select id from public.organizations where slug='rhinecell-t2'),
        'RECYCLED_CONTENT', 23.1000, 21.00, 8.40, 9.50,
        'evidence/nx840/rhinecell-aux-recycled-2026.json',
        '{"eu_2031_targets_met":true,"hydro_smelting":true,"oecd_due_diligence":"PASS"}'::jsonb,
        '${userIds['rhinecell-t2']}'
      ),
      (
        (select id from public.product_passports where passport_code='EU-BAT-2027-NX840'),
        (select id from public.bom_nodes where component_code='HL-BMS-RTOS-42'),
        (select id from public.organizations where slug='helios-bms-t3'),
        'CARBON_FOOTPRINT', 18.2500, null, null, null,
        'evidence/nx840/helios-bms-pcb-lca.json',
        '{"pcb_layers":8,"rohs_compliant":true,"reach_svhc_free":true}'::jsonb,
        '${userIds['helios-bms-t3']}'
      ),
      (
        (select id from public.product_passports where passport_code='EU-IOT-2026-GW910'),
        (select id from public.bom_nodes where component_code='GW910-UNIT'),
        (select id from public.organizations where slug='nordvolt-oem'),
        'DUE_DILIGENCE', 42.8000, null, null, null,
        'evidence/gw910/cra-conformity-module-h.pdf',
        '{"cra_class":"Important_Class_II","en_303_645":true,"iec_62443_4_2":"SL2"}'::jsonb,
        '${userIds['nordvolt-oem']}'
      );
  `;

  dbQuery(seedSql);
  console.log('[seed] Organizations, Passports, BOM, Sealed Trade Secrets, and Hash-Chained Attestations seeded.');

  const signInRes = await fetch(`${ENDPOINT}/auth/sign-in/email`, {
    method: 'POST',
    headers: { apikey: API_KEY, 'content-type': 'application/json', origin: new URL(ENDPOINT).origin },
    body: JSON.stringify({ email: 'tier3-bms@helios-bms.example', password: DEMO_PASSWORD }),
  });
  const setCookie = signInRes.headers.getSetCookie?.() || [signInRes.headers.get('set-cookie')].filter(Boolean);
  const cookieHeader = setCookie.map((c) => c.split(';')[0]).join('; ');
  const tokRes = await fetch(`${ENDPOINT}/auth/token`, {
    headers: { apikey: API_KEY, cookie: cookieHeader, origin: new URL(ENDPOINT).origin },
  });
  const { token: heliosJwt } = await tokRes.json();

  const nodesRes = await fetch(`${ENDPOINT}/rest/bom_nodes?select=id,component_code`, {
    headers: { apikey: API_KEY, authorization: `Bearer ${heliosJwt}` },
  });
  const heliosNodes = await nodesRes.json();
  const bmsNode = heliosNodes.find((n) => n.component_code === 'HL-BMS-RTOS-42');
  const ocppNode = heliosNodes.find((n) => n.component_code === 'HL-OCPP-STACK-21');

  const bmsSbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    components: [
      { 'bom-ref': 'pkg-mbedtls', name: 'mbedtls', version: '3.5.1', purl: 'pkg:generic/mbedtls@3.5.1', licenses: [{ license: { id: 'Apache-2.0' } }] },
      { 'bom-ref': 'pkg-freertos', name: 'freertos-kernel', version: '10.5.1', purl: 'pkg:generic/freertos-kernel@10.5.1', licenses: [{ license: { id: 'MIT' } }] },
      { 'bom-ref': 'pkg-lwip', name: 'lwip', version: '2.1.3', purl: 'pkg:generic/lwip@2.1.3', licenses: [{ license: { id: 'BSD-3-Clause' } }] },
      { 'bom-ref': 'pkg-tinycbor', name: 'tinycbor', version: '0.6.0', purl: 'pkg:generic/tinycbor@0.6.0', licenses: [{ license: { id: 'MIT' } }] },
      { 'bom-ref': 'pkg-wolfboot', name: 'wolfboot', version: '2.1.0', purl: 'pkg:generic/wolfboot@2.1.0', licenses: [{ license: { id: 'GPL-3.0-only' } }] },
    ],
  };

  const ocppSbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    components: [
      { 'bom-ref': 'pkg-openssl', name: 'openssl', version: '3.3.2', purl: 'pkg:generic/openssl@3.3.2', licenses: [{ license: { id: 'Apache-2.0' } }] },
      { 'bom-ref': 'pkg-cjson', name: 'cjson', version: '1.7.18', purl: 'pkg:generic/cjson@1.7.18', licenses: [{ license: { id: 'MIT' } }] },
      { 'bom-ref': 'pkg-mongoose', name: 'mongoose', version: '7.14', purl: 'pkg:generic/mongoose@7.14', licenses: [{ license: { id: 'GPL-2.0-only' } }] },
    ],
  };

  for (const [node, sbom] of [
    [bmsNode, bmsSbom],
    [ocppNode, ocppSbom],
  ]) {
    const rpcRes = await fetch(`${ENDPOINT}/rest/rpc/ingest_cyclonedx_sbom`, {
      method: 'POST',
      headers: {
        apikey: API_KEY,
        authorization: `Bearer ${heliosJwt}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ p_bom_node_id: node.id, p_sbom: sbom, p_s3_key: null }),
    });
    const rpcBody = await rpcRes.json();
    if (!rpcRes.ok || !rpcBody?.ok) {
      throw new Error(`Seed SBOM ingest failed (${node.component_code}): HTTP ${rpcRes.status} ${JSON.stringify(rpcBody)}`);
    }
    console.log(`[seed] PG17 JSON_TABLE SBOM ingest (${node.component_code}):`, JSON.stringify(rpcBody));
  }

  dbQuery(`
    insert into public.vulnerability_alerts (
      passport_id, bom_node_id, sbom_package_id, cve_id, osv_id, severity, cvss_score,
      actively_exploited, summary, affected_purl, fixed_version, enisa_24h_deadline_at, cra_status, is_public_advisory
    ) values (
      (select id from public.product_passports where passport_code='EU-BAT-2027-NX840'),
      (select id from public.bom_nodes where component_code='HL-BMS-RTOS-42'),
      (select id from public.sbom_packages where pkg_name='mbedtls' limit 1),
      'CVE-2024-28960',
      'CVE-2024-28960',
      'HIGH',
      8.2,
      true,
      'PSA Crypto API mishandles shared memory across untrusted protection domains in Mbed TLS < 3.6.0 (CISA-ADP CVSS 3.1: 8.2 High; EU CRA Art. 14 demo scenario).',
      'pkg:generic/mbedtls@3.5.1',
      '3.6.0',
      now() + interval '23 hours',
      'OPEN_24H_CLOCK',
      true
    );
  `);
  console.log('[seed] Seeded active CRA vulnerability on Tier-3 BMS firmware (propagates 3 hops to NX-840 Pack).');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
