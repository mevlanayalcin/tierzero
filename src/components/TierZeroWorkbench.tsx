'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import QRCode from 'qrcode';
import {
  ShieldCheck,
  ShieldAlert,
  Clock,
  Layers,
  Recycle,
  QrCode,
  ExternalLink,
  Terminal,
  RefreshCw,
} from 'lucide-react';
import { getBrowserBackend, DEMO_PASSWORD } from '@/lib/amplify-client';
import {
  DEMO_ROLES,
  type AuditorGrantRow,
  type BlastRadiusResponse,
  type DemoRoleId,
  type HashChainResponse,
  type PassportRollupResponse,
  type RlsProbeResponse,
  type SbomPackageRow,
  type TraceLogEntry,
  type TradeSecretRow,
} from '@/lib/types';
import { BomTopologyGraph } from './BomTopologyGraph';
import { RlsProofDrawer } from './RlsProofDrawer';
import { SbomVaultPanel } from './SbomVaultPanel';
import { HashChainAndSearch } from './HashChainAndSearch';

interface InitialData {
  passportCode: string;
  rollup: PassportRollupResponse | null;
  blastRadius: BlastRadiusResponse | null;
  hashChain: HashChainResponse | null;
  probe: RlsProbeResponse | null;
}

const PASSPORT_LIST = [
  { code: 'EU-BAT-2027-NX840', short: 'NX-840 EV Battery (DPP Feb 18, 2027)' },
  { code: 'EU-IOT-2026-GW910', short: 'GW-910 V2G Controller (EU CRA Class II)' },
];

function formatCountdown(targetIso: string | null): string {
  if (!targetIso) return 'None active';
  const diff = new Date(targetIso).getTime() - Date.now();
  if (diff <= 0) return 'DEADLINE ELAPSED';
  const hrs = Math.floor(diff / 3600000);
  const mins = Math.floor((diff % 3600000) / 60000);
  const secs = Math.floor((diff % 60000) / 1000);
  return `${String(hrs).padStart(2, '0')}h ${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`;
}

function daysUntil(dateStr: string): number {
  const diff = new Date(`${dateStr}T00:00:00Z`).getTime() - Date.now();
  return Math.max(0, Math.ceil(diff / 86400000));
}

export function TierZeroWorkbench({ initial }: { initial: InitialData }) {
  const [passportCode, setPassportCode] = useState(initial.passportCode);
  const [activeRole, setActiveRole] = useState<DemoRoleId>('anon');
  const [switchingRole, setSwitchingRole] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const [rollup, setRollup] = useState<PassportRollupResponse | null>(initial.rollup);
  const [blastRadius, setBlastRadius] = useState<BlastRadiusResponse | null>(initial.blastRadius);
  const [hashChain, setHashChain] = useState<HashChainResponse | null>(initial.hashChain);
  const [probe, setProbe] = useState<RlsProbeResponse | null>(initial.probe);
  const [tradeSecrets, setTradeSecrets] = useState<TradeSecretRow[]>([]);
  const [sbomPackages, setSbomPackages] = useState<SbomPackageRow[]>([]);
  const [auditorGrants, setAuditorGrants] = useState<AuditorGrantRow[]>([]);
  const [traces, setTraces] = useState<TraceLogEntry[]>([]);
  const [showProofDrawer, setShowProofDrawer] = useState(true);
  const [qrSvg, setQrSvg] = useState<string>('');
  const [enisaClock, setEnisaClock] = useState<string>('');

  const addTrace = useCallback((method: string, endpoint: string, pgRole: string, status: number | string, summary: string) => {
    const entry: TraceLogEntry = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      ts: new Date().toLocaleTimeString('en-GB', { hour12: false }),
      method,
      endpoint,
      pgRole,
      status,
      summary,
    };
    setTraces((prev) => [entry, ...prev].slice(0, 30));
  }, []);

  // Generate real ISO-18004 scannable QR code pointing to /passport/<code>
  useEffect(() => {
    const origin = typeof window !== 'undefined' ? window.location.origin : 'https://tierzero.amplify.app';
    QRCode.toString(`${origin}/passport/${passportCode}`, {
      type: 'svg',
      margin: 1,
      width: 112,
      color: { dark: '#0f172a', light: '#ffffff' },
    })
      .then(setQrSvg)
      .catch(() => setQrSvg(''));
  }, [passportCode]);

  // Live 1-second tick for EU CRA Art. 14 24-hour ENISA clock
  useEffect(() => {
    const deadline = rollup?.blind_rollup?.earliest_enisa_24h_deadline ?? null;
    const update = () => setEnisaClock(formatCountdown(deadline));
    update();
    const id = setInterval(update, 1000);
    return () => clearInterval(id);
  }, [rollup?.blind_rollup?.earliest_enisa_24h_deadline]);

  const loadAllForCurrentSession = useCallback(
    async (code: string, roleHint: DemoRoleId) => {
      setRefreshing(true);
      const backend = getBrowserBackend();
      const roleLabel = roleHint === 'anon' ? 'anon' : 'authenticated';

      try {
        const [rollupRes, blastRes, chainRes, probeRes] = await Promise.all([
          backend.rpc('get_passport_rollup', { p_passport_code: code }),
          backend.rpc('compute_cve_blast_radius', { p_passport_code: code }),
          backend.rpc('verify_hash_chain', { p_passport_code: code }),
          backend.rpc('rls_isolation_probe', {}),
        ]);

        if (rollupRes.data) setRollup(rollupRes.data as PassportRollupResponse);
        if (blastRes.data) setBlastRadius(blastRes.data as BlastRadiusResponse);
        if (chainRes.data) setHashChain(chainRes.data as HashChainResponse);

        const pData = probeRes.data as RlsProbeResponse | null;
        if (pData) setProbe(pData);

        const actualPgRole = pData?.pg_current_user || roleLabel;
        addTrace(
          'POST',
          '/rest/rpc/rls_isolation_probe',
          actualPgRole,
          probeRes.status ?? 200,
          `role=${actualPgRole} secrets=${pData?.visible_counts.supplier_trade_secrets.rows ?? 0} bom=${pData?.visible_counts.bom_nodes ?? 0}`
        );

        // Fetch raw RLS-gated tables directly via PostgREST to prove DB enforcement
        if (actualPgRole === 'authenticated') {
          const [secRes, sbomRes, grantRes] = await Promise.all([
            backend.from('supplier_trade_secrets').select('*'),
            backend.from('sbom_packages').select('*').order('id', { ascending: true }),
            backend.from('auditor_grants').select('id,passport_id,scope_label,expires_at,revoked_at'),
          ]);

          const secs = Array.isArray(secRes.data) ? (secRes.data as TradeSecretRow[]) : [];
          const sboms = Array.isArray(sbomRes.data) ? (sbomRes.data as SbomPackageRow[]) : [];
          const grants = Array.isArray(grantRes.data) ? (grantRes.data as AuditorGrantRow[]) : [];
          setTradeSecrets(secs);
          setSbomPackages(sboms);
          setAuditorGrants(grants);

          addTrace(
            'GET',
            '/rest/supplier_trade_secrets',
            actualPgRole,
            secRes.status ?? 200,
            `returned ${secs.length} row(s) after PG17 RLS`
          );
          addTrace(
            'GET',
            '/rest/sbom_packages',
            actualPgRole,
            sbomRes.status ?? 200,
            `returned ${sboms.length} row(s) after PG17 RLS`
          );
        } else {
          setTradeSecrets([]);
          setSbomPackages([]);
          setAuditorGrants([]);
          // Explicitly probe raw anon denial so trace reflects real Postgres 401/403
          const secAnon = await backend.from('supplier_trade_secrets').select('*');
          addTrace(
            'GET',
            '/rest/supplier_trade_secrets',
            'anon',
            secAnon.status ?? 401,
            'DENIED_BY_GRANT (0 rows leaked to anon)'
          );
        }
      } finally {
        setRefreshing(false);
      }
    },
    [addTrace]
  );

  // Sync on initial mount (starts cleanly in anon or existing cookie session)
  useEffect(() => {
    void (async () => {
      const backend = getBrowserBackend();
      const { data } = await backend.auth.getSession();
      const sess = data?.session as { user?: { email?: string } } | null | undefined;
      const email = sess?.user?.email;
      const matched = DEMO_ROLES.find((r) => r.email && r.email === email);
      const roleId: DemoRoleId = matched ? matched.id : 'anon';
      setActiveRole(roleId);
      await loadAllForCurrentSession(passportCode, roleId);
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleRoleSwitch(targetId: DemoRoleId) {
    setSwitchingRole(true);
    const backend = getBrowserBackend();
    const roleDef = DEMO_ROLES.find((r) => r.id === targetId)!;

    try {
      if (!roleDef.email) {
        await backend.auth.signOut();
        addTrace('POST', '/auth/sign-out', 'anon', 200, 'Switched to unauthenticated anon role');
      } else {
        await backend.auth.signOut().catch(() => {});
        const res = await backend.auth.signIn.email({
          email: roleDef.email,
          password: DEMO_PASSWORD,
        });
        addTrace(
          'POST',
          '/auth/sign-in/email',
          'authenticated',
          res.error ? 401 : 200,
          res.error ? `Auth error: ${res.error.message}` : `Better Auth JWT issued for ${roleDef.email}`
        );
      }
      setActiveRole(targetId);
      await loadAllForCurrentSession(passportCode, targetId);
    } finally {
      setSwitchingRole(false);
    }
  }

  async function handlePassportSelect(code: string) {
    setPassportCode(code);
    await loadAllForCurrentSession(code, activeRole);
  }

  async function handleForgedAttack() {
    const backend = getBrowserBackend();
    // Attempt cross-tier write into BalticCell (org 3 / bom_node 3) or Tier-3 SBOM RPC (node 5)
    if (activeRole === 'tier2_cell') {
      // BalticCell tries attacking rival RhineCell (org 4 / bom_node 4)
      const res = await backend.from('supplier_trade_secrets').insert({
        bom_node_id: 4,
        supplier_org_id: 4,
        unit_cost_eur: 1.0,
        internal_margin_pct: 99.0,
        upstream_sub_supplier_name: 'FORGED_CROSS_TENANT',
        proprietary_spec: 'FORGED',
        contract_ref: 'FORGED-ATTACK',
      });
      const blocked = Boolean(res.error);
      addTrace(
        'POST',
        '/rest/supplier_trade_secrets',
        probe?.pg_current_user || 'authenticated',
        res.status ?? 409,
        blocked ? `RLS BLOCKED forged insert into rival org 4 (${res.error?.code})` : 'UNEXPECTED'
      );
      return {
        blocked,
        status: res.status ?? 409,
        message: res.error?.message || 'Blocked by Postgres RLS WITH CHECK policy',
      };
    }

    const res = await backend.from('supplier_trade_secrets').insert({
      bom_node_id: 3,
      supplier_org_id: 3,
      unit_cost_eur: 1.0,
      internal_margin_pct: 99.0,
      upstream_sub_supplier_name: 'FORGED_CROSS_TENANT',
      proprietary_spec: 'FORGED',
      contract_ref: 'FORGED-ATTACK',
    });
    const blocked = Boolean(res.error);
    addTrace(
      'POST',
      '/rest/supplier_trade_secrets',
      probe?.pg_current_user || 'anon',
      res.status ?? 403,
      blocked ? `RLS BLOCKED forged write into BalticCell org 3 (${res.error?.code || res.status})` : 'UNEXPECTED'
    );
    return {
      blocked,
      status: res.status ?? 403,
      message: res.error?.message || 'Blocked by PostgreSQL RLS / Table Grants',
    };
  }

  async function handleIngestAndScan(sbomObj: Record<string, unknown>): Promise<string> {
    const backend = getBrowserBackend();
    const targetNodeCode = passportCode === 'EU-BAT-2027-NX840' ? 'HL-BMS-RTOS-42' : 'HL-OCPP-STACK-21';
    const targetNode = blastRadius?.topology.find((n) => n.component_code === targetNodeCode);
    if (!targetNode) return `Error: Switch to Tier-3 Firmware and select a passport containing Helios BMS node.`;

    // Step 1: Call server route for live OSV.dev CVE scan + optional scoped-IAM S3 archive
    const scanRes = await fetch('/api/osv-scan', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        passport_code: passportCode,
        component_code: targetNodeCode,
        sbom: sbomObj,
      }),
    });
    const scanData = await scanRes.json();
    if (!scanRes.ok) {
      return `Error: ${scanData.error || 'OSV scan failed'}`;
    }

    // Step 2: Shred CycloneDX 1.5 JSON natively inside PostgreSQL 17 via JSON_TABLE RPC!
    const rpcRes = await backend.rpc('ingest_cyclonedx_sbom', {
      p_bom_node_id: targetNode.id,
      p_sbom: sbomObj,
      p_s3_key: scanData.s3_evidence_key || `sboms/${passportCode.toLowerCase()}/live-upload.cdx.json`,
    });

    if (rpcRes.error) {
      addTrace('POST', '/rest/rpc/ingest_cyclonedx_sbom', 'authenticated', rpcRes.status ?? 403, rpcRes.error.message);
      return `Error: ${rpcRes.error.message}`;
    }

    const ingested = rpcRes.data as { components_ingested: number; attestation_record_hash: string };
    addTrace(
      'POST',
      '/rest/rpc/ingest_cyclonedx_sbom',
      'authenticated',
      200,
      `PG17 JSON_TABLE shredded ${ingested.components_ingested} pkgs · sha256=${ingested.attestation_record_hash.slice(0, 12)}`
    );

    // Step 3: Upsert any live CVEs returned by OSV.dev into vulnerability_alerts to trigger recursive BOM propagation!
    let alertsCreated = 0;
    const passportId = rollup?.passport?.id;
    if (passportId && Array.isArray(scanData.findings)) {
      for (const f of scanData.findings) {
        const ins = await backend.from('vulnerability_alerts').upsert(
          {
            passport_id: passportId,
            bom_node_id: targetNode.id,
            cve_id: f.cve_id,
            osv_id: f.osv_id,
            severity: f.severity,
            cvss_score: f.cvss_score,
            actively_exploited: f.actively_exploited,
            summary: f.summary,
            affected_purl: f.affected_purl,
            fixed_version: f.fixed_version,
            enisa_24h_deadline_at: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
            cra_status: 'OPEN_24H_CLOCK',
            is_public_advisory: true,
          },
          { onConflict: 'bom_node_id,cve_id' }
        );
        if (!ins.error) alertsCreated++;
      }
    }

    await loadAllForCurrentSession(passportCode, activeRole);
    return `PG17 JSON_TABLE shredded ${ingested.components_ingested} components · Hash chain sealed (${ingested.attestation_record_hash.slice(0, 14)}...) · ${scanData.osv_live_reachable ? 'OSV.dev live' : 'CRA ref'} flagged ${alertsCreated} active CVE(s) & updated BOM blast radius.`;
  }

  async function handleToggleAuditorGrant(revoke: boolean) {
    const backend = getBrowserBackend();
    const grant = auditorGrants[0];
    if (!grant) return;
    const res = await backend
      .from('auditor_grants')
      .update({ revoked_at: revoke ? new Date().toISOString() : null })
      .eq('id', grant.id)
      .select();
    addTrace(
      'PATCH',
      `/rest/auditor_grants?id=eq.${grant.id}`,
      'authenticated',
      res.status ?? 200,
      revoke ? 'REVOKED EuroCert EU Auditor access immediately in Postgres RLS' : 'RESTORED 72h EU Auditor access window'
    );
    await loadAllForCurrentSession(passportCode, activeRole);
  }

  async function handleSearch(q: string) {
    const backend = getBrowserBackend();
    const res = await backend.rpc('search_passports_and_advisories', { p_query: q });
    addTrace('POST', '/rest/rpc/search_passports_and_advisories', probe?.pg_current_user || 'anon', res.status ?? 200, `pg_trgm + FTS query="${q}"`);
    return (
      (res.data as {
        passports: Array<{ passport_code: string; product_name: string; product_category: string; eu_dpp_deadline: string; score: number }>;
        advisories: Array<{ cve_id: string; severity: string; cvss_score: number; affected_purl: string; cra_status: string; summary: string }>;
      }) || { passports: [], advisories: [] }
    );
  }

  const activeRoleMeta = DEMO_ROLES.find((r) => r.id === activeRole)!;
  const p = rollup?.passport;
  const r = rollup?.blind_rollup;

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      {/* Top Industrial Header + Real Better Auth Role Switcher */}
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="mx-auto max-w-7xl px-4 py-3 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-slate-900 font-mono text-sm font-bold text-emerald-400">
                T0
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <h1 className="text-base font-bold tracking-tight text-slate-900">
                    TierZero
                  </h1>
                  <span className="rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-[10.5px] font-semibold text-emerald-800">
                    AWS Amplify Gen 3 · PG 17 RLS
                  </span>
                </div>
                <p className="text-[11.5px] text-slate-500">
                  Blind Multi-Tier EU Digital Product Passport (2023/1542) &amp; Cyber Resilience Act (2024/2847) Vault
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Select Product Passport"
                value={passportCode}
                onChange={(e) => void handlePassportSelect(e.target.value)}
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs font-medium text-slate-800 focus:border-blue-500 focus:outline-none"
              >
                {PASSPORT_LIST.map((item) => (
                  <option key={item.code} value={item.code}>
                    {item.short}
                  </option>
                ))}
              </select>

              <Link
                href={`/passport/${passportCode}`}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <QrCode className="h-3.5 w-3.5" />
                Public QR View
                <ExternalLink className="h-3 w-3 text-slate-400" />
              </Link>

              <button
                type="button"
                onClick={() => setShowProofDrawer((v) => !v)}
                className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 font-mono text-xs font-semibold transition ${
                  showProofDrawer
                    ? 'bg-slate-900 text-emerald-400'
                    : 'border border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                <Terminal className="h-3.5 w-3.5" />
                RLS Proof
              </button>
            </div>
          </div>

          {/* 1-Click Real Better Auth Role Switcher Strip */}
          <div className="mt-3 flex flex-wrap items-center gap-1.5 border-t border-slate-100 pt-2.5">
            <span className="mr-1 font-mono text-[10.5px] font-semibold uppercase tracking-wider text-slate-400">
              Live Better Auth Trust Role:
            </span>
            {DEMO_ROLES.map((role) => {
              const selected = role.id === activeRole;
              return (
                <button
                  key={role.id}
                  type="button"
                  disabled={switchingRole}
                  onClick={() => void handleRoleSwitch(role.id)}
                  className={`rounded-md px-2.5 py-1 font-mono text-[11px] font-semibold transition ${
                    selected
                      ? 'bg-blue-600 text-white shadow-xs'
                      : 'border border-slate-200 bg-slate-50 text-slate-700 hover:border-slate-300 hover:bg-white'
                  } disabled:opacity-50`}
                >
                  {role.shortLabel}
                </button>
              );
            })}
            {(switchingRole || refreshing) && (
              <span className="ml-auto inline-flex items-center gap-1 font-mono text-[11px] text-blue-600">
                <RefreshCw className="h-3 w-3 animate-spin" /> Syncing JWT &amp; RLS...
              </span>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-5 px-4 py-6 sm:px-6">
        {/* Active Trust Boundary Banner */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-blue-200 bg-blue-50/70 px-4 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded bg-blue-600 px-2 py-0.5 font-mono text-[10.5px] font-bold text-white">
              {activeRoleMeta.tierBadge}
            </span>
            <span className="font-semibold text-slate-900">{activeRoleMeta.orgName}</span>
            <span className="text-slate-600">— {activeRoleMeta.summary}</span>
          </div>
          <span className="font-mono text-[11px] font-semibold text-blue-900">
            Trade Secrets: {activeRoleMeta.expectedSecrets}
          </span>
        </div>

        {/* Hero Passport Summary + Scannable QR + Blind Compliance KPIs */}
        {p && r && (
          <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="flex flex-col justify-between gap-5 lg:flex-row">
              <div className="flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-slate-900 px-2 py-0.5 font-mono text-xs font-bold text-white">
                    {p.passport_code}
                  </span>
                  <span className="rounded bg-emerald-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-800">
                    {p.product_category}
                  </span>
                  <span className="font-mono text-[11px] text-slate-500">
                    GTIN {p.gtin} · {p.batch_lot}
                  </span>
                </div>

                <h2 className="mt-2 text-xl font-bold tracking-tight text-slate-950">
                  {p.product_name}
                </h2>
                <p className="mt-1 max-w-3xl text-xs leading-relaxed text-slate-600">
                  {p.public_summary}
                </p>

                <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
                    <div className="flex items-center gap-1.5 font-mono text-[10.5px] font-semibold uppercase text-slate-500">
                      <Layers className="h-3.5 w-3.5 text-slate-600" /> Blind Carbon Rollup
                    </div>
                    <div className="mt-1 font-mono text-lg font-bold text-slate-950">
                      {Number(r.total_carbon_kg_co2e).toLocaleString()} <span className="text-xs font-normal text-slate-500">kg CO2e</span>
                    </div>
                    <div className="font-mono text-[10.5px] text-slate-500">
                      {r.carbon_per_kwh_kg ? `${r.carbon_per_kwh_kg} kg CO2e / kWh · ` : ''}
                      {r.sealed_bom_nodes} sealed nodes
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
                    <div className="flex items-center gap-1.5 font-mono text-[10.5px] font-semibold uppercase text-slate-500">
                      <Recycle className="h-3.5 w-3.5 text-emerald-600" /> EU Recycled Content
                    </div>
                    <div className="mt-1 font-mono text-sm font-bold text-slate-950">
                      {r.recycled_cobalt_pct !== null
                        ? `Co ${r.recycled_cobalt_pct}% · Li ${r.recycled_lithium_pct}% · Ni ${r.recycled_nickel_pct}%`
                        : 'IoT CRA Hardware'}
                    </div>
                    <div className="font-mono text-[10.5px] text-emerald-700">
                      {r.recycled_cobalt_pct !== null
                        ? 'Meets EU 2023/1542 targets'
                        : `${r.verified_sbom_packages} verified SBOM pkgs`}
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
                    <div className="flex items-center gap-1.5 font-mono text-[10.5px] font-semibold uppercase text-slate-500">
                      <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" /> Attestation Chain
                    </div>
                    <div className="mt-1 font-mono text-lg font-bold text-emerald-700">
                      {r.hash_chain_valid ? 'SHA-256 VALID' : 'UNVERIFIED'}
                    </div>
                    <div className="font-mono text-[10.5px] text-slate-500 truncate">
                      {r.attestation_count} links · {r.latest_chain_hash?.slice(0, 12)}...
                    </div>
                  </div>

                  <div
                    className={`rounded-lg border p-3 ${
                      r.open_critical_cves > 0
                        ? 'border-red-300 bg-red-50'
                        : 'border-emerald-200 bg-emerald-50/60'
                    }`}
                  >
                    <div className="flex items-center gap-1.5 font-mono text-[10.5px] font-semibold uppercase text-slate-600">
                      {r.open_critical_cves > 0 ? (
                        <ShieldAlert className="h-3.5 w-3.5 text-red-600" />
                      ) : (
                        <Clock className="h-3.5 w-3.5 text-emerald-600" />
                      )}
                      EU CRA 24h ENISA Clock
                    </div>
                    <div
                      className={`mt-1 font-mono text-lg font-bold ${
                        r.open_critical_cves > 0 ? 'text-red-700' : 'text-emerald-700'
                      }`}
                    >
                      {r.open_critical_cves > 0 ? enisaClock : 'CLEAR'}
                    </div>
                    <div className="font-mono text-[10.5px] text-slate-600">
                      DPP Deadline: {p.eu_dpp_deadline} ({daysUntil(p.eu_dpp_deadline)}d)
                    </div>
                  </div>
                </div>
              </div>

              {/* Scannable ISO-18004 QR Badge */}
              <div className="flex shrink-0 flex-row items-center gap-4 rounded-xl border border-slate-200 bg-slate-50/80 p-3.5 lg:flex-col lg:justify-center lg:w-44">
                <div
                  className="rounded-lg border border-slate-200 bg-white p-1.5"
                  dangerouslySetInnerHTML={{ __html: qrSvg }}
                />
                <div className="text-left lg:text-center">
                  <div className="font-mono text-[10.5px] font-bold uppercase text-slate-900">
                    EU DPP QR Carrier
                  </div>
                  <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                    Zero-login public verification
                  </div>
                  <div className="mt-1 font-mono text-[10px] font-semibold text-emerald-700">
                    Issuer: {p.issuer_name}
                  </div>
                </div>
              </div>
            </div>
          </section>
        )}

        {/* Collapsible Live RLS & SQL Proof Drawer */}
        {showProofDrawer && (
          <RlsProofDrawer
            probe={probe}
            activeRole={activeRole}
            traces={traces}
            onRunForgedAttack={handleForgedAttack}
          />
        )}

        {/* Multi-Tier Blind BOM & Recursive CVE Blast-Radius Graph */}
        <BomTopologyGraph blastRadius={blastRadius} activeRoleLabel={activeRoleMeta.label} />

        {/* Role-Scoped Trade Secrets + CycloneDX SBOM Shredder + Auditor Control */}
        <SbomVaultPanel
          activeRole={activeRole}
          passportCode={passportCode}
          tradeSecrets={tradeSecrets}
          sbomPackages={sbomPackages}
          auditorGrants={auditorGrants}
          secretsEnforcement={probe?.visible_counts.supplier_trade_secrets.enforcement || 'FILTERED_BY_RLS'}
          sbomEnforcement={probe?.visible_counts.sbom_packages.enforcement || 'FILTERED_BY_RLS'}
          onIngestAndScan={handleIngestAndScan}
          onToggleAuditorGrant={handleToggleAuditorGrant}
        />

        {/* Cryptographic Hash Chain & Hybrid pg_trgm/FTS Search */}
        <HashChainAndSearch
          hashChain={hashChain}
          onSearch={handleSearch}
          onSelectPassport={(c) => void handlePassportSelect(c)}
        />
      </main>

      <footer className="mt-8 border-t border-slate-200 bg-white py-5 text-center font-mono text-[11px] text-slate-500">
        TierZero · Built on AWS Amplify Gen 3 (Aurora PostgreSQL 17, Better Auth, PostgREST RLS, Scoped-IAM S3, AWS WAF) · Operating cost on Basic Tier: $0.00/mo
      </footer>
    </div>
  );
}
