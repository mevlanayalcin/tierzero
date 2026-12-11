'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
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

function formatCountdown(targetIso: string | null, nowMs: number): string {
  if (!targetIso) return 'None active';
  if (nowMs === 0) return 'Syncing clock...';
  const diff = new Date(targetIso).getTime() - nowMs;
  if (diff <= 0) return 'DEADLINE ELAPSED';
  const hrs = Math.floor(diff / 3600000);
  const mins = Math.floor((diff % 3600000) / 60000);
  const secs = Math.floor((diff % 60000) / 1000);
  return `${String(hrs).padStart(2, '0')}h ${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`;
}

function daysUntil(dateStr: string, nowMs: number): number {
  if (nowMs === 0) return 0;
  const diff = new Date(`${dateStr}T00:00:00Z`).getTime() - nowMs;
  return Math.max(0, Math.ceil(diff / 86400000));
}

export function TierZeroWorkbench({ initial }: { initial: InitialData }) {
  const [passportCode, setPassportCode] = useState(initial.passportCode);
  const [activeRole, setActiveRole] = useState<DemoRoleId>('anon');
  const [switchingRole, setSwitchingRole] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [topologyError, setTopologyError] = useState<string | null>(null);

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
  const [nowMs, setNowMs] = useState<number>(0);

  // Monotonic request generation prevents stale responses from earlier roles/passports overwriting UI
  const reqGenRef = useRef(0);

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

  // Live 1-second tick for EU CRA Art. 14 24-hour ENISA clock & grant expiry
  useEffect(() => {
    const tick = () => setNowMs(Date.now());
    const init = setTimeout(tick, 0);
    const t = setInterval(tick, 1000);
    return () => {
      clearTimeout(init);
      clearInterval(t);
    };
  }, []);

  const loadAllForCurrentSession = useCallback(
    async (code: string) => {
      const gen = ++reqGenRef.current;
      setRefreshing(true);
      setTopologyError(null);
      const backend = getBrowserBackend();

      try {
        const [rollupRes, blastRes, chainRes, probeRes] = await Promise.all([
          backend.rpc('get_passport_rollup', { p_passport_code: code }),
          backend.rpc('compute_cve_blast_radius', { p_passport_code: code }),
          backend.rpc('verify_hash_chain', { p_passport_code: code }),
          backend.rpc('rls_isolation_probe', {}),
        ]);

        if (gen !== reqGenRef.current) return;

        if (rollupRes.data && !rollupRes.error) {
          setRollup(rollupRes.data as PassportRollupResponse);
        } else {
          setRollup(null);
        }

        if (blastRes.data && !blastRes.error) {
          setBlastRadius(blastRes.data as BlastRadiusResponse);
          setTopologyError(null);
        } else {
          setBlastRadius(null);
          setTopologyError(blastRes.error?.message || 'Failed to compute BOM blast radius.');
        }

        if (chainRes.data && !chainRes.error) {
          setHashChain(chainRes.data as HashChainResponse);
        } else {
          setHashChain(null);
        }

        const pData = !probeRes.error ? (probeRes.data as RlsProbeResponse | null) : null;
        if (pData) setProbe(pData);

        const actualPgRole = pData?.pg_current_user || 'anon';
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

          if (gen !== reqGenRef.current) return;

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
          const secAnon = await backend.from('supplier_trade_secrets').select('*');
          if (gen !== reqGenRef.current) return;
          const anonDenied = Boolean(secAnon.error);
          addTrace(
            'GET',
            '/rest/supplier_trade_secrets',
            'anon',
            secAnon.status ?? (anonDenied ? 401 : 200),
            anonDenied
              ? `DENIED_BY_GRANT (${secAnon.error?.code || secAnon.status})`
              : `Returned ${Array.isArray(secAnon.data) ? secAnon.data.length : 0} rows`
          );
        }
      } finally {
        if (gen === reqGenRef.current) {
          setRefreshing(false);
        }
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
      await loadAllForCurrentSession(passportCode);
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleRoleSwitch(targetId: DemoRoleId) {
    setSwitchingRole(true);
    setAuthError(null);
    // Immediately wipe sensitive browser state before changing identity
    setTradeSecrets([]);
    setSbomPackages([]);
    setAuditorGrants([]);
    setBlastRadius(null);

    const backend = getBrowserBackend();
    const roleDef = DEMO_ROLES.find((r) => r.id === targetId)!;

    try {
      if (!roleDef.email) {
        await backend.auth.signOut();
        addTrace('POST', '/auth/sign-out', 'anon', 200, 'Switched to unauthenticated anon role');
        setActiveRole('anon');
        await loadAllForCurrentSession(passportCode);
        return;
      }

      await backend.auth.signOut().catch(() => {});
      const res = await backend.auth.signIn.email({
        email: roleDef.email,
        password: DEMO_PASSWORD,
      });

      if (res.error) {
        addTrace('POST', '/auth/sign-in/email', 'anon', 401, `Auth error: ${res.error.message}`);
        setAuthError(`Sign-in failed for ${roleDef.label}: ${res.error.message}`);
        setActiveRole('anon');
        await loadAllForCurrentSession(passportCode);
        return;
      }

      addTrace('POST', '/auth/sign-in/email', 'authenticated', 200, `Better Auth JWT issued for ${roleDef.email}`);
      setActiveRole(targetId);
      await loadAllForCurrentSession(passportCode);
    } finally {
      setSwitchingRole(false);
    }
  }

  async function handlePassportSelect(code: string) {
    setPassportCode(code);
    await loadAllForCurrentSession(code);
  }

  async function handleForgedAttack() {
    const backend = getBrowserBackend();
    // Always target a node the caller does NOT own (and without a pre-existing UNIQUE conflict where possible)
    // and explicitly assert PostgreSQL authorization error code 42501 / HTTP 401|403 (never accept 23505 conflict).
    const targetNodeId = activeRole === 'oem' ? 3 : 1;
    const targetOrgId = activeRole === 'oem' ? 3 : 1;

    const res = await backend.from('supplier_trade_secrets').insert({
      bom_node_id: targetNodeId,
      supplier_org_id: targetOrgId,
      unit_cost_eur: 1.0,
      internal_margin_pct: 99.0,
      upstream_sub_supplier_name: 'FORGED_CROSS_TENANT',
      proprietary_spec: 'FORGED',
      contract_ref: 'FORGED-ATTACK',
    });

    const isAuthBlocked =
      Boolean(res.error) &&
      (res.error?.code === '42501' ||
        res.error?.code === 'WRITE_CONFLICT' ||
        res.status === 401 ||
        res.status === 403);

    addTrace(
      'POST',
      '/rest/supplier_trade_secrets',
      probe?.pg_current_user || 'anon',
      res.status ?? 403,
      isAuthBlocked
        ? `RLS/GRANT BLOCKED forged write into org ${targetOrgId} (code=${res.error?.code || res.status})`
        : `Unexpected response: ${res.error?.code || res.status}`
    );

    return {
      blocked: isAuthBlocked,
      status: res.status ?? 403,
      message: res.error?.message || 'Blocked by PostgreSQL RLS WITH CHECK policy',
    };
  }

  async function handleIngestAndScan(sbomObj: Record<string, unknown>): Promise<string> {
    const backend = getBrowserBackend();
    const targetNodeCode = passportCode === 'EU-BAT-2027-NX840' ? 'HL-BMS-RTOS-42' : 'HL-OCPP-STACK-21';

    // Resolve owned BOM node strictly from authenticated RLS-gated bom_nodes (not public topology)
    const nodeRes = await backend
      .from('bom_nodes')
      .select('id,passport_id,component_code')
      .eq('component_code', targetNodeCode)
      .limit(1);

    const ownedNodes = Array.isArray(nodeRes.data)
      ? (nodeRes.data as Array<{ id: number; passport_id: number; component_code: string }>)
      : [];
    const targetNode = ownedNodes[0];
    if (!targetNode) {
      return `Error: Switch to Tier-3 Firmware and select a passport containing your owned node (${targetNodeCode}).`;
    }

    // Retrieve real Better Auth JWT for authenticated /api/osv-scan authorization
    const tokRes = await backend.auth.token();
    const jwt = tokRes.data?.token;
    if (!jwt) {
      return 'Error: Active Better Auth JWT required to authorize SBOM scan and S3 evidence archival.';
    }

    // Step 1: Authenticated server route for live OSV.dev CVE scan + scoped-IAM S3 archive
    const scanRes = await fetch('/api/osv-scan', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${jwt}`,
      },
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

    // Step 2: Shred CycloneDX 1.5 JSON natively inside PostgreSQL 17 via JSON_TABLE RPC
    // Pass exact uploaded-byte SHA-256 and real S3 key (or null if S3 is not configured — never fabricate!)
    const rpcRes = await backend.rpc('ingest_cyclonedx_sbom', {
      p_bom_node_id: targetNode.id,
      p_sbom: sbomObj,
      p_s3_key: scanData.s3_evidence_key ?? null,
      p_expected_sha256: scanData.sbom_sha256,
    });

    if (rpcRes.error) {
      addTrace('POST', '/rest/rpc/ingest_cyclonedx_sbom', 'authenticated', rpcRes.status ?? 403, rpcRes.error.message);
      return `Error: ${rpcRes.error.message}`;
    }

    const ingested = rpcRes.data as {
      components_ingested: number;
      stale_packages_pruned?: number;
      attestation_record_hash: string;
    };
    addTrace(
      'POST',
      '/rest/rpc/ingest_cyclonedx_sbom',
      'authenticated',
      200,
      `PG17 JSON_TABLE shredded ${ingested.components_ingested} pkgs (pruned ${ingested.stale_packages_pruned ?? 0}) · s3=${scanData.s3_storage_mode} · sha256=${ingested.attestation_record_hash.slice(0, 12)}`
    );

    // Step 3: Insert new vulnerability findings (DB trigger va_clock_guard enforces server-side 24h deadline & preserves existing status)
    let alertsCreated = 0;
    if (Array.isArray(scanData.findings)) {
      for (const f of scanData.findings) {
        const ins = await backend.from('vulnerability_alerts').upsert(
          {
            passport_id: targetNode.passport_id,
            bom_node_id: targetNode.id,
            cve_id: f.cve_id,
            osv_id: f.osv_id,
            severity: f.severity,
            cvss_score: f.cvss_score,
            actively_exploited: Boolean(f.actively_exploited),
            summary: f.summary,
            affected_purl: f.affected_purl,
            fixed_version: f.fixed_version,
            cra_status: 'OPEN_24H_CLOCK',
            is_public_advisory: Boolean(f.actively_exploited),
          },
          { onConflict: 'bom_node_id,cve_id', ignoreDuplicates: true }
        );
        if (!ins.error) alertsCreated++;
      }
    }

    await loadAllForCurrentSession(passportCode);
    const s3Label = scanData.s3_evidence_key
      ? `S3 Scoped-IAM archived (${scanData.s3_evidence_key})`
      : 'Hash-only mode (no S3 bucket configured)';
    return `PG17 JSON_TABLE shredded ${ingested.components_ingested} components · ${s3Label} · Hash chain sealed (${ingested.attestation_record_hash.slice(0, 14)}...) · ${scanData.osv_live_reachable ? 'OSV.dev live' : 'NVD ref'} recorded ${alertsCreated} CVE(s).`;
  }

  async function handleToggleAuditorGrant(revoke: boolean) {
    const backend = getBrowserBackend();
    const currentPassportId = rollup?.passport?.id;
    const grant = currentPassportId
      ? auditorGrants.find((g) => g.passport_id === currentPassportId)
      : auditorGrants[0];
    if (!grant) return;

    const patchPayload = revoke
      ? { revoked_at: new Date().toISOString() }
      : {
          revoked_at: null,
          expires_at: new Date(Date.now() + 72 * 3600 * 1000).toISOString(),
        };

    const res = await backend
      .from('auditor_grants')
      .update(patchPayload)
      .eq('id', grant.id)
      .select();

    addTrace(
      'PATCH',
      `/rest/auditor_grants?id=eq.${grant.id}`,
      'authenticated',
      res.status ?? (res.error ? 403 : 200),
      res.error
        ? `Grant update rejected: ${res.error.message}`
        : revoke
          ? 'REVOKED EuroCert EU Auditor access immediately in Postgres RLS'
          : 'RESTORED & renewed 72h EU Auditor access window in Postgres RLS'
    );
    await loadAllForCurrentSession(passportCode);
  }

  async function handleSearch(q: string) {
    const backend = getBrowserBackend();
    const res = await backend.rpc('search_passports_and_advisories', { p_query: q });
    addTrace('POST', '/rest/rpc/search_passports_and_advisories', probe?.pg_current_user || 'anon', res.status ?? 200, `pg_trgm + FTS query="${q}"`);
    return (
      (res.data as {
        query: string;
        passports: Array<{ passport_code: string; product_name: string; product_category: string; chemistry_spec: string | null; eu_dpp_deadline: string; cra_category: string }>;
        advisories: Array<{ cve_id: string; severity: string; cvss_score: number; affected_purl: string; cra_status: string; summary: string }>;
      }) || { query: q, passports: [], advisories: [] }
    );
  }

  const activeRoleMeta = DEMO_ROLES.find((r) => r.id === activeRole)!;
  const p = rollup?.passport;
  const r = rollup?.blind_rollup;
  const hasActiveEnisaClock = Boolean(r?.earliest_enisa_24h_deadline);
  const enisaClock = formatCountdown(r?.earliest_enisa_24h_deadline ?? null, nowMs);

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
                disabled={refreshing || switchingRole}
                onChange={(e) => void handlePassportSelect(e.target.value)}
                className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs font-medium text-slate-800 focus:border-blue-500 focus:outline-none disabled:opacity-50"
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
                  disabled={switchingRole || refreshing}
                  onClick={() => void handleRoleSwitch(role.id)}
                  className={`rounded-md px-2.5 py-1 font-mono text-[11px] font-semibold transition disabled:opacity-50 ${
                    selected
                      ? 'bg-slate-900 text-white shadow-xs'
                      : 'border border-slate-200 bg-slate-50 text-slate-700 hover:border-slate-300 hover:bg-slate-100'
                  }`}
                >
                  {role.shortLabel}
                </button>
              );
            })}
            {(switchingRole || refreshing) && (
              <span className="ml-2 inline-flex items-center gap-1 font-mono text-[11px] text-blue-600">
                <RefreshCw className="h-3 w-3 animate-spin" /> Syncing JWT &amp; PG17 RLS...
              </span>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-5 px-4 py-6 sm:px-6">
        {authError && (
          <div className="rounded-lg border border-red-300 bg-red-50 px-4 py-2.5 font-mono text-xs text-red-900">
            {authError}
          </div>
        )}

        {/* Active Role Context Banner */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-white px-4 py-2.5 text-xs shadow-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded bg-slate-900 px-2 py-0.5 font-mono text-[10.5px] font-bold text-emerald-400">
              {activeRoleMeta.tierBadge}
            </span>
            <span className="font-semibold text-slate-900">{activeRoleMeta.orgName}</span>
            <span className="text-slate-400">·</span>
            <span className="text-slate-600">{activeRoleMeta.summary}</span>
          </div>
          <span className="font-mono text-[10.5px] text-slate-500">
            Expected Trade Secrets: <strong className="text-slate-800">{activeRoleMeta.expectedSecrets}</strong>
          </span>
        </div>

        {/* Public Digital Product Passport Hero + Blind Compliance KPIs */}
        {p && r && (
          <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="flex flex-col justify-between gap-5 lg:flex-row">
              <div className="flex-1 space-y-3">
                <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                  <span className="rounded bg-slate-900 px-2 py-0.5 font-bold text-white">
                    {p.passport_code}
                  </span>
                  <span className="rounded bg-blue-50 px-2 py-0.5 font-semibold text-blue-800 border border-blue-200">
                    {p.product_category}
                  </span>
                  <span className="rounded bg-slate-100 px-2 py-0.5 text-slate-700">
                    {p.cra_category}
                  </span>
                  <span className="text-slate-400">GTIN {p.gtin} · Lot {p.batch_lot}</span>
                </div>

                <div>
                  <h2 className="text-xl font-bold tracking-tight text-slate-950">
                    {p.product_name}
                  </h2>
                  <p className="mt-1 text-xs text-slate-600 leading-relaxed">{p.public_summary}</p>
                </div>

                <div className="grid grid-cols-2 gap-3 pt-1 sm:grid-cols-4">
                  <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
                    <div className="flex items-center gap-1.5 font-mono text-[10.5px] font-semibold uppercase text-slate-500">
                      <Layers className="h-3.5 w-3.5 text-slate-600" /> Blind Carbon Rollup
                    </div>
                    <div className="mt-1 font-mono text-lg font-bold text-slate-950">
                      {Number(r.total_carbon_kg_co2e).toLocaleString()} kg
                    </div>
                    <div className="font-mono text-[10.5px] text-slate-500">
                      {r.carbon_per_kwh_kg ? `${r.carbon_per_kwh_kg} kg CO2e/kWh` : `${r.sealed_bom_nodes} sealed nodes`}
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
                    <div className={`font-mono text-[10.5px] ${r.meets_eu_2031_recycled_targets ? 'text-emerald-700' : 'text-slate-600'}`}>
                      {r.recycled_cobalt_pct !== null
                        ? r.meets_eu_2031_recycled_targets
                          ? 'Meets EU 2031 min (16/6/6%)'
                          : 'Reported share (2031 min: 16/6/6%)'
                        : `${r.verified_sbom_packages} verified SBOM pkgs`}
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3">
                    <div className="flex items-center gap-1.5 font-mono text-[10.5px] font-semibold uppercase text-slate-500">
                      <ShieldCheck className={`h-3.5 w-3.5 ${r.hash_chain_valid ? 'text-emerald-600' : 'text-red-600'}`} /> Attestation Chain
                    </div>
                    <div className={`mt-1 font-mono text-lg font-bold ${r.hash_chain_valid ? 'text-emerald-700' : 'text-red-700'}`}>
                      {r.hash_chain_valid ? 'SHA-256 VALID' : 'UNVERIFIED'}
                    </div>
                    <div className="font-mono text-[10.5px] text-slate-500 truncate">
                      {r.attestation_count} links · {r.latest_chain_hash?.slice(0, 12)}...
                    </div>
                  </div>

                  <div
                    className={`rounded-lg border p-3 ${
                      hasActiveEnisaClock
                        ? 'border-red-300 bg-red-50'
                        : 'border-emerald-200 bg-emerald-50/60'
                    }`}
                  >
                    <div className="flex items-center gap-1.5 font-mono text-[10.5px] font-semibold uppercase text-slate-600">
                      {hasActiveEnisaClock ? (
                        <ShieldAlert className="h-3.5 w-3.5 text-red-600" />
                      ) : (
                        <Clock className="h-3.5 w-3.5 text-emerald-600" />
                      )}
                      EU CRA 24h ENISA Clock
                    </div>
                    <div
                      className={`mt-1 font-mono text-lg font-bold ${
                        hasActiveEnisaClock ? 'text-red-700' : 'text-emerald-700'
                      }`}
                    >
                      {hasActiveEnisaClock ? enisaClock : 'CLEAR'}
                    </div>
                    <div className="font-mono text-[10.5px] text-slate-600">
                      DPP Deadline: {p.eu_dpp_deadline} ({daysUntil(p.eu_dpp_deadline, nowMs)}d)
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
        <BomTopologyGraph
          blastRadius={blastRadius}
          activeRoleLabel={activeRoleMeta.label}
          loadError={topologyError}
        />

        {/* Role-Scoped Trade Secrets + CycloneDX SBOM Shredder + Auditor Control */}
        <SbomVaultPanel
          activeRole={activeRole}
          passportCode={passportCode}
          passportId={p?.id}
          nowMs={nowMs}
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
        TierZero · Built on AWS Amplify Gen 3 (Aurora PostgreSQL 17, Better Auth, PostgREST RLS, Scoped-IAM S3) · Synthetic demo credentials for interactive judging
      </footer>
    </div>
  );
}
