'use client';

import React, { useState } from 'react';
import { Shield, Terminal, XCircle, CheckCircle2, Play, Lock } from 'lucide-react';
import type { DemoRoleId, RlsProbeResponse, TraceLogEntry } from '@/lib/types';

interface Props {
  probe: RlsProbeResponse | null;
  activeRole: DemoRoleId;
  traces: TraceLogEntry[];
  onRunForgedAttack: () => Promise<{ blocked: boolean; status: number | string; message: string }>;
}

const RLS_POLICY_EXCERPT = `-- Enforced natively in Aurora PostgreSQL 17 (NOT filtered in JS)
create policy "secrets_select_own_supplier"
  on public.supplier_trade_secrets for select to authenticated
  using (supplier_org_id in (select private.my_org_ids()));

create policy "bom_select_auth"
  on public.bom_nodes for select to authenticated
  using (
    is_public_component = true
    or supplier_org_id in (select private.my_org_ids())
    or buyer_org_id in (select private.my_org_ids())
    or private.is_active_auditor_for_passport(passport_id)
  );`;

export function RlsProofDrawer({ probe, activeRole, traces, onRunForgedAttack }: Props) {
  const [attackResult, setAttackResult] = useState<{
    blocked: boolean;
    status: number | string;
    message: string;
  } | null>(null);
  const [attacking, setAttacking] = useState(false);

  async function handleAttack() {
    setAttacking(true);
    try {
      const res = await onRunForgedAttack();
      setAttackResult(res);
    } finally {
      setAttacking(false);
    }
  }

  return (
    <aside className="rounded-xl border border-slate-200 bg-slate-950 text-slate-100 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-5 py-3.5">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-emerald-400" />
          <h2 className="font-mono text-xs font-semibold uppercase tracking-wider text-slate-100">
            Live PostgreSQL 17 RLS Proof Inspector
          </h2>
        </div>
        <div className="flex items-center gap-2 font-mono text-[11px]">
          <span className="rounded bg-slate-800 px-2 py-0.5 text-emerald-300">
            current_user: {probe?.pg_current_user ?? '...'}
          </span>
          <span className="rounded bg-slate-800 px-2 py-0.5 text-sky-300">
            auth.uid(): {probe?.auth_uid ? `${probe.auth_uid.slice(0, 10)}...` : 'NULL'}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 p-5 lg:grid-cols-3">
        {/* Column 1: Live Table Row Visibility Matrix */}
        <div>
          <div className="mb-2 flex items-center justify-between">
            <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              1. Raw PostgREST Table Counts
            </span>
            <span className="font-mono text-[10px] text-slate-500">RPC rls_isolation_probe()</span>
          </div>

          {probe ? (
            <div className="space-y-1.5 font-mono text-xs">
              {[
                {
                  table: 'supplier_trade_secrets',
                  rows: probe.visible_counts.supplier_trade_secrets.rows,
                  mode: probe.visible_counts.supplier_trade_secrets.enforcement,
                  sensitive: true,
                },
                {
                  table: 'compliance_attestations',
                  rows: probe.visible_counts.compliance_attestations.rows,
                  mode: probe.visible_counts.compliance_attestations.enforcement,
                  sensitive: true,
                },
                {
                  table: 'sbom_packages',
                  rows: probe.visible_counts.sbom_packages.rows,
                  mode: probe.visible_counts.sbom_packages.enforcement,
                  sensitive: true,
                },
                {
                  table: 'bom_nodes',
                  rows: probe.visible_counts.bom_nodes,
                  mode: 'ASYMMETRIC_RLS',
                  sensitive: false,
                },
                {
                  table: 'organizations',
                  rows: probe.visible_counts.organizations,
                  mode: 'SCOPED_COUNTERPARTY',
                  sensitive: false,
                },
              ].map((row) => (
                <div
                  key={row.table}
                  className="flex items-center justify-between rounded border border-slate-800 bg-slate-900/90 px-3 py-2"
                >
                  <div className="flex items-center gap-2">
                    <Lock className={`h-3 w-3 ${row.rows === 0 ? 'text-amber-400' : 'text-emerald-400'}`} />
                    <span className="text-slate-200">{row.table}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                        row.rows === 0
                          ? 'bg-amber-500/20 text-amber-300'
                          : 'bg-emerald-500/20 text-emerald-300'
                      }`}
                    >
                      {row.rows} row{row.rows === 1 ? '' : 's'}
                    </span>
                    <span className="text-[10px] text-slate-400">{row.mode}</span>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="font-mono text-xs text-slate-500">Probing Postgres RLS...</div>
          )}
        </div>

        {/* Column 2: Active SQL Policy & Live Adversarial Write Attack Test */}
        <div className="flex flex-col justify-between gap-3">
          <div>
            <div className="mb-2 flex items-center justify-between">
              <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                2. Enforced SQL Policy &amp; Forged Attack Test
              </span>
            </div>
            <pre className="overflow-x-auto rounded border border-slate-800 bg-slate-900 p-2.5 font-mono text-[10.5px] leading-relaxed text-slate-300">
              {RLS_POLICY_EXCERPT}
            </pre>
          </div>

          <div className="rounded border border-slate-800 bg-slate-900/90 p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-[11px] text-slate-300">
                Simulate Cross-Tier Write Attack ({activeRole})
              </span>
              <button
                type="button"
                onClick={handleAttack}
                disabled={attacking}
                className="inline-flex items-center gap-1.5 rounded bg-red-600 px-2.5 py-1 font-mono text-[11px] font-semibold text-white hover:bg-red-500 disabled:opacity-50"
              >
                <Play className="h-3 w-3" />
                {attacking ? 'Probing...' : 'Attack Rival Row'}
              </button>
            </div>
            {attackResult && (
              <div
                className={`mt-2 flex items-start gap-2 rounded p-2 font-mono text-[11px] ${
                  attackResult.blocked
                    ? 'bg-emerald-950/80 text-emerald-300 border border-emerald-800/60'
                    : 'bg-red-950 text-red-300 border border-red-800'
                }`}
              >
                {attackResult.blocked ? (
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                ) : (
                  <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
                )}
                <div>
                  <div className="font-semibold">
                    {attackResult.blocked ? 'BLOCKED BY POSTGRESQL RLS' : 'UNEXPECTED ALLOW'} (HTTP {attackResult.status})
                  </div>
                  <div className="text-[10px] opacity-90">{attackResult.message}</div>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Column 3: Live PostgREST Wire Trace */}
        <div>
          <div className="mb-2 flex items-center justify-between">
            <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              3. Live PostgREST &amp; Better Auth Wire Trace
            </span>
            <Shield className="h-3.5 w-3.5 text-emerald-400" />
          </div>
          <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1 font-mono text-[10.5px]">
            {traces.length === 0 ? (
              <div className="text-slate-500">Waiting for live backend calls...</div>
            ) : (
              traces.slice(0, 12).map((t) => (
                <div
                  key={t.id}
                  className="rounded border border-slate-800 bg-slate-900/80 px-2.5 py-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-sky-300">
                      {t.method} {t.endpoint}
                    </span>
                    <span
                      className={`rounded px-1.5 py-0.2 text-[10px] font-bold ${
                        String(t.status).startsWith('2')
                          ? 'bg-emerald-500/20 text-emerald-300'
                          : 'bg-amber-500/20 text-amber-300'
                      }`}
                    >
                      {t.status}
                    </span>
                  </div>
                  <div className="mt-0.5 flex items-center justify-between text-[10px] text-slate-400">
                    <span>{t.summary}</span>
                    <span>{t.ts}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </aside>
  );
}
