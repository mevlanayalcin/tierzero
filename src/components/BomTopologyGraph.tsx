'use client';

import React from 'react';
import { ShieldAlert, ShieldCheck, Lock, Eye, AlertTriangle, ArrowUpRight } from 'lucide-react';
import type { BlastRadiusResponse, TopologyNode } from '@/lib/types';

interface Props {
  blastRadius: BlastRadiusResponse | null;
  activeRoleLabel: string;
  loadError?: string | null;
}

const TIER_TITLES: Record<number, string> = {
  0: 'Tier-0 · OEM Finished Product',
  1: 'Tier-1 · Module Integrator',
  2: 'Tier-2 · Cell & Sub-Assembly',
  3: 'Tier-3 · Embedded BMS Firmware',
  4: 'Tier-4 · Sub-Component',
  5: 'Tier-5 · Raw Material',
};

export function BomTopologyGraph({ blastRadius, activeRoleLabel, loadError }: Props) {
  if (loadError) {
    return (
      <div className="rounded-lg border border-amber-300 bg-amber-50 p-6 text-sm text-amber-900">
        <div className="font-mono text-xs font-bold uppercase tracking-wider">
          Supply-Chain Topology Temporarily Unavailable
        </div>
        <p className="mt-1 text-xs">{loadError}</p>
      </div>
    );
  }

  if (!blastRadius) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white p-6 text-sm text-slate-500">
        Loading BOM supply-chain topology from PostgreSQL 17...
      </div>
    );
  }
  if (!blastRadius.found) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white p-6 text-sm text-slate-600">
        Passport supply-chain topology not found.
      </div>
    );
  }

  const topology = blastRadius.topology ?? [];
  const impacts = blastRadius.blast_radius_impacts ?? [];
  const uniqueDepths = Array.from(new Set(topology.map((n) => n.tier_depth))).sort((a, b) => a - b);

  const tiers = uniqueDepths
    .map((depth) => ({
      depth,
      nodes: topology.filter((n) => n.tier_depth === depth),
    }))
    .filter((t) => t.nodes.length > 0);

  const impactedNodeIds = new Set(
    impacts.flatMap((imp) => imp.propagation_node_ids ?? [])
  );

  return (
    <section className="rounded-xl border border-slate-200 bg-white shadow-xs">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-4">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-semibold tracking-tight text-slate-900">
              Multi-Tier Blind BOM &amp; Recursive CVE Blast-Radius Graph
            </h2>
            <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px] font-medium text-slate-700">
              PG17 WITH RECURSIVE + ltree + Asymmetric RLS
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Viewing as <span className="font-semibold text-slate-800">{activeRoleLabel}</span>. Supplier identities, component names, and quantities beyond your direct contractual boundary remain redacted by PostgreSQL RLS while CRA impact still propagates upward.
          </p>
        </div>

        <div className="flex items-center gap-3 text-[11px] font-medium">
          <span className="inline-flex items-center gap-1.5 text-emerald-700">
            <Eye className="h-3.5 w-3.5" /> Authorized View
          </span>
          <span className="inline-flex items-center gap-1.5 text-amber-700">
            <Lock className="h-3.5 w-3.5" /> RLS Blinded
          </span>
          <span className="inline-flex items-center gap-1.5 text-red-700">
            <ShieldAlert className="h-3.5 w-3.5" /> CRA Blast Path
          </span>
        </div>
      </div>

      <div className="p-5">
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
          {tiers.map(({ depth, nodes }) => (
            <div key={depth} className="flex flex-col gap-3">
              <div className="flex items-center justify-between border-b border-slate-100 pb-1.5">
                <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  {TIER_TITLES[depth] || `Tier-${depth}`}
                </span>
                <span className="rounded-full bg-slate-100 px-2 py-0.5 font-mono text-[10px] text-slate-600">
                  {nodes.length} node{nodes.length > 1 ? 's' : ''}
                </span>
              </div>

              {nodes.map((node: TopologyNode) => {
                const inBlast = impactedNodeIds.has(node.id) || node.has_transitive_cve;
                return (
                  <div
                    key={node.id}
                    className={`rounded-lg border p-3.5 transition-all ${
                      inBlast
                        ? 'border-red-300 bg-red-50/50 ring-1 ring-red-200'
                        : node.supplier_visible
                          ? 'border-slate-200 bg-slate-50/60'
                          : 'border-amber-200 bg-amber-50/40'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <span className="font-mono text-[11px] font-semibold text-slate-800">
                        {node.component_code}
                      </span>
                      {node.direct_cve_count > 0 ? (
                        <span className="inline-flex items-center gap-1 rounded bg-red-600 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-white">
                          <AlertTriangle className="h-3 w-3" /> {node.direct_cve_count} CVE
                        </span>
                      ) : inBlast ? (
                        <span className="inline-flex items-center gap-1 rounded bg-red-100 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-red-800">
                          <ArrowUpRight className="h-3 w-3" /> IMPACTED
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded bg-emerald-100 px-1.5 py-0.5 font-mono text-[10px] font-medium text-emerald-800">
                          <ShieldCheck className="h-3 w-3" /> CLEAR
                        </span>
                      )}
                    </div>

                    <div className="mt-1 text-xs font-medium text-slate-900 leading-snug">
                      {node.component_name}
                    </div>

                    <div className="mt-2.5 flex items-center gap-1.5 border-t border-slate-200/70 pt-2">
                      {node.supplier_visible ? (
                        <Eye className="h-3.5 w-3.5 shrink-0 text-emerald-600" />
                      ) : (
                        <Lock className="h-3.5 w-3.5 shrink-0 text-amber-600" />
                      )}
                      <span
                        className={`truncate font-mono text-[10.5px] ${
                          node.supplier_visible
                            ? 'font-semibold text-slate-800'
                            : 'font-semibold text-amber-800'
                        }`}
                      >
                        {node.supplier_display}
                      </span>
                    </div>

                    <div className="mt-1.5 flex items-center justify-between font-mono text-[10px] text-slate-500">
                      <span>{node.component_kind ?? 'SEALED'}</span>
                      <span>{node.quantity_per_unit !== null ? `qty: ${node.quantity_per_unit}` : 'qty: [RLS]'}</span>
                    </div>
                  </div>
                );
              })}
            </div>
          ))}
        </div>

        {/* Propagated CVE Impact Banner */}
        {impacts.length > 0 && (
          <div className="mt-5 space-y-2.5 border-t border-slate-200 pt-4">
            <div className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider text-red-700">
              <ShieldAlert className="h-4 w-4" />
              Active EU CRA Art. 14 Recursive Blast-Radius Propagations ({impacts.length})
            </div>
            {impacts.map((imp) => (
              <div
                key={imp.alert_id}
                className="rounded-lg border border-red-200 bg-red-50/70 p-3.5 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded bg-red-700 px-2 py-0.5 font-mono text-[11px] font-bold text-white">
                      {imp.cve_id}
                    </span>
                    <span className="rounded bg-red-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-red-900">
                      {imp.severity} · CVSS {imp.cvss_score}
                    </span>
                    {imp.actively_exploited && (
                      <span className="rounded bg-amber-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-amber-900">
                        CRA ART. 14 24H CLOCK
                      </span>
                    )}
                    <span className="font-mono text-[11px] text-slate-600">
                      {imp.affected_purl}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] font-semibold text-red-800">
                    {imp.hops_to_finished_product} hops (Tier-{imp.origin_tier} → Tier-0)
                  </span>
                </div>

                <p className="mt-2 text-slate-800 leading-relaxed">{imp.summary}</p>

                <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-slate-600">
                  <div className="flex flex-wrap items-center gap-1">
                    <span className="text-slate-500">Path:</span>
                    {imp.propagation_path.map((code, idx) => (
                      <React.Fragment key={`${code}-${idx}`}>
                        <span className="rounded bg-white px-1.5 py-0.5 font-semibold text-slate-800 border border-red-200">
                          {code}
                        </span>
                        {idx < imp.propagation_path.length - 1 && <span>→</span>}
                      </React.Fragment>
                    ))}
                  </div>
                  {imp.fixed_version && (
                    <span className="text-emerald-800 font-semibold">
                      Patched in: {imp.fixed_version}
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
