'use client';

import React from 'react';
import { ShieldAlert, ShieldCheck, Lock, Eye, AlertTriangle, ArrowUpRight } from 'lucide-react';
import type { BlastRadiusResponse, TopologyNode } from '@/lib/types';

interface Props {
  blastRadius: BlastRadiusResponse | null;
  activeRoleLabel: string;
}

const TIER_TITLES: Record<number, string> = {
  0: 'Tier-0 · OEM Finished Product',
  1: 'Tier-1 · Module Integrator',
  2: 'Tier-2 · Cell & Sub-Assembly',
  3: 'Tier-3 · Embedded BMS Firmware',
};

export function BomTopologyGraph({ blastRadius, activeRoleLabel }: Props) {
  if (!blastRadius?.found) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white p-6 text-sm text-slate-500">
        Loading BOM supply-chain topology from PostgreSQL 17...
      </div>
    );
  }

  const tiers = [0, 1, 2, 3]
    .map((depth) => ({
      depth,
      nodes: blastRadius.topology.filter((n) => n.tier_depth === depth),
    }))
    .filter((t) => t.nodes.length > 0);

  const impactedCodes = new Set(
    blastRadius.blast_radius_impacts.flatMap((imp) => imp.propagation_path)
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
            Viewing as <span className="font-semibold text-slate-800">{activeRoleLabel}</span>. Supplier names beyond your direct contractual boundary remain cryptographically blinded by PostgreSQL RLS while CVE impact still propagates upward.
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
                const inBlast = impactedCodes.has(node.component_code) || node.has_transitive_cve;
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
                      <span className="font-mono text-[11px] font-semibold text-slate-900">
                        {node.component_code}
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                          inBlast
                            ? 'bg-red-100 text-red-800'
                            : 'bg-emerald-100 text-emerald-800'
                        }`}
                      >
                        {inBlast ? (
                          <>
                            <AlertTriangle className="h-3 w-3" />
                            {node.direct_cve_count > 0 ? `${node.direct_cve_count} CVE ORIGIN` : 'TRANSITIVE'}
                          </>
                        ) : (
                          <>
                            <ShieldCheck className="h-3 w-3" /> CLEAN
                          </>
                        )}
                      </span>
                    </div>

                    <p className="mt-1.5 text-xs font-medium text-slate-800 leading-snug">
                      {node.component_name}
                    </p>

                    <div className="mt-2.5 flex items-center justify-between gap-2 border-t border-slate-200/70 pt-2">
                      <span
                        className={`inline-flex items-center gap-1 font-mono text-[11px] ${
                          node.supplier_visible ? 'text-slate-700 font-medium' : 'text-amber-800 font-semibold'
                        }`}
                      >
                        {node.supplier_visible ? (
                          <Eye className="h-3 w-3 shrink-0 text-emerald-600" />
                        ) : (
                          <Lock className="h-3 w-3 shrink-0 text-amber-600" />
                        )}
                        <span className="truncate">{node.supplier_display}</span>
                      </span>
                      <span className="shrink-0 font-mono text-[10px] text-slate-500">
                        qty ×{node.quantity_per_unit}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          ))}
        </div>

        {/* Recursive CVE Propagation Banner */}
        {blastRadius.blast_radius_impacts.length > 0 ? (
          <div className="mt-5 rounded-lg border border-red-200 bg-red-50/70 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-red-900">
                <ShieldAlert className="h-4 w-4 text-red-600" />
                <span className="text-xs font-bold uppercase tracking-wide">
                  Active EU CRA Art. 14 Transitive Vulnerability Propagation ({blastRadius.blast_radius_impacts.length})
                </span>
              </div>
              <span className="font-mono text-[11px] text-red-700">
                Computed via PostgreSQL WITH RECURSIVE CTE · Zero Supplier PII Exposed
              </span>
            </div>

            <div className="mt-3 space-y-2.5">
              {blastRadius.blast_radius_impacts.map((imp) => (
                <div
                  key={imp.alert_id}
                  className="rounded-md border border-red-200/80 bg-white p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded bg-red-600 px-2 py-0.5 font-mono text-[11px] font-bold text-white">
                        {imp.cve_id}
                      </span>
                      <span className="rounded bg-red-100 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-red-800">
                        {imp.severity} · CVSS {imp.cvss_score}
                      </span>
                      <span className="font-mono text-[11px] text-slate-600">
                        {imp.affected_purl}
                      </span>
                      {imp.fixed_version && (
                        <span className="rounded bg-emerald-50 px-1.5 py-0.5 font-mono text-[11px] text-emerald-700">
                          Fix: v{imp.fixed_version}
                        </span>
                      )}
                    </div>
                    <span className="font-mono text-[11px] font-semibold text-red-700">
                      {imp.hops_to_finished_product} hops to Finished Product
                    </span>
                  </div>

                  <p className="mt-1.5 text-slate-700">{imp.summary}</p>

                  <div className="mt-2 flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-slate-600">
                    <span className="text-slate-400">Blast path:</span>
                    {imp.propagation_path.map((code, idx) => (
                      <React.Fragment key={`${imp.alert_id}-${code}-${idx}`}>
                        <span className="rounded border border-red-200 bg-red-50 px-1.5 py-0.5 font-semibold text-red-800">
                          {code}
                        </span>
                        {idx < imp.propagation_path.length - 1 && (
                          <ArrowUpRight className="h-3.5 w-3.5 text-red-400" />
                        )}
                      </React.Fragment>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div className="mt-5 flex items-center justify-between rounded-lg border border-emerald-200 bg-emerald-50/70 px-4 py-3 text-xs text-emerald-900">
            <div className="flex items-center gap-2 font-medium">
              <ShieldCheck className="h-4 w-4 text-emerald-600" />
              Zero active EU CRA vulnerabilities detected across all sealed BOM tiers.
            </div>
            <span className="font-mono text-[11px] text-emerald-700">
              Switch to Tier-3 Firmware to upload a vulnerable CycloneDX SBOM &amp; test live propagation
            </span>
          </div>
        )}
      </div>
    </section>
  );
}
