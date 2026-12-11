'use client';

import React, { useState } from 'react';
import { Lock, Upload, FileCode2, ShieldAlert, UserCheck, UserX, CheckCircle2 } from 'lucide-react';
import type {
  AuditorGrantRow,
  DemoRoleId,
  SbomPackageRow,
  TradeSecretRow,
} from '@/lib/types';

interface Props {
  activeRole: DemoRoleId;
  passportCode: string;
  passportId?: number;
  nowMs: number;
  tradeSecrets: TradeSecretRow[];
  sbomPackages: SbomPackageRow[];
  auditorGrants: AuditorGrantRow[];
  secretsEnforcement: string;
  sbomEnforcement: string;
  onIngestAndScan: (sbomObj: Record<string, unknown>) => Promise<string>;
  onToggleAuditorGrant: (revoke: boolean) => Promise<void>;
}

const VULNERABLE_CYCLONEDX_PRESET = {
  bomFormat: 'CycloneDX',
  specVersion: '1.5',
  version: 2,
  components: [
    {
      'bom-ref': 'pkg-openssl-307',
      name: 'openssl',
      version: '3.0.7',
      purl: 'pkg:generic/openssl@3.0.7',
      licenses: [{ license: { id: 'Apache-2.0' } }],
    },
    {
      'bom-ref': 'pkg-libcoap-434',
      name: 'libcoap',
      version: '4.3.4',
      purl: 'pkg:generic/libcoap@4.3.4',
      licenses: [{ license: { id: 'BSD-2-Clause' } }],
    },
    {
      'bom-ref': 'pkg-cjson-1718',
      name: 'cjson',
      version: '1.7.18',
      purl: 'pkg:generic/cjson@1.7.18',
      licenses: [{ license: { id: 'MIT' } }],
    },
    {
      'bom-ref': 'pkg-lodash-41720',
      name: 'lodash',
      version: '4.17.20',
      purl: 'pkg:npm/lodash@4.17.20',
      licenses: [{ license: { id: 'MIT' } }],
    },
  ],
};

export function SbomVaultPanel({
  activeRole,
  passportCode,
  passportId,
  nowMs,
  tradeSecrets,
  sbomPackages,
  auditorGrants,
  secretsEnforcement,
  sbomEnforcement,
  onIngestAndScan,
  onToggleAuditorGrant,
}: Props) {
  const [sbomText, setSbomText] = useState(() => JSON.stringify(VULNERABLE_CYCLONEDX_PRESET, null, 2));
  const [ingesting, setIngesting] = useState(false);
  const [ingestFeedback, setIngestFeedback] = useState<string | null>(null);
  const [togglingGrant, setTogglingGrant] = useState(false);

  const activeGrant = passportId
    ? auditorGrants.find((g) => g.passport_id === passportId)
    : auditorGrants[0];
  const isExpired = Boolean(activeGrant && nowMs > 0 && new Date(activeGrant.expires_at).getTime() <= nowMs);
  const isGrantActive = Boolean(activeGrant && !activeGrant.revoked_at && !isExpired);
  const grantStatusLabel = !activeGrant
    ? 'NO GRANT'
    : activeGrant.revoked_at
      ? 'REVOKED'
      : isExpired
        ? 'EXPIRED'
        : 'GRANT ACTIVE';

  async function handleSubmitSbom() {
    setIngesting(true);
    setIngestFeedback(null);
    try {
      const parsed = JSON.parse(sbomText) as Record<string, unknown>;
      const msg = await onIngestAndScan(parsed);
      setIngestFeedback(msg);
    } catch (err) {
      setIngestFeedback(`Error: ${err instanceof Error ? err.message : 'Invalid JSON'}`);
    } finally {
      setIngesting(false);
    }
  }

  async function handleGrantToggle() {
    setTogglingGrant(true);
    try {
      await onToggleAuditorGrant(isGrantActive);
    } finally {
      setTogglingGrant(false);
    }
  }

  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
      {/* Left: Strictly Sealed Trade Secrets + Auditor Grant Control */}
      <section className="rounded-xl border border-slate-200 bg-white shadow-xs flex flex-col">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-amber-600" />
            <h2 className="text-sm font-semibold text-slate-900">
              Sealed Supplier Trade Secrets Vault
            </h2>
          </div>
          <span className="rounded bg-amber-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-amber-800 border border-amber-200">
            {tradeSecrets.length} visible · {secretsEnforcement}
          </span>
        </div>

        <div className="p-5 flex-1">
          {tradeSecrets.length === 0 ? (
            <div className="rounded-lg border border-dashed border-amber-300 bg-amber-50/50 p-4 text-xs text-amber-950">
              <div className="font-mono font-semibold text-amber-900">
                GET /rest/supplier_trade_secrets → 0 rows ({secretsEnforcement})
              </div>
              <p className="mt-1.5 leading-relaxed text-amber-900/90">
                Unit pricing, internal margins, upstream raw-material sub-suppliers, and proprietary cathode/firmware formulas are strictly isolated to the owning supplier organization via PostgreSQL RLS — even the Tier-0 OEM and EU Notified Body auditors receive 0 rows.
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {tradeSecrets.map((s) => (
                <div
                  key={s.id}
                  className="rounded-lg border border-amber-200 bg-amber-50/40 p-3.5 text-xs"
                >
                  <div className="flex items-center justify-between font-mono text-[11px]">
                    <span className="font-bold text-slate-900">
                      Node #{s.bom_node_id} · {s.contract_ref}
                    </span>
                    <span className="rounded bg-amber-100 px-2 py-0.5 font-semibold text-amber-900">
                      €{s.unit_cost_eur}/unit · {s.internal_margin_pct}% margin
                    </span>
                  </div>
                  <div className="mt-2 space-y-1 text-[11.5px] text-slate-700">
                    <div>
                      <span className="font-semibold text-slate-900">Upstream Sub-Supplier:</span>{' '}
                      {s.upstream_sub_supplier_name}
                    </div>
                    <div>
                      <span className="font-semibold text-slate-900">Proprietary Spec:</span>{' '}
                      {s.proprietary_spec}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Revocable EU Notified Body Auditor Grant Control (OEM Only) */}
          {activeGrant && (
            <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-mono text-[11px] font-semibold text-slate-800">
                    EU Notified Body Audit Grant · {passportCode}
                  </div>
                  <div className="mt-0.5 font-mono text-[10.5px] text-slate-500">
                    {activeGrant.scope_label} · expires {new Date(activeGrant.expires_at).toLocaleString('en-GB', { dateStyle: 'short', timeStyle: 'short' })}
                  </div>
                </div>
                <span
                  className={`rounded px-2 py-0.5 font-mono text-[10.5px] font-bold ${
                    isGrantActive
                      ? 'bg-emerald-100 text-emerald-800'
                      : 'bg-red-100 text-red-800'
                  }`}
                >
                  {grantStatusLabel}
                </span>
              </div>

              {activeRole === 'oem' && (
                <div className="mt-3 flex items-center justify-between gap-2 border-t border-slate-200 pt-2.5">
                  <span className="text-[11px] text-slate-600">
                    Issuer-bound RLS grant (`can_issue_audit_grant`)
                  </span>
                  <button
                    type="button"
                    disabled={togglingGrant}
                    onClick={handleGrantToggle}
                    className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-mono text-[11px] font-semibold text-white disabled:opacity-50 ${
                      isGrantActive
                        ? 'bg-red-600 hover:bg-red-500'
                        : 'bg-emerald-600 hover:bg-emerald-500'
                    }`}
                  >
                    {isGrantActive ? (
                      <>
                        <UserX className="h-3.5 w-3.5" />
                        {togglingGrant ? 'Revoking...' : 'Revoke Auditor Access'}
                      </>
                    ) : (
                      <>
                        <UserCheck className="h-3.5 w-3.5" />
                        {togglingGrant ? 'Restoring...' : 'Restore 72h Audit Window'}
                      </>
                    )}
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      </section>

      {/* Right: CycloneDX 1.5 SBOM Vault + PG 17 JSON_TABLE + Live OSV.dev Scan */}
      <section className="rounded-xl border border-slate-200 bg-white shadow-xs flex flex-col">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <FileCode2 className="h-4 w-4 text-blue-600" />
            <h2 className="text-sm font-semibold text-slate-900">
              CycloneDX 1.5 SBOM Vault (PG 17 JSON_TABLE)
            </h2>
          </div>
          <span className="rounded bg-blue-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-blue-800 border border-blue-200">
            {sbomPackages.length} pkg · {sbomEnforcement}
          </span>
        </div>

        <div className="p-5 flex-1 space-y-4">
          {sbomPackages.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-300 bg-slate-50 p-4 text-xs text-slate-600">
              <div className="font-mono font-semibold text-slate-800">
                GET /rest/sbom_packages → 0 rows ({sbomEnforcement})
              </div>
              <p className="mt-1">
                Firmware SBOM packages are sealed to the Tier-3 supplier and active EU Notified Body auditors. Public &amp; OEM views only receive redacted CRA advisories when a vulnerability propagates.
              </p>
            </div>
          ) : (
            <div className="max-h-44 overflow-y-auto rounded-lg border border-slate-200">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 font-mono text-[10.5px] uppercase text-slate-500 border-b border-slate-200">
                  <tr>
                    <th className="px-3 py-2">Package</th>
                    <th className="px-3 py-2">Version</th>
                    <th className="px-3 py-2">License</th>
                    <th className="px-3 py-2">PURL</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 font-mono text-[11px]">
                  {sbomPackages.map((p) => (
                    <tr key={p.id} className="hover:bg-slate-50">
                      <td className="px-3 py-1.5 font-semibold text-slate-900">{p.pkg_name}</td>
                      <td className="px-3 py-1.5 text-slate-700">{p.pkg_version}</td>
                      <td className="px-3 py-1.5 text-slate-600">{p.license_spdx}</td>
                      <td className="px-3 py-1.5 text-slate-500 truncate max-w-[180px]">{p.purl}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {/* Interactive PG 17 JSON_TABLE SBOM Ingestion Panel */}
          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label
                htmlFor="cyclonedx-sbom-input"
                className="font-mono text-[11px] font-semibold text-slate-800"
              >
                PG 17 JSON_TABLE + Live OSV.dev Scan ({passportCode})
              </label>
              <button
                type="button"
                onClick={handleSubmitSbom}
                disabled={ingesting || activeRole !== 'tier3_bms'}
                className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:bg-slate-300 disabled:text-slate-600"
              >
                <Upload className="h-3.5 w-3.5" />
                {ingesting
                  ? 'Shredding in PG17 + Scanning OSV.dev...'
                  : activeRole === 'tier3_bms'
                    ? 'Ingest SBOM & Propagate CVE'
                    : 'Switch to Tier-3 Firmware to Ingest'}
              </button>
            </div>

            <textarea
              id="cyclonedx-sbom-input"
              value={sbomText}
              onChange={(e) => setSbomText(e.target.value)}
              rows={5}
              className="mt-2.5 w-full rounded-md border border-slate-200 bg-white p-2.5 font-mono text-[11px] text-slate-800 focus:border-blue-500 focus:outline-none"
              spellCheck={false}
            />

            {ingestFeedback && (
              <div className="mt-2 flex items-start gap-2 rounded-md border border-blue-200 bg-blue-50 p-2.5 font-mono text-[11px] text-blue-900">
                {ingestFeedback.startsWith('Error') ? (
                  <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-600" />
                ) : (
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
                )}
                <span>{ingestFeedback}</span>
              </div>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
