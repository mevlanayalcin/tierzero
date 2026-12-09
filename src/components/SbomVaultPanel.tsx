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
      'bom-ref': 'pkg-libcoap-430',
      name: 'libcoap',
      version: '4.3.0',
      purl: 'pkg:generic/libcoap@4.3.0',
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

  const activeGrant = auditorGrants[0];
  const isGrantActive = Boolean(activeGrant && !activeGrant.revoked_at);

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
              <p className="mt-1.5 leading-relaxed text-amber-900/80">
                Unit costs, internal margins, and sub-tier precursor/foundry suppliers are sealed exclusively to the owning supplier&apos;s Better Auth organization. Neither the OEM, competing Tier-2 rivals, nor EU Notified Body auditors can inspect these rows.
              </p>
              <p className="mt-2 font-mono text-[11px] text-amber-800">
                Tip: Switch to Tier-2 Cell A (BalticCell) vs Tier-2 Rival B (RhineCell) in the top bar to watch horizontal RLS isolation live.
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {tradeSecrets.map((s) => (
                <div
                  key={s.id}
                  className="rounded-lg border border-emerald-200 bg-emerald-50/40 p-4 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-[11px] font-bold text-emerald-900">
                      CONTRACT {s.contract_ref}
                    </span>
                    <div className="flex items-center gap-2 font-mono">
                      <span className="rounded bg-white px-2 py-0.5 font-semibold text-slate-900 border border-slate-200">
                        €{Number(s.unit_cost_eur).toFixed(2)} / unit
                      </span>
                      <span className="rounded bg-emerald-100 px-2 py-0.5 font-semibold text-emerald-800">
                        Margin {Number(s.internal_margin_pct).toFixed(1)}%
                      </span>
                    </div>
                  </div>
                  <div className="mt-2.5 space-y-1 text-slate-700">
                    <div>
                      <span className="font-semibold text-slate-900">Upstream Sub-Supplier: </span>
                      {s.upstream_sub_supplier_name}
                    </div>
                    <div>
                      <span className="font-semibold text-slate-900">Proprietary Spec: </span>
                      {s.proprietary_spec}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* OEM Time-Bounded EU Auditor Grant Control */}
          <div className="mt-5 rounded-lg border border-slate-200 bg-slate-50 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-xs font-semibold text-slate-900">
                  Time-Bounded EU Notified Body Auditor Grant (EuroCert 2941)
                </h3>
                <p className="mt-0.5 text-[11px] text-slate-500">
                  Evaluated inside PostgreSQL RLS via <code className="font-mono">private.is_active_auditor_for_passport()</code>.
                </p>
              </div>
              {activeRole === 'oem' ? (
                <button
                  type="button"
                  onClick={handleGrantToggle}
                  disabled={togglingGrant}
                  className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold text-white transition ${
                    isGrantActive
                      ? 'bg-red-600 hover:bg-red-500'
                      : 'bg-emerald-600 hover:bg-emerald-500'
                  } disabled:opacity-50`}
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
              ) : (
                <span
                  className={`rounded-full px-2.5 py-0.5 font-mono text-[11px] font-semibold ${
                    activeRole === 'auditor'
                      ? isGrantActive
                        ? 'bg-emerald-100 text-emerald-800'
                        : 'bg-red-100 text-red-800'
                      : 'bg-slate-200 text-slate-600'
                  }`}
                >
                  {activeRole === 'auditor'
                    ? isGrantActive
                      ? 'GRANT ACTIVE'
                      : 'GRANT REVOKED'
                    : 'Switch to OEM to Toggle'}
                </span>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Right: CycloneDX 1.5 SBOM Vault (PG 17 JSON_TABLE + Live OSV.dev Scan) */}
      <section className="rounded-xl border border-slate-200 bg-white shadow-xs flex flex-col">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <FileCode2 className="h-4 w-4 text-blue-600" />
            <h2 className="text-sm font-semibold text-slate-900">
              CycloneDX 1.5 SBOM Shredder &amp; Live OSV.dev CRA Scanner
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
                Firmware SBOM packages are sealed to the Tier-3 supplier (Helios Embedded BMS) and active EU Notified Body auditors. Public &amp; OEM views only receive redacted CRA advisories when a vulnerability propagates.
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
              <span className="font-mono text-[11px] font-semibold text-slate-800">
                PG 17 JSON_TABLE + Live OSV.dev Scan ({passportCode})
              </span>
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
