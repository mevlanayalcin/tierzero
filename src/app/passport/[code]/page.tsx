import Link from 'next/link';
import { createServerBackend } from '@/lib/amplify-client';
import type {
  BlastRadiusResponse,
  HashChainResponse,
  PassportRollupResponse,
} from '@/lib/types';

export const dynamic = 'force-dynamic';

export default async function PublicPassportPage({
  params,
}: {
  params: Promise<{ code: string }>;
}) {
  const { code } = await params;
  const passportCode = decodeURIComponent(code);
  const backend = createServerBackend();

  const [rollupRes, blastRes, chainRes] = await Promise.all([
    Promise.resolve(backend.rpc('get_passport_rollup', { p_passport_code: passportCode })).catch(() => null),
    Promise.resolve(backend.rpc('compute_cve_blast_radius', { p_passport_code: passportCode })).catch(() => null),
    Promise.resolve(backend.rpc('verify_hash_chain', { p_passport_code: passportCode })).catch(() => null),
  ]);

  const rollup = (rollupRes?.data as PassportRollupResponse | null) ?? null;
  const blast = (blastRes?.data as BlastRadiusResponse | null) ?? null;
  const chain = (chainRes?.data as HashChainResponse | null) ?? null;

  if (!rollup?.found || !rollup.passport || !rollup.blind_rollup) {
    return (
      <main className="mx-auto max-w-3xl px-6 py-16">
        <div className="rounded-xl border border-slate-200 bg-white p-8">
          <h1 className="font-mono text-lg font-bold text-slate-900">
            Passport Not Found: {passportCode}
          </h1>
          <Link href="/" className="mt-4 inline-block text-sm font-semibold text-blue-600 underline">
            Return to TierZero Workbench
          </Link>
        </div>
      </main>
    );
  }

  const p = rollup.passport;
  const r = rollup.blind_rollup;

  return (
    <main className="min-h-screen bg-slate-50 px-4 py-10 text-slate-900">
      <div className="mx-auto max-w-3xl space-y-5">
        <div className="flex items-center justify-between">
          <span className="font-mono text-xs font-bold uppercase tracking-wider text-slate-500">
            Public EU Digital Product &amp; CRA Security Passport (Role: anon)
          </span>
          <Link href="/" className="rounded-md border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs font-semibold text-slate-800 hover:bg-slate-100">
            Open Multi-Tier Workbench →
          </Link>
        </div>

        <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs">
          <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
            <span className="rounded bg-slate-900 px-2 py-0.5 font-bold text-white">{p.passport_code}</span>
            <span className="rounded bg-emerald-100 px-2 py-0.5 font-semibold text-emerald-800">
              {r.hash_chain_valid ? 'CRYPTOGRAPHICALLY VERIFIED' : 'UNVERIFIED'}
            </span>
            <span className="text-slate-500">GTIN {p.gtin}</span>
          </div>

          <h1 className="mt-3 text-2xl font-bold text-slate-950">{p.product_name}</h1>
          <p className="mt-1.5 text-sm text-slate-600">{p.public_summary}</p>

          <dl className="mt-5 grid grid-cols-2 gap-4 border-t border-slate-100 pt-5 text-xs sm:grid-cols-3">
            <div>
              <dt className="font-mono text-slate-500">Issuer (OEM)</dt>
              <dd className="mt-1 font-semibold text-slate-900">{p.issuer_name}</dd>
            </div>
            <div>
              <dt className="font-mono text-slate-500">EU DPP Mandatory Date</dt>
              <dd className="mt-1 font-mono font-semibold text-slate-900">{p.eu_dpp_deadline}</dd>
            </div>
            <div>
              <dt className="font-mono text-slate-500">Blind Carbon Rollup</dt>
              <dd className="mt-1 font-mono font-semibold text-slate-900">
                {Number(r.total_carbon_kg_co2e).toLocaleString()} kg CO2e
              </dd>
            </div>
            <div>
              <dt className="font-mono text-slate-500">Recycled Co / Li / Ni</dt>
              <dd className="mt-1 font-mono font-semibold text-emerald-800">
                {r.recycled_cobalt_pct !== null
                  ? `${r.recycled_cobalt_pct}% / ${r.recycled_lithium_pct}% / ${r.recycled_nickel_pct}%`
                  : 'N/A (IoT)'}
              </dd>
            </div>
            <div>
              <dt className="font-mono text-slate-500">Sealed Supply-Chain Depth</dt>
              <dd className="mt-1 font-mono font-semibold text-slate-900">
                {r.sealed_bom_nodes} nodes · {r.max_tier_depth + 1} tiers
              </dd>
            </div>
            <div>
              <dt className="font-mono text-slate-500">pgcrypto Chain Head</dt>
              <dd className="mt-1 font-mono text-[11px] font-semibold text-emerald-700 truncate">
                {r.latest_chain_hash?.slice(0, 18)}...
              </dd>
            </div>
          </dl>
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs">
          <h2 className="font-mono text-xs font-bold uppercase tracking-wider text-slate-500">
            EU Cyber Resilience Act (CRA) Active Advisories ({blast?.blast_radius_impacts?.length ?? 0})
          </h2>
          {blast && (blast.blast_radius_impacts?.length ?? 0) > 0 ? (
            <div className="mt-3 space-y-3">
              {blast.blast_radius_impacts.map((imp) => (
                <div key={imp.alert_id} className="rounded-lg border border-red-200 bg-red-50/70 p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                    <span className="font-bold text-red-800">
                      {imp.cve_id} · {imp.severity} (CVSS {imp.cvss_score})
                    </span>
                    <span className="text-red-700">
                      ENISA 24h Cutoff: {new Date(imp.enisa_24h_deadline_at).toUTCString()}
                    </span>
                  </div>
                  <p className="mt-1.5 text-slate-700">{imp.summary}</p>
                  <div className="mt-2 font-mono text-[11px] text-slate-600">
                    Path: {imp.propagation_path.join(' → ')} (Tier-2/3 vendor identities redacted via Postgres RLS)
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-2 text-xs text-emerald-700 font-medium">
              No active EU CRA vulnerabilities propagated to this passport.
            </p>
          )}
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs">
          <h2 className="font-mono text-xs font-bold uppercase tracking-wider text-slate-500">
            Verified Append-Only Attestation Proof ({chain?.links.length ?? 0} SHA-256 Links)
          </h2>
          <div className="mt-3 space-y-1.5 font-mono text-[11px]">
            {chain?.links?.map((l) => (
              <div key={l.attestation_id} className="flex justify-between rounded bg-slate-50 px-3 py-1.5 border border-slate-200">
                <span>
                  #{l.attestation_id} · Tier-{l.tier_depth} · {l.attestation_type}
                </span>
                <span className="text-emerald-700 font-semibold">sha256:{l.stored_hash_prefix} ✓</span>
              </div>
            ))}
          </div>
        </section>
      </div>
    </main>
  );
}
