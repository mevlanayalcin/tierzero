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

  const rollupUnavailable = !rollupRes || Boolean(rollupRes.error) || !rollupRes.data;
  const rollup = !rollupUnavailable ? (rollupRes.data as PassportRollupResponse) : null;
  const blastUnavailable = !blastRes || Boolean(blastRes.error) || !blastRes.data;
  const blast = !blastUnavailable ? (blastRes.data as BlastRadiusResponse) : null;
  const chainUnavailable = !chainRes || Boolean(chainRes.error) || !chainRes.data;
  const chain = !chainUnavailable ? (chainRes.data as HashChainResponse) : null;

  if (rollupUnavailable) {
    return (
      <main className="mx-auto max-w-3xl px-6 py-16">
        <div className="rounded-xl border border-amber-300 bg-amber-50 p-8 text-amber-950">
          <h1 className="font-mono text-lg font-bold">
            Passport Registry Temporarily Unavailable (503)
          </h1>
          <p className="mt-2 text-sm">
            Unable to verify passport <span className="font-mono font-semibold">{passportCode}</span> or its EU CRA vulnerability status against the PostgreSQL 17 backend right now. Do not treat this response as a clean compliance or security result.
          </p>
          <Link href="/" className="mt-4 inline-block text-sm font-semibold text-blue-700 underline">
            Return to TierZero Workbench
          </Link>
        </div>
      </main>
    );
  }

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
  const impacts = blast?.blast_radius_impacts ?? [];
  const links = chain?.links ?? [];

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
            <span
              className={`rounded px-2 py-0.5 font-semibold ${
                r.hash_chain_valid
                  ? 'bg-emerald-100 text-emerald-800'
                  : 'bg-red-100 text-red-800'
              }`}
            >
              {r.hash_chain_valid ? 'SHA-256 CHAIN VERIFIED' : 'CHAIN UNVERIFIED'}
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
              <dd className={`mt-1 font-mono text-[11px] font-semibold truncate ${r.hash_chain_valid ? 'text-emerald-700' : 'text-red-700'}`}>
                {r.latest_chain_hash ? `${r.latest_chain_hash.slice(0, 18)}...` : 'N/A'}
              </dd>
            </div>
          </dl>
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs">
          <h2 className="font-mono text-xs font-bold uppercase tracking-wider text-slate-500">
            EU Cyber Resilience Act (CRA) Active Advisories ({blastUnavailable ? 'UNAVAILABLE' : impacts.length})
          </h2>
          {blastUnavailable ? (
            <p className="mt-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs font-medium text-amber-900">
              Advisory lookup temporarily unavailable. Vulnerability status cannot be confirmed right now.
            </p>
          ) : impacts.length > 0 ? (
            <div className="mt-3 space-y-3">
              {impacts.map((imp) => (
                <div key={imp.alert_id} className="rounded-lg border border-red-200 bg-red-50/70 p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                    <span className="font-bold text-red-800">
                      {imp.cve_id} · {imp.severity} (CVSS {imp.cvss_score})
                    </span>
                    <span className="text-red-700">
                      ENISA 24h Cutoff: {imp.enisa_24h_deadline_at ? new Date(imp.enisa_24h_deadline_at).toUTCString() : 'N/A'}
                    </span>
                  </div>
                  <p className="mt-1.5 text-slate-700">{imp.summary}</p>
                  <div className="mt-2 font-mono text-[11px] text-slate-600">
                    Path: {imp.propagation_path.join(' → ')} (Tier-1/2/3 component &amp; vendor identities redacted via Postgres RLS)
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-2 text-xs text-emerald-700 font-medium">
              No publicly disclosed active EU CRA advisories propagated to this passport.
            </p>
          )}
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs">
          <h2 className="font-mono text-xs font-bold uppercase tracking-wider text-slate-500">
            Append-Only Attestation Proof ({chainUnavailable ? 'UNAVAILABLE' : `${links.length} SHA-256 Links`})
          </h2>
          {chainUnavailable ? (
            <p className="mt-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs font-medium text-amber-900">
              Attestation chain verification temporarily unavailable.
            </p>
          ) : (
            <div className="mt-3 space-y-1.5 font-mono text-[11px]">
              {links.map((l) => (
                <div key={l.attestation_id} className="flex justify-between rounded bg-slate-50 px-3 py-1.5 border border-slate-200">
                  <span>
                    #{l.attestation_id} · Tier-{l.tier_depth} · {l.attestation_type}
                  </span>
                  <span className={`font-semibold ${l.valid ? 'text-emerald-700' : 'text-red-700'}`}>
                    sha256:{l.stored_hash_prefix} {l.valid ? '✓' : '✗ INVALID'}
                  </span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </main>
  );
}
