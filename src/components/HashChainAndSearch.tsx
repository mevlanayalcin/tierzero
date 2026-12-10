'use client';

import React, { useState } from 'react';
import { Link2, CheckCircle2, Search, ShieldCheck } from 'lucide-react';
import type { HashChainResponse } from '@/lib/types';

interface Props {
  hashChain: HashChainResponse | null;
  onSearch: (q: string) => Promise<{
    passports: Array<{ passport_code: string; product_name: string; product_category: string; eu_dpp_deadline: string; score: number }>;
    advisories: Array<{ cve_id: string; severity: string; cvss_score: number; affected_purl: string; cra_status: string; summary: string }>;
  }>;
  onSelectPassport: (code: string) => void;
}

export function HashChainAndSearch({ hashChain, onSearch, onSelectPassport }: Props) {
  const [query, setQuery] = useState('mbedtls');
  const [searching, setSearching] = useState(false);
  const [results, setResults] = useState<{
    passports: Array<{ passport_code: string; product_name: string; product_category: string; eu_dpp_deadline: string; score: number }>;
    advisories: Array<{ cve_id: string; severity: string; cvss_score: number; affected_purl: string; cra_status: string; summary: string }>;
  } | null>(null);

  async function handleSearch(e: React.FormEvent) {
    e.preventDefault();
    if (!query.trim()) return;
    setSearching(true);
    try {
      const res = await onSearch(query.trim());
      setResults(res);
    } finally {
      setSearching(false);
    }
  }

  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
      {/* Append-Only pgcrypto SHA-256 Attestation Hash Chain */}
      <section className="rounded-xl border border-slate-200 bg-white shadow-xs">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <Link2 className="h-4 w-4 text-emerald-600" />
            <h2 className="text-sm font-semibold text-slate-900">
              Append-Only pgcrypto SHA-256 Attestation Chain
            </h2>
          </div>
          {hashChain?.chain_valid && (
            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-emerald-800">
              <CheckCircle2 className="h-3.5 w-3.5" /> {hashChain.links.length}/{hashChain.links.length} VERIFIED
            </span>
          )}
        </div>

        <div className="max-h-64 overflow-y-auto p-4 space-y-2">
          {hashChain?.links?.map((link) => (
            <div
              key={link.attestation_id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50/70 px-3 py-2 font-mono text-[11px]"
            >
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
                <span className="font-semibold text-slate-900">#{link.attestation_id}</span>
                <span className="rounded bg-slate-200 px-1.5 py-0.5 text-[10px] text-slate-700">
                  T{link.tier_depth}
                </span>
                <span className="text-slate-700">{link.attestation_type}</span>
              </div>
              <div className="text-[10.5px] text-slate-500">
                prev <span className="text-slate-700">{link.prev_hash_prefix}</span> → sha256{' '}
                <span className="font-semibold text-emerald-700">{link.stored_hash_prefix}</span>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Hybrid pg_trgm + tsvector Public Search */}
      <section className="rounded-xl border border-slate-200 bg-white shadow-xs">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <Search className="h-4 w-4 text-slate-700" />
            <h2 className="text-sm font-semibold text-slate-900">
              Hybrid pg_trgm + Full-Text Registry Search
            </h2>
          </div>
          <span className="font-mono text-[10.5px] text-slate-500">
            RPC search_passports_and_advisories()
          </span>
        </div>

        <div className="p-4">
          <form onSubmit={handleSearch} className="flex gap-2">
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search passports, chemistries, or CVEs (e.g., mbedtls, NMC, GW910)..."
              className="flex-1 rounded-md border border-slate-300 px-3 py-1.5 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={searching}
              className="rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {searching ? 'Searching...' : 'Search'}
            </button>
          </form>

          {results ? (
            <div className="mt-3 space-y-2 text-xs">
              {results.passports.map((p) => (
                <button
                  key={p.passport_code}
                  type="button"
                  onClick={() => onSelectPassport(p.passport_code)}
                  className="flex w-full items-center justify-between rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-left hover:border-blue-400"
                >
                  <div>
                    <span className="font-mono font-semibold text-blue-700">{p.passport_code}</span>
                    <span className="ml-2 text-slate-800">{p.product_name}</span>
                  </div>
                  <span className="font-mono text-[10.5px] text-slate-500">
                    DPP {p.eu_dpp_deadline}
                  </span>
                </button>
              ))}
              {results.advisories.map((a) => (
                <div
                  key={a.cve_id}
                  className="rounded-md border border-red-200 bg-red-50/60 px-3 py-2"
                >
                  <div className="flex items-center justify-between font-mono text-[11px]">
                    <span className="font-bold text-red-800">{a.cve_id} ({a.severity})</span>
                    <span className="text-slate-600">{a.affected_purl}</span>
                  </div>
                  <p className="mt-1 text-[11px] text-slate-700">{a.summary}</p>
                </div>
              ))}
              {results.passports.length === 0 && results.advisories.length === 0 && (
                <div className="text-slate-500 font-mono text-[11px]">No matching public passports or CRA advisories.</div>
              )}
            </div>
          ) : (
            <div className="mt-3 text-[11px] text-slate-500">
              Try searching <button type="button" onClick={() => setQuery('mbedtls')} className="font-mono underline">mbedtls</button>,{' '}
              <button type="button" onClick={() => setQuery('NMC-811')} className="font-mono underline">NMC-811</button>, or{' '}
              <button type="button" onClick={() => setQuery('GridEdge')} className="font-mono underline">GridEdge</button> — executes PostgreSQL GIN FTS + trigram similarity strictly within your RLS scope.
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
