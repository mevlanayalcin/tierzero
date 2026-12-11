'use client';

import React, { useState } from 'react';
import { Link2, Search, CheckCircle2, XCircle } from 'lucide-react';
import type { HashChainResponse } from '@/lib/types';

interface SearchResult {
  query: string;
  passports: Array<{
    passport_code: string;
    product_name: string;
    product_category: string;
    chemistry_spec: string | null;
    eu_dpp_deadline: string;
    cra_category: string;
  }>;
  advisories: Array<{
    cve_id: string;
    severity: string;
    cvss_score: number;
    affected_purl: string;
    cra_status: string;
    summary: string;
  }>;
}

interface Props {
  hashChain: HashChainResponse | null;
  onSearch: (q: string) => Promise<SearchResult | null>;
  onSelectPassport: (code: string) => void;
}

export function HashChainAndSearch({ hashChain, onSearch, onSelectPassport }: Props) {
  const [query, setQuery] = useState('');
  const [searching, setSearching] = useState(false);
  const [results, setResults] = useState<SearchResult | null>(null);

  async function handleSearch(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = query.trim();
    if (!trimmed) return;
    setSearching(true);
    try {
      const data = await onSearch(trimmed);
      setResults(data);
    } finally {
      setSearching(false);
    }
  }

  const links = hashChain?.links ?? [];
  const chainValid = Boolean(hashChain?.found && hashChain?.chain_valid && links.length > 0);

  return (
    <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
      {/* Append-Only pgcrypto SHA-256 Attestation Chain */}
      <section className="rounded-xl border border-slate-200 bg-white shadow-xs">
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <Link2 className={`h-4 w-4 ${chainValid ? 'text-emerald-600' : 'text-red-600'}`} />
            <h2 className="text-sm font-semibold text-slate-900">
              Append-Only SHA-256 Attestation Chain
            </h2>
          </div>
          {chainValid ? (
            <span className="inline-flex items-center gap-1 rounded bg-emerald-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-800 border border-emerald-200">
              <CheckCircle2 className="h-3 w-3" /> VERIFIED ({links.length} links)
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 rounded bg-red-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-red-800 border border-red-200">
              <XCircle className="h-3 w-3" /> {hashChain ? 'UNVERIFIED / BROKEN' : 'UNAVAILABLE'}
            </span>
          )}
        </div>

        <div className="max-h-60 overflow-y-auto divide-y divide-slate-100 px-5 py-2 font-mono text-[11px]">
          {links.length === 0 ? (
            <div className="py-4 text-slate-500">No verified attestation links available.</div>
          ) : (
            links.map((link) => (
              <div key={link.attestation_id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                <div className="flex items-center gap-2">
                  {link.valid ? (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-600" />
                  ) : (
                    <XCircle className="h-3.5 w-3.5 shrink-0 text-red-600" />
                  )}
                  <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-semibold text-slate-700">
                    #{link.attestation_id} · T{link.tier_depth}
                  </span>
                  <span className="font-semibold text-slate-900">{link.component_code}</span>
                  <span className="text-slate-700">{link.attestation_type}</span>
                </div>
                <div className="text-[10.5px] text-slate-500">
                  prev <span className="text-slate-700">{link.prev_hash_prefix}</span> → sha256{' '}
                  <span className={`font-semibold ${link.valid ? 'text-emerald-700' : 'text-red-700'}`}>
                    {link.stored_hash_prefix} {!link.valid && '[INVALID]'}
                  </span>
                </div>
              </div>
            ))
          )}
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
            <label htmlFor="registry-search-input" className="sr-only">
              Search public passports, chemistries, or published CVE IDs
            </label>
            <input
              id="registry-search-input"
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search passports, chemistries, or CVE IDs (e.g., CVE-2024-28960, NMC-811, GW910)..."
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
              Try searching <button type="button" onClick={() => setQuery('CVE-2024-28960')} className="font-mono underline">CVE-2024-28960</button>,{' '}
              <button type="button" onClick={() => setQuery('NMC-811')} className="font-mono underline">NMC-811</button>, or{' '}
              <button type="button" onClick={() => setQuery('GridEdge')} className="font-mono underline">GridEdge</button> — executes PostgreSQL GIN FTS + trigram similarity strictly within your RLS scope.
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
