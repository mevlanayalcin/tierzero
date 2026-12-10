import { createServerBackend } from '@/lib/amplify-client';
import { TierZeroWorkbench } from '@/components/TierZeroWorkbench';
import type {
  BlastRadiusResponse,
  HashChainResponse,
  PassportRollupResponse,
  RlsProbeResponse,
} from '@/lib/types';

export const dynamic = 'force-dynamic';

export default async function HomePage() {
  const defaultCode = 'EU-BAT-2027-NX840';
  const backend = createServerBackend();

  const [rollupRes, blastRes, chainRes, probeRes] = await Promise.all([
    Promise.resolve(backend.rpc('get_passport_rollup', { p_passport_code: defaultCode })).catch(() => null),
    Promise.resolve(backend.rpc('compute_cve_blast_radius', { p_passport_code: defaultCode })).catch(() => null),
    Promise.resolve(backend.rpc('verify_hash_chain', { p_passport_code: defaultCode })).catch(() => null),
    Promise.resolve(backend.rpc('rls_isolation_probe', {})).catch(() => null),
  ]);

  return (
    <TierZeroWorkbench
      initial={{
        passportCode: defaultCode,
        rollup: (rollupRes?.data as PassportRollupResponse) ?? null,
        blastRadius: (blastRes?.data as BlastRadiusResponse) ?? null,
        hashChain: (chainRes?.data as HashChainResponse) ?? null,
        probe: (probeRes?.data as RlsProbeResponse) ?? null,
      }}
    />
  );
}
