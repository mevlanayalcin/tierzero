import { NextResponse } from 'next/server';
import crypto from 'node:crypto';
import { S3Client, PutObjectCommand } from '@aws-sdk/client-s3';
import { createClient } from '@aws-amplifygen3/backend-client-js';
import { BACKEND_KEY, BACKEND_URL } from '@/lib/amplify-client';

const SAFE_ID = /^[A-Za-z0-9._-]{1,64}$/;
const MAX_BODY_BYTES = 512 * 1024;
const MAX_COMPONENTS = 50;
const MAX_DETAIL_LOOKUPS = 10;

interface CdxComponent {
  name?: string;
  version?: string;
  purl?: string;
  'bom-ref'?: string;
}

export interface OsvVulnFinding {
  cve_id: string;
  osv_id: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  cvss_score: number;
  actively_exploited: boolean;
  summary: string;
  affected_purl: string;
  fixed_version: string | null;
  source: 'OSV.dev live' | 'NVD Reference Advisory (Demo Fixture)';
}

// Verified NVD CVE reference records for embedded C/C++ packages where OSV generic PURL indexing is sparse.
// Explicitly tagged as demo fixtures; CVE-2024-28960 is marked actively_exploited strictly as a synthetic CRA Art. 14 demo scenario.
const KNOWN_EMBEDDED_ADVISORIES: Record<string, Omit<OsvVulnFinding, 'affected_purl' | 'source'>> = {
  'openssl@3.0.7': {
    cve_id: 'CVE-2023-0286',
    osv_id: 'CVE-2023-0286',
    severity: 'HIGH',
    cvss_score: 7.4,
    actively_exploited: false,
    summary:
      'X.400 address type confusion in OpenSSL X.509 GENERAL_NAME_cmp enabling arbitrary memory read or DoS when CRL checking is enabled (NVD CVSS 3.1: 7.4 High).',
    fixed_version: '3.0.8',
  },
  'mbedtls@3.5.1': {
    cve_id: 'CVE-2024-28960',
    osv_id: 'CVE-2024-28960',
    severity: 'HIGH',
    cvss_score: 8.2,
    actively_exploited: true,
    summary:
      'PSA Crypto API mishandles shared memory across untrusted protection domains in Mbed TLS < 3.6.0 (CISA-ADP CVSS 3.1: 8.2 High; synthetic EU CRA Art. 14 demo scenario).',
    fixed_version: '3.6.0',
  },
  'libcoap@4.3.4': {
    cve_id: 'CVE-2024-31031',
    osv_id: 'CVE-2024-31031',
    severity: 'HIGH',
    cvss_score: 7.5,
    actively_exploited: false,
    summary:
      'Unsigned integer overflow (CWE-190) in libcoap 4.3.4 coap_pdu.c enabling remote DoS via crafted CoAP messages; fixed in 4.3.5 (CISA-ADP CVSS 3.1: 7.5 High).',
    fixed_version: '4.3.5',
  },
};

function parseSeverity(osvVuln: Record<string, unknown>): {
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  score: number;
} {
  const dbSpec = osvVuln.database_specific as Record<string, unknown> | undefined;
  const rawSev = String(dbSpec?.severity || '').toUpperCase();
  const numScore = typeof dbSpec?.cvss_score === 'number' ? dbSpec.cvss_score : null;

  if (rawSev === 'CRITICAL') return { severity: 'CRITICAL', score: numScore ?? 9.0 };
  if (rawSev === 'HIGH') return { severity: 'HIGH', score: numScore ?? 7.5 };
  if (rawSev === 'MODERATE' || rawSev === 'MEDIUM') return { severity: 'MEDIUM', score: numScore ?? 5.5 };
  if (rawSev === 'LOW') return { severity: 'LOW', score: numScore ?? 3.1 };
  return { severity: 'MEDIUM', score: numScore ?? 5.0 };
}

interface ProbeMembership {
  org_id: number;
  role_code: string;
}

export async function POST(request: Request) {
  try {
    const clHeader = request.headers.get('content-length');
    if (clHeader && Number(clHeader) > MAX_BODY_BYTES) {
      return NextResponse.json({ error: 'Request exceeds 512 KB limit.' }, { status: 413 });
    }

    const authz = request.headers.get('authorization');
    if (!authz?.startsWith('Bearer ')) {
      return NextResponse.json({ error: 'Unauthorized: Bearer JWT required.' }, { status: 401 });
    }

    const rawBodyText = await request.text();
    if (Buffer.byteLength(rawBodyText, 'utf8') > MAX_BODY_BYTES) {
      return NextResponse.json({ error: 'Request exceeds 512 KB byte limit.' }, { status: 413 });
    }

    let body: {
      passport_code?: string;
      component_code?: string;
      sbom?: { components?: CdxComponent[] };
    };
    try {
      body = JSON.parse(rawBodyText);
    } catch {
      return NextResponse.json({ error: 'Malformed JSON payload.' }, { status: 400 });
    }

    const passportCode = (body.passport_code || '').trim();
    const componentCode = (body.component_code || '').trim();
    if (!SAFE_ID.test(passportCode) || !SAFE_ID.test(componentCode)) {
      return NextResponse.json({ error: 'Invalid passport_code or component_code format.' }, { status: 400 });
    }

    const sbom = body?.sbom;
    if (!sbom || !Array.isArray(sbom.components) || sbom.components.length === 0) {
      return NextResponse.json({ error: 'CycloneDX SBOM must contain a non-empty components array.' }, { status: 400 });
    }
    if (sbom.components.length > MAX_COMPONENTS) {
      return NextResponse.json(
        { error: `CycloneDX SBOM exceeds ${MAX_COMPONENTS} component limit (got ${sbom.components.length}).` },
        { status: 422 }
      );
    }

    // 1. Authenticate caller JWT against Amplify Gen 3 PostgREST
    const probeRes = await fetch(`${BACKEND_URL}/rest/rpc/rls_isolation_probe`, {
      method: 'POST',
      cache: 'no-store',
      signal: AbortSignal.timeout(4000),
      headers: {
        apikey: BACKEND_KEY,
        authorization: authz,
        'content-type': 'application/json',
      },
      body: '{}',
    }).catch(() => null);

    if (!probeRes?.ok) {
      return NextResponse.json({ error: 'Unauthorized: session verification failed.' }, { status: 401 });
    }
    const probe = (await probeRes.json()) as {
      pg_current_user?: string;
      auth_uid?: string;
      memberships?: ProbeMembership[];
    };
    const memberships = Array.isArray(probe.memberships) ? probe.memberships : [];
    const allowedOrgIds = memberships
      .filter((m) => m.role_code === 'admin' || m.role_code === 'compliance' || m.role_code === 'engineer')
      .map((m) => m.org_id);

    if (probe.pg_current_user !== 'authenticated' || !probe.auth_uid || allowedOrgIds.length === 0) {
      return NextResponse.json(
        { error: 'Forbidden: caller lacks supplier write membership.' },
        { status: 403 }
      );
    }

    // 2. Verify caller owns the BOM node AND that the node belongs to the declared passport_code
    const [nodeRes, ppRes] = await Promise.all([
      fetch(
        `${BACKEND_URL}/rest/bom_nodes?select=id,passport_id,supplier_org_id,component_code&component_code=eq.${encodeURIComponent(componentCode)}&limit=5`,
        {
          cache: 'no-store',
          signal: AbortSignal.timeout(4000),
          headers: { apikey: BACKEND_KEY, authorization: authz },
        }
      ).catch(() => null),
      fetch(
        `${BACKEND_URL}/rest/product_passports?select=id,passport_code&passport_code=eq.${encodeURIComponent(passportCode)}&limit=1`,
        {
          cache: 'no-store',
          signal: AbortSignal.timeout(4000),
          headers: { apikey: BACKEND_KEY, authorization: authz },
        }
      ).catch(() => null),
    ]);

    const passports = ppRes?.ok
      ? ((await ppRes.json()) as Array<{ id: number; passport_code: string }>)
      : [];
    const targetPassport = passports[0];
    if (!targetPassport) {
      return NextResponse.json({ error: 'Forbidden: passport_code not found or inaccessible.' }, { status: 403 });
    }

    const nodes = nodeRes?.ok
      ? ((await nodeRes.json()) as Array<{ id: number; passport_id: number; supplier_org_id: number }>)
      : [];
    const ownedNode = nodes.find(
      (n) => n.passport_id === targetPassport.id && allowedOrgIds.includes(n.supplier_org_id)
    );
    if (!ownedNode) {
      return NextResponse.json(
        { error: 'Forbidden: caller does not own target BOM component node for this passport.' },
        { status: 403 }
      );
    }

    // 3. Reserve durable cross-instance PostgreSQL quota slot BEFORE any S3 write or OSV call
    const quotaRes = await fetch(`${BACKEND_URL}/rest/rpc/reserve_sbom_scan_slot`, {
      method: 'POST',
      cache: 'no-store',
      signal: AbortSignal.timeout(4000),
      headers: {
        apikey: BACKEND_KEY,
        authorization: authz,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ p_bom_node_id: ownedNode.id }),
    });
    const quotaData = await quotaRes.json().catch(() => ({}));
    if (!quotaRes.ok) {
      const isLimit = String(quotaData?.message || '').includes('rate limit') || quotaData?.code === 'P0001';
      return NextResponse.json(
        { error: quotaData?.message || 'Quota reservation rejected.' },
        { status: isLimit ? 429 : quotaRes.status }
      );
    }

    // 4. Deterministic canonical UTF-8 bytes & exact SHA-256 shared across S3 object and SigV4-sealed attestation
    const rawJson = JSON.stringify(sbom);
    const rawBytes = Buffer.from(rawJson, 'utf8');
    const sha256 = crypto.createHash('sha256').update(rawBytes).digest('hex');

    let s3EvidenceKey: string | null = null;
    let s3StorageMode: 'aws-s3-scoped-iam' | 'local-hash-only' = 'local-hash-only';
    let ingestion: {
      components_ingested: number;
      stale_packages_pruned: number;
      attestation_record_hash: string;
      seal_authority: string;
    };

    if (process.env.BUCKET_NAME && process.env.BUCKET_REGION) {
      const s3 = new S3Client({ region: process.env.BUCKET_REGION });
      const key = `sboms/${targetPassport.passport_code.toLowerCase()}/${componentCode.toLowerCase()}-${sha256.slice(0, 12)}.cdx.json`;
      try {
        await s3.send(
          new PutObjectCommand({
            Bucket: process.env.BUCKET_NAME,
            Key: key,
            Body: rawBytes,
            ContentType: 'application/vnd.cyclonedx+json',
            Metadata: {
              'passport-code': targetPassport.passport_code,
              'component-code': componentCode,
              'sbom-sha256': sha256,
            },
          })
        );
        s3EvidenceKey = key;
        s3StorageMode = 'aws-s3-scoped-iam';
      } catch (s3Err) {
        return NextResponse.json(
          { error: `S3 evidence archive failed: ${s3Err instanceof Error ? s3Err.message : 'unknown error'}` },
          { status: 502 }
        );
      }

      // 5a. Seal verified S3 archive exclusively via AWS IAM SigV4 service_role (unforgeable by authenticated role!)
      const serviceBackend = createClient(BACKEND_URL, {
        awsCredentialsProvider: () => s3.config.credentials(),
      });
      const sealRes = await serviceBackend.rpc('seal_verified_s3_sbom', {
        p_bom_node_id: ownedNode.id,
        p_actor_uid: probe.auth_uid,
        p_sbom: sbom,
        p_s3_key: s3EvidenceKey,
        p_uploaded_sha256: sha256,
      });
      if (sealRes.error || !sealRes.data) {
        return NextResponse.json(
          { error: sealRes.error?.message || 'SigV4 service_role attestation sealing failed.' },
          { status: 502 }
        );
      }
      const sd = sealRes.data as Record<string, unknown>;
      ingestion = {
        components_ingested: Number(sd.components_ingested ?? 0),
        stale_packages_pruned: Number(sd.stale_packages_pruned ?? 0),
        attestation_record_hash: String(sd.attestation_record_hash || ''),
        seal_authority: String(sd.seal_authority || 'aws-sigv4-service-role'),
      };
    } else {
      // 5b. Local development without S3 bucket: hash-only attestation (s3_evidence_key strictly null)
      const ingestRes = await fetch(`${BACKEND_URL}/rest/rpc/ingest_cyclonedx_sbom`, {
        method: 'POST',
        cache: 'no-store',
        signal: AbortSignal.timeout(6000),
        headers: {
          apikey: BACKEND_KEY,
          authorization: authz,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          p_bom_node_id: ownedNode.id,
          p_sbom: sbom,
        }),
      });
      const ingestData = await ingestRes.json().catch(() => ({}));
      if (!ingestRes.ok || !ingestData?.ok) {
        return NextResponse.json(
          { error: ingestData?.message || 'PostgreSQL SBOM ingestion failed.' },
          { status: ingestRes.status >= 400 ? ingestRes.status : 500 }
        );
      }
      ingestion = {
        components_ingested: Number(ingestData.components_ingested ?? 0),
        stale_packages_pruned: Number(ingestData.stale_packages_pruned ?? 0),
        attestation_record_hash: String(ingestData.attestation_record_hash || ''),
        seal_authority: 'authenticated-hash-only',
      };
    }

    // 6. Bounded OSV.dev scan under a single 8s end-to-end deadline
    const components = sbom.components;
    const queryEntries = components
      .map((c, idx) => ({ comp: c, idx }))
      .filter(({ comp }) => Boolean(comp.purl && !comp.purl.startsWith('pkg:generic/')));
    const queries = queryEntries.map(({ comp }) => ({ package: { purl: comp.purl } }));

    const findings: OsvVulnFinding[] = [];
    const seenCves = new Set<string>();
    let osvLiveReachable = false;
    let detailLookupsTruncated = false;

    const scanDeadline = AbortSignal.timeout(8000);
    try {
      if (queries.length > 0) {
        const batchRes = await fetch('https://api.osv.dev/v1/querybatch', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ queries }),
          signal: scanDeadline,
        });
        if (batchRes.ok) {
          osvLiveReachable = true;
          const batchJson = (await batchRes.json()) as {
            results?: Array<{ vulns?: Array<{ id: string }> }>;
          };
          const pendingLookups: Array<{ vulnId: string; purl: string }> = [];
          const results = batchJson.results || [];
          for (let i = 0; i < results.length; i++) {
            const vulns = results[i]?.vulns || [];
            const comp = queryEntries[i]?.comp;
            const purl = comp?.purl || `pkg:generic/${comp?.name}@${comp?.version}`;
            for (const v of vulns.slice(0, 2)) {
              if (pendingLookups.length < MAX_DETAIL_LOOKUPS) {
                pendingLookups.push({ vulnId: v.id, purl });
              } else {
                detailLookupsTruncated = true;
              }
            }
          }

          const settled = await Promise.allSettled(
            pendingLookups.map(async ({ vulnId, purl }) => {
              const detRes = await fetch(
                `https://api.osv.dev/v1/vulns/${encodeURIComponent(vulnId)}`,
                { signal: scanDeadline }
              );
              if (!detRes.ok) return null;
              const det = (await detRes.json()) as Record<string, unknown>;
              return { vulnId, purl, det };
            })
          );

          for (const item of settled) {
            if (item.status !== 'fulfilled' || !item.value) continue;
            const { vulnId, purl, det } = item.value;
            const aliases = Array.isArray(det.aliases) ? (det.aliases as string[]) : [];
            const cve = aliases.find((a) => a.startsWith('CVE-')) || vulnId;
            if (seenCves.has(cve)) continue;
            seenCves.add(cve);
            const { severity, score } = parseSeverity(det);
            findings.push({
              cve_id: cve,
              osv_id: vulnId,
              severity,
              cvss_score: score,
              actively_exploited: false,
              summary: String(det.summary || det.details || `Vulnerability ${cve} detected in ${purl}`).slice(0, 260),
              affected_purl: purl,
              fixed_version: null,
              source: 'OSV.dev live',
            });
          }
        }
      }
    } catch {
      osvLiveReachable = false;
    }

    for (const comp of components) {
      const key = `${(comp.name || '').toLowerCase()}@${(comp.version || '').toLowerCase()}`;
      const matched = KNOWN_EMBEDDED_ADVISORIES[key];
      if (matched && !seenCves.has(matched.cve_id)) {
        seenCves.add(matched.cve_id);
        findings.push({
          ...matched,
          affected_purl: comp.purl || `pkg:generic/${comp.name}@${comp.version}`,
          source: 'NVD Reference Advisory (Demo Fixture)',
        });
      }
    }

    return NextResponse.json({
      ok: true,
      bom_node_id: ownedNode.id,
      passport_id: ownedNode.passport_id,
      passport_code: targetPassport.passport_code,
      quota_used: quotaData.used_in_window ?? null,
      sbom_sha256: sha256,
      components_scanned: components.length,
      osv_live_reachable: osvLiveReachable,
      detail_lookups_truncated: detailLookupsTruncated,
      s3_storage_mode: s3StorageMode,
      s3_evidence_key: s3EvidenceKey,
      ingestion,
      findings,
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Scan failed' },
      { status: 500 }
    );
  }
}
