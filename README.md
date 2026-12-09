# TierZero — Blind Multi-Tier EU Digital Product Passport & CRA Compliance Vault

Built on **AWS Amplify Gen 3** (Aurora PostgreSQL 17, Better Auth, PostgREST Data API, Mandatory Row-Level Security, Scoped-IAM S3, AWS WAF) using the **AWS Agent Toolkit `aws-amplify` (v3) skill**.

## The Problem

Two EU regulations now enforce deep multi-tier supply-chain transparency across industrial & EV products:

1. **EU Battery Regulation (EU) 2023/1542:** Mandatory Digital Product Passports (DPP) for EV and industrial batteries (>2 kWh) take effect **February 18, 2027**, requiring full lifecycle carbon footprints and recycled cobalt/lithium/nickel proof across all supply-chain tiers.
2. **EU Cyber Resilience Act (EU) 2024/2847:** Mandatory 24-hour ENISA early-warning reporting for actively exploited vulnerabilities took effect **September 11, 2026**, requiring continuous SBOM-backed vulnerability monitoring across embedded sub-tier firmware.

Small and mid-sized Tier-2/Tier-3 suppliers refuse to email unredacted spreadsheets or raw BOMs upstream because OEMs and rival suppliers could disintermediate them using their unit costs, margins, and upstream sub-supplier identities.

## How TierZero Solves It at the Database Engine Layer

- **Asymmetric Multi-Tier PostgreSQL 17 RLS (`migrations/`):** Every table has `ENABLE ROW LEVEL SECURITY` enforced inside PostgreSQL — never filtered in client JavaScript. `supplier_trade_secrets` is sealed exclusively to each owning supplier (`OEM`, horizontal Tier-2 rivals, and even EU Notified Body auditors receive `0 rows`). `bom_nodes` exposes only direct contractual counterparties.
- **Blind Cryptographic Rollups (`public.get_passport_rollup`):** Unauthenticated QR scanners (`anon`) and OEMs receive verified total carbon footprint, recycled material percentages, and chain integrity proofs without reading a single Tier-2/3 trade secret row.
- **Native PostgreSQL 17 `JSON_TABLE` CycloneDX 1.5 SBOM Shredding (`public.ingest_cyclonedx_sbom`):** Uploaded CycloneDX 1.5 SBOMs are archived via passwordless scoped-IAM S3 (`@aws-sdk/client-s3`) and shredded atomically into `public.sbom_packages` inside SQL, then scanned live against **OSV.dev** (`/api/osv-scan`).
- **Recursive BOM CVE Blast-Radius Propagation (`public.compute_cve_blast_radius`):** A `WITH RECURSIVE` CTE traces Tier-3 firmware CVEs upward to finished products and triggers a live **24-hour EU CRA Art. 14 ENISA countdown** while keeping Tier-2/3 vendor names redacted (`[RLS BLINDED]`) for unauthorized callers.
- **Append-Only `pgcrypto` SHA-256 Attestation Chain (`public.verify_hash_chain`):** `BEFORE INSERT` triggers seal every compliance attestation into a linear SHA-256 chain; `BEFORE UPDATE OR DELETE` triggers enforce strict immutability.
- **Time-Bounded Revocable EU Auditor Grants (`public.auditor_grants`):** OEMs grant or revoke Notified Body audit access live; revoking drops the auditor to `0 rows` on compliance attestations and SBOMs immediately.

## AWS Agent Toolkit Proof

```bash
$ aws agent-toolkit add-skill --skill-name aws-amplify --agent kiro
  Installed aws-amplify (v3) to Kiro — ~/.kiro/skills.

$ aws agent-toolkit list-installed-skills
{
    "skills": [
        {
            "agent": "Kiro",
            "name": "aws-amplify",
            "path": "/home/ubuntu/.kiro/skills/aws-amplify/SKILL.md"
        }
    ]
}
```

## Run Locally (100% Parity with Amplify Gen 3 Cloud)

Prerequisites: Node.js 22.12+, Docker (or Finch), AWS CLI v2.35+.

```bash
npm install
aws amplifygen3 local run        # Boots PG 17 + Better Auth + PostgREST + Next.js, applies migrations
node scripts/seed-demo.mjs       # Seeds 6 Better Auth role accounts, 2 EU passports, CycloneDX SBOMs
node scripts/test-rls-adversarial.mjs   # Runs 16-case adversarial cross-tier RLS penetration suite
```

## Deploy to AWS Amplify Gen 3 (Basic Tier — $0.00/mo)

```bash
npm run build
aws amplifygen3 deploy --env preview
aws amplifygen3 deploy --env production
```

Optional first-party passwordless S3 evidence vault:

```bash
aws amplifygen3 integration connect s3 --name sbom_evidence --id <your-bucket-name> --env preview --env production
```

## Operating Cost (AWS Amplify Basic Plan)

| Resource | Basic Allowance | TierZero Usage Profile | Monthly Cost |
| :--- | :--- | :--- | :--- |
| Hosting + SSR Compute | 5 vCPU-hrs, 400 GB-hrs | Lightweight Next.js SSR + static assets | **$0.00** |
| Serverless Aurora PG 17 | 100 BCU-hrs, 1 GB storage | Auto-sleeps after 5m idle (0 BCU at rest) | **$0.00** |
| Bandwidth + Managed WAF | 100 GB transfer, 1M reqs | AWS WAF + Shield Standard included | **$0.00** |
| Live CVE Intelligence | Free OSV.dev public API | Zero paid third-party or LLM API keys | **$0.00** |
| **Total** | | | **$0.00 / mo** |

## License

MIT — see [LICENSE](./LICENSE).
