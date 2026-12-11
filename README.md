# TierZero — Blind Multi-Tier EU Digital Product Passport & CRA Compliance Vault

Built on **AWS Amplify Gen 3** (Aurora PostgreSQL 17, Better Auth, PostgREST Data API, Mandatory Row-Level Security, Scoped-IAM S3) using the **AWS Agent Toolkit `aws-amplify` (v3) skill**.

- **Live Deployment:** https://tierzero.amplify.app
- **Public QR Passport Example:** https://tierzero.amplify.app/passport/EU-BAT-2027-NX840
- **Demo Video (2:52, 1080p60):** https://youtu.be/WU7RXfakKdo
- **AWS Builder Center Submission (`#commercial-potential`):** https://builder.aws.com/project/3NLBtNy1y7a1lzr3ZAyy03SunRM/tierzero-blind-multi-tier-eu-digital-product-passport-and-cra-vault-on-aws-amplify-gen-3

## The Problem

Two EU regulations now enforce deep multi-tier supply-chain evidence collection across industrial & EV products:

1. **EU Battery Regulation (EU) 2023/1542:** Mandatory Digital Product Passports (DPP) for EV and industrial batteries (>2 kWh) take effect **February 18, 2027**, requiring lifecycle carbon footprints and recycled cobalt/lithium/nickel disclosures across supply-chain tiers (2031 Art. 8 minimums: 16% Co / 6% Li / 6% Ni).
2. **EU Cyber Resilience Act (EU) 2024/2847:** Mandatory 24-hour ENISA early-warning reporting for actively exploited vulnerabilities took effect **September 11, 2026**, requiring SBOM-backed vulnerability monitoring across embedded sub-tier firmware.

Tier-2/Tier-3 suppliers refuse to share unredacted BOMs or spreadsheets upstream because OEMs and horizontal rivals could disintermediate them using unit costs, margins, and upstream sub-supplier identities.

## Security & Database Architecture (PostgreSQL 17 RLS)

- **Asymmetric Multi-Tier RLS & Declarative Composite FKs (`migrations/`):** All 10 application tables enforce `ENABLE ROW LEVEL SECURITY` inside PostgreSQL 17. Direct table writes to `bom_nodes`, `sbom_packages`, and `compliance_attestations` are revoked from `authenticated`, and child tables are locked to their parent BOM node via composite foreign keys. `supplier_trade_secrets` is strictly isolated to the owning supplier (`OEM`, horizontal Tier-2 rivals, and EU Notified Body auditors receive `0 rows`).
- **Strict Redaction on Public `SECURITY DEFINER` RPCs (`public.compute_cve_blast_radius`, `public.verify_hash_chain`):** Direct `anon` `SELECT` on `vulnerability_alerts` is revoked; anonymous QR scanners and non-party callers access only redacted projections (`SEALED-T1/T2/T3`, `null` quantities/kinds, coordinated-disclosure placeholders for unpatched PURLs/summaries while keeping published CVE IDs visible for product-level risk awareness).
- **Issuer-Bound Revocable EU Auditor Grants (`public.auditor_grants`):** Enforced by composite FK `(passport_id, granted_by_org_id)` and `private.can_issue_audit_grant()` (requiring issuer `admin` role and `tier_level = 9` auditor recipient, capped at 90 days, with column-restricted `UPDATE (revoked_at, expires_at)`). Revoking drops auditor access to `0 rows` immediately.
- **Authenticated `/api/osv-scan` + Scoped-IAM S3 + PG17 `JSON_TABLE` (`public.ingest_cyclonedx_sbom`):** `/api/osv-scan` verifies the caller Better Auth JWT, BOM node ownership, and passport-to-node binding before archiving canonical UTF-8 CycloneDX JSON bytes to a private scoped-IAM S3 bucket (`sboms/` prefix), reserving a durable cross-instance PostgreSQL quota slot (`reserve_sbom_scan_slot`) before S3 writes, and sealing S3 archive provenance exclusively via AWS IAM SigV4 `service_role` (`seal_verified_s3_sbom` — revoked from `authenticated` so suppliers cannot mint S3 archive claims directly), and querying **OSV.dev** (non-generic PURLs only; bounded 8s timeout) supplemented by verified NVD demo reference fixtures.
- **Tamper-Evident Append-Only SHA-256 Chain (`public.verify_hash_chain`):** `BEFORE INSERT` triggers seal carbon, recycled material shares, S3 evidence key, and payload into a linear `pgcrypto` SHA-256 chain; `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers protect against application-role mutation, and verification asserts both `lag(record_hash) = prev_hash` and `GENESIS:<passport_code>`.
- **Server-Side CRA Clock Guard (`private.va_clock_guard`):** `detected_at` and `enisa_24h_deadline_at` are assigned server-side and preserved on rescan so repeated SBOM uploads cannot reset the statutory 24-hour clock or reopen patched advisories.

> **Demo Environment Disclosure:** The live deployment uses intentionally public synthetic demo credentials (`TierZero2027!`) across 6 fictional organizations so judges can test live Better Auth JWT role switching and RLS boundaries in one click. Direct `INSERT` and `UPDATE` on `product_passports` are revoked from `authenticated` and `/api/osv-scan` enforces per-user rate throttling to prevent demo defacement or S3 burst abuse; production customer deployments should disable public sign-up and isolate demo fixtures from customer data.

## AWS Agent Toolkit Proof

```bash
$ aws agent-toolkit add-skill --skill-name aws-amplify --agent kiro
  Installed aws-amplify (v3) to Kiro — ~/.kiro/skills.
```

## Run Locally & Verify (25-Test Adversarial Suite)

Prerequisites: Node.js 22.12+, Docker (or Finch), AWS CLI v2.35+.

```bash
npm install
aws amplifygen3 local run               # Boots PG 17 + Better Auth + PostgREST + Next.js, applies migrations
node scripts/seed-demo.mjs              # Seeds 6 Better Auth role accounts, 2 EU passports, CycloneDX SBOMs
node scripts/test-rls-adversarial.mjs   # Runs 25-point adversarial RLS, privilege-escalation & API suite
```

## Deploy to AWS Amplify Gen 3 (Basic Plan — $0.00/mo Allowance)

```bash
npm run build
aws amplifygen3 integration connect s3 --name tierzero-sbom-evidence --id <your-bucket> --env production
aws amplifygen3 deploy --env production
```

## License

MIT — see [LICENSE](./LICENSE).
