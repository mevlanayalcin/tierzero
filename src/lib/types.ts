export type DemoRoleId =
  | 'anon'
  | 'oem'
  | 'tier1'
  | 'tier2_cell'
  | 'tier2_rival'
  | 'tier3_bms'
  | 'auditor';

export interface DemoRoleDescriptor {
  id: DemoRoleId;
  label: string;
  shortLabel: string;
  orgName: string;
  tierBadge: string;
  email: string | null;
  summary: string;
  expectedSecrets: string;
}

export const DEMO_ROLES: DemoRoleDescriptor[] = [
  {
    id: 'anon',
    label: 'Public QR Scanner (anon)',
    shortLabel: 'Public (anon)',
    orgName: 'Unauthenticated Visitor',
    tierBadge: 'ROLE: anon',
    email: null,
    summary: 'Zero-login EU Digital Product Passport & CRA public advisory view.',
    expectedSecrets: 'DENIED_BY_GRANT (0 rows)',
  },
  {
    id: 'oem',
    label: 'NordVolt Mobility (Tier-0 OEM)',
    shortLabel: 'OEM (Tier-0)',
    orgName: 'NordVolt Mobility GmbH (DE)',
    tierBadge: 'TIER-0 OEM',
    email: 'oem@nordvolt-mobility.example',
    summary: 'Sees direct Tier-1 supplier & blind compliance rollup; blinded from Tier-2/3 identities & costs.',
    expectedSecrets: 'FILTERED_BY_RLS (0 rows)',
  },
  {
    id: 'tier1',
    label: 'AlpinPack Thermal (Tier-1)',
    shortLabel: 'Tier-1 Pack',
    orgName: 'AlpinPack Thermal Systems AG (AT)',
    tierBadge: 'TIER-1 PACK',
    email: 'tier1@alpinpack.example',
    summary: 'Sees own module secrets & direct Tier-2 cell suppliers; blinded from Tier-3 BMS firmware.',
    expectedSecrets: 'Own row only (1 row)',
  },
  {
    id: 'tier2_cell',
    label: 'BalticCell Electrochem (Tier-2 A)',
    shortLabel: 'Tier-2 Cell A',
    orgName: 'BalticCell Electrochem OU (EE)',
    tierBadge: 'TIER-2 CELL A',
    email: 'tier2-cell@balticcell.example',
    summary: 'Sees own NMC-811 formula & Tier-3 BMS supplier; 0 rows from rival RhineCell.',
    expectedSecrets: 'Own row only (1 row)',
  },
  {
    id: 'tier2_rival',
    label: 'RhineCell Energy (Tier-2 Rival B)',
    shortLabel: 'Tier-2 Rival B',
    orgName: 'RhineCell Energy GmbH (DE)',
    tierBadge: 'TIER-2 RIVAL',
    email: 'tier2-rival@rhinecell.example',
    summary: 'Horizontal rival on the same EV battery pack; strictly isolated from BalticCell & Helios.',
    expectedSecrets: 'Own row only (1 row)',
  },
  {
    id: 'tier3_bms',
    label: 'Helios Embedded BMS (Tier-3)',
    shortLabel: 'Tier-3 Firmware',
    orgName: 'Helios Embedded Controls S.r.l. (IT)',
    tierBadge: 'TIER-3 FIRMWARE',
    email: 'tier3-bms@helios-bms.example',
    summary: 'Ingests CycloneDX 1.5 SBOMs via PG 17 JSON_TABLE & scans live CVEs via OSV.dev.',
    expectedSecrets: 'Own rows only (2 rows)',
  },
  {
    id: 'auditor',
    label: 'EuroCert 2941 (EU Auditor)',
    shortLabel: 'EU Auditor',
    orgName: 'EuroCert Notified Body 2941 (BE)',
    tierBadge: 'EU AUDITOR',
    email: 'auditor@tuv-notified.example',
    summary: 'Time-bounded revocable grant: audits compliance & SBOMs, still gets 0 trade-secret rows.',
    expectedSecrets: 'FILTERED_BY_RLS (0 rows)',
  },
];

export interface TierBreakdown {
  tier_depth: number;
  component_count: number;
  tier_carbon_kg_co2e: number;
  attested_records: number;
  all_public: boolean;
}

export interface PassportRollupResponse {
  found: boolean;
  passport_code?: string;
  passport?: {
    id: number;
    passport_code: string;
    product_name: string;
    product_category: string;
    gtin: string;
    batch_lot: string;
    issuer_name: string;
    battery_capacity_kwh: number | null;
    chemistry_spec: string | null;
    eu_dpp_deadline: string;
    cra_category: string;
    public_summary: string;
  };
  blind_rollup?: {
    total_carbon_kg_co2e: number;
    carbon_per_kwh_kg: number | null;
    recycled_cobalt_pct: number | null;
    recycled_lithium_pct: number | null;
    recycled_nickel_pct: number | null;
    meets_eu_2031_recycled_targets?: boolean;
    sealed_bom_nodes: number;
    max_tier_depth: number;
    verified_sbom_packages: number;
    attestation_count: number;
    hash_chain_valid: boolean;
    latest_chain_hash: string | null;
    open_critical_cves: number;
    open_total_cves: number;
    earliest_enisa_24h_deadline: string | null;
    tier_breakdown: TierBreakdown[];
  };
}

export interface TopologyNode {
  id: number;
  parent_node_id: number | null;
  tier_depth: number;
  component_code: string;
  component_name: string;
  component_kind: string | null;
  quantity_per_unit: number | null;
  supplier_visible: boolean;
  supplier_display: string;
  direct_cve_count: number;
  has_transitive_cve: boolean;
}

export interface BlastRadiusImpact {
  alert_id: number;
  cve_id: string;
  osv_id: string | null;
  severity: string;
  cvss_score: number;
  actively_exploited: boolean;
  cra_status: string;
  enisa_24h_deadline_at: string;
  affected_purl: string;
  fixed_version: string | null;
  summary: string;
  origin_tier: number;
  hops_to_finished_product: number;
  propagation_path: string[];
  propagation_node_ids?: number[];
}

export interface BlastRadiusResponse {
  found: boolean;
  passport_code?: string;
  topology?: TopologyNode[];
  blast_radius_impacts?: BlastRadiusImpact[];
}

export interface HashChainLink {
  attestation_id: number;
  tier_depth: number;
  component_code: string;
  attestation_type: string;
  prev_hash_prefix: string;
  stored_hash_prefix: string;
  valid: boolean;
  created_at: string;
}

export interface HashChainResponse {
  found: boolean;
  passport_code?: string;
  chain_valid?: boolean;
  links?: HashChainLink[];
}

export interface RlsProbeResponse {
  pg_current_user: string;
  auth_uid: string | null;
  memberships: Array<{
    org_id: number;
    slug: string;
    name: string;
    tier_level: number;
    tier_label: string;
    role_code: string;
  }>;
  visible_counts: {
    organizations: number;
    bom_nodes: number;
    supplier_trade_secrets: { rows: number; enforcement: string };
    compliance_attestations: { rows: number; enforcement: string };
    sbom_packages: { rows: number; enforcement: string };
    vulnerability_alerts: number;
  };
}

export interface TradeSecretRow {
  id: number;
  bom_node_id: number;
  supplier_org_id: number;
  unit_cost_eur: number;
  internal_margin_pct: number;
  upstream_sub_supplier_name: string;
  proprietary_spec: string;
  contract_ref: string;
}

export interface SbomPackageRow {
  id: number;
  passport_id: number;
  bom_node_id: number;
  pkg_name: string;
  pkg_version: string;
  purl: string;
  ecosystem: string;
  license_spdx: string;
  ingested_at: string;
}

export interface AuditorGrantRow {
  id: number;
  passport_id: number;
  scope_label: string;
  expires_at: string;
  revoked_at: string | null;
}

export interface TraceLogEntry {
  id: string;
  ts: string;
  method: string;
  endpoint: string;
  pgRole: string;
  status: number | string;
  summary: string;
}
