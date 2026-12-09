-- TierZero Core Schema: Blind Multi-Tier EU Battery DPP & CRA Compliance Vault
-- Built natively for AWS Amplify Gen 3 (Aurora PostgreSQL 17 + Better Auth + PostgREST + RLS)

create extension if not exists "pgcrypto" with schema extensions cascade;
create extension if not exists "pg_trgm" with schema extensions cascade;
create extension if not exists "ltree" with schema extensions cascade;

create schema if not exists private;

-- ============================================================================
-- 1. ORGANIZATIONS & MEMBERSHIPS
-- ============================================================================

create table public.organizations (
  id bigint generated always as identity primary key,
  slug text not null unique,
  name text not null,
  tier_level int not null check (tier_level in (0, 1, 2, 3, 9)),
  tier_label text not null,
  country_code text not null,
  eu_eori text,
  is_public_issuer boolean not null default false,
  created_at timestamptz not null default now()
);

create table public.org_memberships (
  id bigint generated always as identity primary key,
  org_id bigint not null references public.organizations(id) on delete cascade,
  user_id text not null references auth."user"(id) on delete cascade,
  role_code text not null check (role_code in ('admin', 'compliance', 'engineer', 'auditor')),
  display_title text not null,
  created_at timestamptz not null default now(),
  unique (org_id, user_id)
);

create index org_memberships_user_idx on public.org_memberships (user_id);
create index org_memberships_org_idx on public.org_memberships (org_id);

-- ============================================================================
-- 2. DIGITAL PRODUCT PASSPORTS (EU Battery Reg 2023/1542 & EU CRA 2024/2847)
-- ============================================================================

create table public.product_passports (
  id bigint generated always as identity primary key,
  passport_code text not null unique,
  product_name text not null,
  product_category text not null check (product_category in ('EV_BATTERY', 'INDUSTRIAL_BATTERY', 'IOT_CONTROLLER')),
  gtin text not null,
  batch_lot text not null,
  issuer_org_id bigint not null references public.organizations(id),
  battery_capacity_kwh numeric(10, 2),
  chemistry_spec text,
  eu_dpp_deadline date not null,
  cra_category text not null,
  public_summary text not null,
  is_published boolean not null default true,
  search_tsv tsvector generated always as (
    to_tsvector('english', coalesce(passport_code, '') || ' ' || coalesce(product_name, '') || ' ' || coalesce(chemistry_spec, '') || ' ' || coalesce(public_summary, ''))
  ) stored,
  created_at timestamptz not null default now()
);

create index product_passports_tsv_idx on public.product_passports using gin (search_tsv);
create index product_passports_name_trgm_idx on public.product_passports using gin (product_name extensions.gin_trgm_ops);

-- ============================================================================
-- 3. TIME-BOUNDED, REVOCABLE EU AUDITOR GRANTS
-- ============================================================================

create table public.auditor_grants (
  id bigint generated always as identity primary key,
  passport_id bigint not null references public.product_passports(id) on delete cascade,
  granted_by_org_id bigint not null references public.organizations(id),
  auditor_user_id text not null references auth."user"(id) on delete cascade,
  auditor_org_id bigint not null references public.organizations(id),
  scope_label text not null default 'EU_DPP_AND_CRA_AUDIT',
  expires_at timestamptz not null,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);

create index auditor_grants_lookup_idx on public.auditor_grants (passport_id, auditor_user_id);

-- ============================================================================
-- 4. MULTI-TIER BOM GRAPH (Asymmetric Visibility + ltree Hierarchy)
-- ============================================================================

create table public.bom_nodes (
  id bigint generated always as identity primary key,
  passport_id bigint not null references public.product_passports(id) on delete cascade,
  parent_node_id bigint references public.bom_nodes(id) on delete cascade,
  ltree_path extensions.ltree not null,
  tier_depth int not null check (tier_depth between 0 and 5),
  component_code text not null,
  component_name text not null,
  component_kind text not null check (component_kind in ('PACK', 'MODULE', 'CELL', 'BMS_HARDWARE', 'FIRMWARE', 'SOFTWARE_PKG')),
  supplier_org_id bigint not null references public.organizations(id),
  buyer_org_id bigint references public.organizations(id),
  quantity_per_unit numeric(10, 3) not null default 1,
  is_public_component boolean not null default false,
  created_at timestamptz not null default now(),
  unique (passport_id, component_code)
);

create index bom_nodes_passport_idx on public.bom_nodes (passport_id);
create index bom_nodes_supplier_idx on public.bom_nodes (supplier_org_id);
create index bom_nodes_buyer_idx on public.bom_nodes (buyer_org_id);
create index bom_nodes_ltree_idx on public.bom_nodes using gist (ltree_path);

-- ============================================================================
-- 5. SUPPLIER TRADE SECRETS (STRICTLY SEALED TO OWN SUPPLIER ONLY)
-- ============================================================================

create table public.supplier_trade_secrets (
  id bigint generated always as identity primary key,
  bom_node_id bigint not null unique references public.bom_nodes(id) on delete cascade,
  supplier_org_id bigint not null references public.organizations(id),
  unit_cost_eur numeric(12, 4) not null,
  internal_margin_pct numeric(6, 2) not null,
  upstream_sub_supplier_name text not null,
  proprietary_spec text not null,
  contract_ref text not null,
  updated_at timestamptz not null default now()
);

create index trade_secrets_supplier_idx on public.supplier_trade_secrets (supplier_org_id);

-- ============================================================================
-- 6. CRYPTOGRAPHICALLY HASH-CHAINED COMPLIANCE ATTESTATIONS (APPEND-ONLY)
-- ============================================================================

create table public.compliance_attestations (
  id bigint generated always as identity primary key,
  passport_id bigint not null references public.product_passports(id) on delete cascade,
  bom_node_id bigint not null references public.bom_nodes(id) on delete cascade,
  supplier_org_id bigint not null references public.organizations(id),
  attestation_type text not null check (attestation_type in ('CARBON_FOOTPRINT', 'RECYCLED_CONTENT', 'CRA_SBOM', 'DUE_DILIGENCE')),
  carbon_kg_co2e_per_unit numeric(12, 4) not null default 0,
  recycled_cobalt_pct numeric(5, 2),
  recycled_lithium_pct numeric(5, 2),
  recycled_nickel_pct numeric(5, 2),
  s3_evidence_key text,
  payload_json jsonb not null default '{}'::jsonb,
  prev_hash text not null default '',
  record_hash text not null default '',
  created_by text default auth.uid(),
  created_at timestamptz not null default now()
);

create index attestations_passport_idx on public.compliance_attestations (passport_id, id);
create index attestations_supplier_idx on public.compliance_attestations (supplier_org_id);

-- ============================================================================
-- 7. SBOM PACKAGES (Shredded natively from CycloneDX 1.5 via PG17 JSON_TABLE)
-- ============================================================================

create table public.sbom_packages (
  id bigint generated always as identity primary key,
  passport_id bigint not null references public.product_passports(id) on delete cascade,
  bom_node_id bigint not null references public.bom_nodes(id) on delete cascade,
  supplier_org_id bigint not null references public.organizations(id),
  bom_ref text not null default '',
  pkg_name text not null,
  pkg_version text not null,
  purl text not null,
  ecosystem text not null default 'generic',
  license_spdx text not null default 'UNKNOWN',
  raw_source_hash text not null,
  ingested_at timestamptz not null default now(),
  unique (bom_node_id, purl)
);

create index sbom_packages_passport_idx on public.sbom_packages (passport_id);
create index sbom_packages_supplier_idx on public.sbom_packages (supplier_org_id);
create index sbom_packages_purl_trgm_idx on public.sbom_packages using gin (purl extensions.gin_trgm_ops);

-- ============================================================================
-- 8. CRA VULNERABILITY ALERTS & 24-HOUR ENISA CLOCK
-- ============================================================================

create table public.vulnerability_alerts (
  id bigint generated always as identity primary key,
  passport_id bigint not null references public.product_passports(id) on delete cascade,
  bom_node_id bigint not null references public.bom_nodes(id) on delete cascade,
  sbom_package_id bigint references public.sbom_packages(id) on delete set null,
  cve_id text not null,
  osv_id text not null,
  severity text not null check (severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  cvss_score numeric(3, 1) not null default 7.5,
  actively_exploited boolean not null default false,
  summary text not null,
  affected_purl text not null,
  fixed_version text,
  detected_at timestamptz not null default now(),
  enisa_24h_deadline_at timestamptz not null default (now() + interval '24 hours'),
  cra_status text not null default 'OPEN_24H_CLOCK' check (cra_status in ('OPEN_24H_CLOCK', 'EARLY_WARNING_FILED', 'PATCHED', 'MITIGATED')),
  is_public_advisory boolean not null default true,
  search_tsv tsvector generated always as (
    to_tsvector('english', coalesce(cve_id, '') || ' ' || coalesce(osv_id, '') || ' ' || coalesce(summary, '') || ' ' || coalesce(affected_purl, ''))
  ) stored,
  unique (bom_node_id, cve_id)
);

create index vuln_alerts_passport_idx on public.vulnerability_alerts (passport_id);
create index vuln_alerts_tsv_idx on public.vulnerability_alerts using gin (search_tsv);

-- ============================================================================
-- 9. PRIVATE SECURITY DEFINER HELPERS (No RLS Recursion, Off /rest/rpc)
-- ============================================================================

create or replace function private.my_org_ids()
returns setof bigint
language sql
stable
security definer
set search_path = ''
as $$
  select om.org_id
  from public.org_memberships om
  where om.user_id = (select auth.uid())
$$;

create or replace function private.is_active_auditor_for_passport(p_passport_id bigint)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.auditor_grants ag
    where ag.passport_id = p_passport_id
      and ag.auditor_user_id = (select auth.uid())
      and ag.revoked_at is null
      and ag.expires_at > now()
  )
$$;

create or replace function private.visible_counterparty_org_ids()
returns setof bigint
language sql
stable
security definer
set search_path = ''
as $$
  select distinct bn.supplier_org_id
  from public.bom_nodes bn
  where bn.buyer_org_id in (select private.my_org_ids())
  union
  select distinct bn.buyer_org_id
  from public.bom_nodes bn
  where bn.supplier_org_id in (select private.my_org_ids())
    and bn.buyer_org_id is not null
  union
  select distinct bn.supplier_org_id
  from public.bom_nodes bn
  where private.is_active_auditor_for_passport(bn.passport_id)
$$;

create or replace function private.compute_attestation_digest(
  p_prev_hash text,
  p_passport_id bigint,
  p_bom_node_id bigint,
  p_supplier_org_id bigint,
  p_attestation_type text,
  p_carbon numeric,
  p_payload jsonb
)
returns text
language sql
immutable
set search_path = ''
as $$
  select encode(
    extensions.digest(
      convert_to(
        coalesce(p_prev_hash, '') || '|' ||
        p_passport_id::text || '|' ||
        p_bom_node_id::text || '|' ||
        p_supplier_org_id::text || '|' ||
        p_attestation_type || '|' ||
        coalesce(round(p_carbon, 4)::text, '0.0000') || '|' ||
        coalesce(p_payload::text, '{}'),
        'UTF8'
      ),
      'sha256'
    ),
    'hex'
  )
$$;

create or replace function private.seal_attestation_hash()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_prev_hash text;
  v_passport_code text;
begin
  select pp.passport_code into v_passport_code
  from public.product_passports pp
  where pp.id = new.passport_id
  for update;

  select ca.record_hash into v_prev_hash
  from public.compliance_attestations ca
  where ca.passport_id = new.passport_id
  order by ca.id desc
  limit 1;

  if v_prev_hash is null then
    v_prev_hash := 'GENESIS:' || coalesce(v_passport_code, new.passport_id::text);
  end if;

  new.prev_hash := v_prev_hash;
  new.record_hash := private.compute_attestation_digest(
    new.prev_hash,
    new.passport_id,
    new.bom_node_id,
    new.supplier_org_id,
    new.attestation_type,
    new.carbon_kg_co2e_per_unit,
    new.payload_json
  );
  return new;
end;
$$;

create or replace function private.block_attestation_mutation()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'compliance_attestations is append-only and cryptographically sealed'
    using errcode = '42501';
end;
$$;

create trigger trg_seal_attestation_hash
  before insert on public.compliance_attestations
  for each row execute function private.seal_attestation_hash();

create trigger trg_block_attestation_mutation
  before update or delete on public.compliance_attestations
  for each row execute function private.block_attestation_mutation();

grant usage on schema private to authenticated, anon;
grant execute on function private.my_org_ids() to authenticated;
grant execute on function private.is_active_auditor_for_passport(bigint) to authenticated;
grant execute on function private.visible_counterparty_org_ids() to authenticated;

-- ============================================================================
-- 10. ROW LEVEL SECURITY POLICIES & LEAST-PRIVILEGE GRANTS
-- ============================================================================

alter table public.organizations enable row level security;
alter table public.org_memberships enable row level security;
alter table public.product_passports enable row level security;
alter table public.auditor_grants enable row level security;
alter table public.bom_nodes enable row level security;
alter table public.supplier_trade_secrets enable row level security;
alter table public.compliance_attestations enable row level security;
alter table public.sbom_packages enable row level security;
alter table public.vulnerability_alerts enable row level security;

create policy "orgs_select_anon" on public.organizations for select to anon
  using (is_public_issuer = true);
create policy "orgs_select_auth" on public.organizations for select to authenticated
  using (
    is_public_issuer = true
    or id in (select private.my_org_ids())
    or id in (select private.visible_counterparty_org_ids())
  );

create policy "memberships_select_own" on public.org_memberships for select to authenticated
  using (org_id in (select private.my_org_ids()));

create policy "passports_select_public" on public.product_passports for select to anon, authenticated
  using (is_published = true or issuer_org_id in (select private.my_org_ids()));
create policy "passports_insert_issuer" on public.product_passports for insert to authenticated
  with check (issuer_org_id in (select private.my_org_ids()));
create policy "passports_update_issuer" on public.product_passports for update to authenticated
  using (issuer_org_id in (select private.my_org_ids()))
  with check (issuer_org_id in (select private.my_org_ids()));

create policy "auditor_grants_select" on public.auditor_grants for select to authenticated
  using (
    granted_by_org_id in (select private.my_org_ids())
    or auditor_user_id = (select auth.uid())
  );
create policy "auditor_grants_insert_issuer" on public.auditor_grants for insert to authenticated
  with check (granted_by_org_id in (select private.my_org_ids()));
create policy "auditor_grants_update_issuer" on public.auditor_grants for update to authenticated
  using (granted_by_org_id in (select private.my_org_ids()))
  with check (granted_by_org_id in (select private.my_org_ids()));

create policy "bom_select_anon" on public.bom_nodes for select to anon
  using (is_public_component = true);
create policy "bom_select_auth" on public.bom_nodes for select to authenticated
  using (
    is_public_component = true
    or supplier_org_id in (select private.my_org_ids())
    or buyer_org_id in (select private.my_org_ids())
    or private.is_active_auditor_for_passport(passport_id)
  );
create policy "bom_insert_supplier" on public.bom_nodes for insert to authenticated
  with check (supplier_org_id in (select private.my_org_ids()));

create policy "secrets_select_own_supplier" on public.supplier_trade_secrets for select to authenticated
  using (supplier_org_id in (select private.my_org_ids()));
create policy "secrets_insert_own_supplier" on public.supplier_trade_secrets for insert to authenticated
  with check (supplier_org_id in (select private.my_org_ids()));
create policy "secrets_update_own_supplier" on public.supplier_trade_secrets for update to authenticated
  using (supplier_org_id in (select private.my_org_ids()))
  with check (supplier_org_id in (select private.my_org_ids()));

create policy "attestations_select_scoped" on public.compliance_attestations for select to authenticated
  using (
    supplier_org_id in (select private.my_org_ids())
    or private.is_active_auditor_for_passport(passport_id)
  );
create policy "attestations_insert_own_supplier" on public.compliance_attestations for insert to authenticated
  with check (supplier_org_id in (select private.my_org_ids()));

create policy "sbom_select_scoped" on public.sbom_packages for select to authenticated
  using (
    supplier_org_id in (select private.my_org_ids())
    or private.is_active_auditor_for_passport(passport_id)
  );
create policy "sbom_insert_own_supplier" on public.sbom_packages for insert to authenticated
  with check (supplier_org_id in (select private.my_org_ids()));

create policy "vulns_select_public_or_scoped" on public.vulnerability_alerts for select to anon, authenticated
  using (
    is_public_advisory = true
    or exists (
      select 1 from public.bom_nodes bn
      where bn.id = vulnerability_alerts.bom_node_id
        and (
          bn.supplier_org_id in (select private.my_org_ids())
          or bn.buyer_org_id in (select private.my_org_ids())
        )
    )
    or private.is_active_auditor_for_passport(passport_id)
  );
create policy "vulns_insert_supplier_or_issuer" on public.vulnerability_alerts for insert to authenticated
  with check (
    exists (
      select 1 from public.bom_nodes bn
      join public.product_passports pp on pp.id = bn.passport_id
      where bn.id = vulnerability_alerts.bom_node_id
        and (
          bn.supplier_org_id in (select private.my_org_ids())
          or pp.issuer_org_id in (select private.my_org_ids())
        )
    )
  );
create policy "vulns_update_supplier_or_issuer" on public.vulnerability_alerts for update to authenticated
  using (
    exists (
      select 1 from public.bom_nodes bn
      join public.product_passports pp on pp.id = bn.passport_id
      where bn.id = vulnerability_alerts.bom_node_id
        and (
          bn.supplier_org_id in (select private.my_org_ids())
          or pp.issuer_org_id in (select private.my_org_ids())
        )
    )
  )
  with check (
    exists (
      select 1 from public.bom_nodes bn
      join public.product_passports pp on pp.id = bn.passport_id
      where bn.id = vulnerability_alerts.bom_node_id
        and (
          bn.supplier_org_id in (select private.my_org_ids())
          or pp.issuer_org_id in (select private.my_org_ids())
        )
    )
  );

grant select on public.organizations to anon, authenticated;
grant select on public.org_memberships to authenticated;
grant select on public.product_passports to anon, authenticated;
grant insert, update on public.product_passports to authenticated;
grant select, insert, update on public.auditor_grants to authenticated;
grant select on public.bom_nodes to anon, authenticated;
grant insert on public.bom_nodes to authenticated;
grant select, insert, update on public.supplier_trade_secrets to authenticated;
grant select, insert on public.compliance_attestations to authenticated;
grant select, insert on public.sbom_packages to authenticated;
grant select on public.vulnerability_alerts to anon, authenticated;
grant insert, update on public.vulnerability_alerts to authenticated;

-- ============================================================================
-- 11. PUBLIC RPC FUNCTIONS (PG 17 JSON_TABLE, Recursive BOM, Blind Rollup, Hash Verify)
-- ============================================================================

create or replace function public.get_passport_rollup(p_passport_code text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_passport public.product_passports%rowtype;
  v_issuer_name text;
  v_total_carbon numeric;
  v_avg_cobalt numeric;
  v_avg_lithium numeric;
  v_avg_nickel numeric;
  v_total_nodes int;
  v_total_tiers int;
  v_sbom_count int;
  v_attestation_count int;
  v_latest_hash text;
  v_chain_broken int;
  v_open_critical int;
  v_open_total int;
  v_earliest_enisa timestamptz;
  v_tier_breakdown jsonb;
begin
  select * into v_passport
  from public.product_passports
  where passport_code = p_passport_code
    and is_published = true;

  if not found then
    return jsonb_build_object('found', false, 'passport_code', p_passport_code);
  end if;

  select name into v_issuer_name from public.organizations where id = v_passport.issuer_org_id;

  select
    coalesce(sum(ca.carbon_kg_co2e_per_unit * bn.quantity_per_unit), 0),
    round(avg(ca.recycled_cobalt_pct) filter (where ca.recycled_cobalt_pct is not null), 2),
    round(avg(ca.recycled_lithium_pct) filter (where ca.recycled_lithium_pct is not null), 2),
    round(avg(ca.recycled_nickel_pct) filter (where ca.recycled_nickel_pct is not null), 2),
    count(*)
  into v_total_carbon, v_avg_cobalt, v_avg_lithium, v_avg_nickel, v_attestation_count
  from public.compliance_attestations ca
  join public.bom_nodes bn on bn.id = ca.bom_node_id
  where ca.passport_id = v_passport.id;

  select count(*), coalesce(max(tier_depth), 0)
  into v_total_nodes, v_total_tiers
  from public.bom_nodes
  where passport_id = v_passport.id;

  select count(*) into v_sbom_count
  from public.sbom_packages
  where passport_id = v_passport.id;

  select record_hash into v_latest_hash
  from public.compliance_attestations
  where passport_id = v_passport.id
  order by id desc
  limit 1;

  select count(*) into v_chain_broken
  from public.compliance_attestations ca
  where ca.passport_id = v_passport.id
    and ca.record_hash <> private.compute_attestation_digest(
      ca.prev_hash, ca.passport_id, ca.bom_node_id, ca.supplier_org_id,
      ca.attestation_type, ca.carbon_kg_co2e_per_unit, ca.payload_json
    );

  select
    count(*) filter (where severity = 'CRITICAL' and cra_status <> 'PATCHED'),
    count(*) filter (where cra_status <> 'PATCHED'),
    min(enisa_24h_deadline_at) filter (where actively_exploited = true and cra_status = 'OPEN_24H_CLOCK')
  into v_open_critical, v_open_total, v_earliest_enisa
  from public.vulnerability_alerts
  where passport_id = v_passport.id;

  select coalesce(jsonb_agg(t order by t.tier_depth), '[]'::jsonb)
  into v_tier_breakdown
  from (
    select
      bn.tier_depth,
      count(distinct bn.id) as component_count,
      round(coalesce(sum(ca.carbon_kg_co2e_per_unit * bn.quantity_per_unit), 0), 2) as tier_carbon_kg_co2e,
      count(distinct ca.id) as attested_records,
      bool_and(bn.is_public_component) as all_public
    from public.bom_nodes bn
    left join public.compliance_attestations ca on ca.bom_node_id = bn.id
    where bn.passport_id = v_passport.id
    group by bn.tier_depth
  ) t;

  return jsonb_build_object(
    'found', true,
    'passport', jsonb_build_object(
      'id', v_passport.id,
      'passport_code', v_passport.passport_code,
      'product_name', v_passport.product_name,
      'product_category', v_passport.product_category,
      'gtin', v_passport.gtin,
      'batch_lot', v_passport.batch_lot,
      'issuer_name', v_issuer_name,
      'battery_capacity_kwh', v_passport.battery_capacity_kwh,
      'chemistry_spec', v_passport.chemistry_spec,
      'eu_dpp_deadline', v_passport.eu_dpp_deadline,
      'cra_category', v_passport.cra_category,
      'public_summary', v_passport.public_summary
    ),
    'blind_rollup', jsonb_build_object(
      'total_carbon_kg_co2e', round(v_total_carbon, 2),
      'carbon_per_kwh_kg', case when v_passport.battery_capacity_kwh > 0 then round(v_total_carbon / v_passport.battery_capacity_kwh, 2) else null end,
      'recycled_cobalt_pct', v_avg_cobalt,
      'recycled_lithium_pct', v_avg_lithium,
      'recycled_nickel_pct', v_avg_nickel,
      'sealed_bom_nodes', v_total_nodes,
      'max_tier_depth', v_total_tiers,
      'verified_sbom_packages', v_sbom_count,
      'attestation_count', v_attestation_count,
      'hash_chain_valid', (v_chain_broken = 0 and v_attestation_count > 0),
      'latest_chain_hash', v_latest_hash,
      'open_critical_cves', v_open_critical,
      'open_total_cves', v_open_total,
      'earliest_enisa_24h_deadline', v_earliest_enisa,
      'tier_breakdown', v_tier_breakdown
    )
  );
end;
$$;

create or replace function public.ingest_cyclonedx_sbom(
  p_bom_node_id bigint,
  p_sbom jsonb,
  p_s3_key text default null
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_node public.bom_nodes%rowtype;
  v_inserted int := 0;
  v_sbom_hash text;
  v_att_hash text;
begin
  select * into v_node from public.bom_nodes where id = p_bom_node_id;
  if not found then
    raise exception 'BOM node not found' using errcode = 'P0002';
  end if;

  if not exists (
    select 1 from public.org_memberships om
    where om.org_id = v_node.supplier_org_id
      and om.user_id = (select auth.uid())
  ) then
    raise exception 'RLS denied: caller is not a member of owning supplier org' using errcode = '42501';
  end if;

  v_sbom_hash := encode(extensions.digest(convert_to(p_sbom::text, 'UTF8'), 'sha256'), 'hex');

  with parsed as (
    select
      jt.bom_ref,
      jt.pkg_name,
      jt.pkg_version,
      coalesce(nullif(jt.purl, ''), 'pkg:generic/' || jt.pkg_name || '@' || jt.pkg_version) as purl,
      case
        when jt.purl like 'pkg:npm/%' then 'npm'
        when jt.purl like 'pkg:pypi/%' then 'PyPI'
        when jt.purl like 'pkg:cargo/%' then 'crates.io'
        when jt.purl like 'pkg:golang/%' then 'Go'
        when jt.purl like 'pkg:maven/%' then 'Maven'
        else 'C/Embedded'
      end as ecosystem,
      jt.license_spdx
    from json_table(
      p_sbom,
      '$.components[*]'
      columns (
        bom_ref text path '$."bom-ref"' default '' on empty,
        pkg_name text path '$.name' default '' on empty,
        pkg_version text path '$.version' default '0.0.0' on empty,
        purl text path '$.purl' default '' on empty,
        license_spdx text path '$.licenses[0].license.id' default 'UNKNOWN' on empty
      )
    ) as jt
    where jt.pkg_name <> ''
  ),
  upserted as (
    insert into public.sbom_packages (
      passport_id, bom_node_id, supplier_org_id, bom_ref,
      pkg_name, pkg_version, purl, ecosystem, license_spdx, raw_source_hash
    )
    select
      v_node.passport_id, v_node.id, v_node.supplier_org_id, p.bom_ref,
      p.pkg_name, p.pkg_version, p.purl, p.ecosystem, p.license_spdx, v_sbom_hash
    from parsed p
    on conflict (bom_node_id, purl) do update
      set pkg_version = excluded.pkg_version,
          license_spdx = excluded.license_spdx,
          raw_source_hash = excluded.raw_source_hash,
          ingested_at = now()
    returning id
  )
  select count(*) into v_inserted from upserted;

  insert into public.compliance_attestations (
    passport_id, bom_node_id, supplier_org_id, attestation_type,
    carbon_kg_co2e_per_unit, s3_evidence_key, payload_json, created_by
  ) values (
    v_node.passport_id, v_node.id, v_node.supplier_org_id, 'CRA_SBOM',
    0,
    p_s3_key,
    jsonb_build_object(
      'format', coalesce(p_sbom->>'bomFormat', 'CycloneDX'),
      'specVersion', coalesce(p_sbom->>'specVersion', '1.5'),
      'components_shredded', v_inserted,
      'sbom_sha256', v_sbom_hash
    ),
    (select auth.uid())
  )
  returning record_hash into v_att_hash;

  return jsonb_build_object(
    'ok', true,
    'bom_node_id', p_bom_node_id,
    'components_ingested', v_inserted,
    'sbom_sha256', v_sbom_hash,
    'attestation_record_hash', v_att_hash
  );
end;
$$;

create or replace function public.compute_cve_blast_radius(p_passport_code text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_passport_id bigint;
  v_caller_orgs bigint[];
  v_is_auditor boolean := false;
  v_nodes jsonb;
  v_impacts jsonb;
begin
  select id into v_passport_id
  from public.product_passports
  where passport_code = p_passport_code and is_published = true;

  if v_passport_id is null then
    return jsonb_build_object('found', false);
  end if;

  if (select auth.uid()) is not null then
    select coalesce(array_agg(org_id), '{}') into v_caller_orgs from private.my_org_ids();
    v_is_auditor := private.is_active_auditor_for_passport(v_passport_id);
  else
    v_caller_orgs := '{}';
  end if;

  with recursive impacted as (
    select
      va.id as alert_id,
      va.cve_id,
      va.osv_id,
      va.severity,
      va.cvss_score,
      va.actively_exploited,
      va.enisa_24h_deadline_at,
      va.cra_status,
      va.affected_purl,
      va.fixed_version,
      va.summary,
      bn.id as node_id,
      bn.parent_node_id,
      bn.tier_depth,
      0 as hops_from_origin,
      array[bn.component_code] as propagation_path
    from public.vulnerability_alerts va
    join public.bom_nodes bn on bn.id = va.bom_node_id
    where va.passport_id = v_passport_id
      and va.cra_status <> 'PATCHED'
    union all
    select
      imp.alert_id,
      imp.cve_id,
      imp.osv_id,
      imp.severity,
      imp.cvss_score,
      imp.actively_exploited,
      imp.enisa_24h_deadline_at,
      imp.cra_status,
      imp.affected_purl,
      imp.fixed_version,
      imp.summary,
      parent_bn.id as node_id,
      parent_bn.parent_node_id,
      parent_bn.tier_depth,
      imp.hops_from_origin + 1,
      imp.propagation_path || parent_bn.component_code
    from impacted imp
    join public.bom_nodes parent_bn on parent_bn.id = imp.parent_node_id
  )
  select coalesce(jsonb_agg(
    jsonb_build_object(
      'alert_id', alert_id,
      'cve_id', cve_id,
      'osv_id', osv_id,
      'severity', severity,
      'cvss_score', cvss_score,
      'actively_exploited', actively_exploited,
      'enisa_24h_deadline_at', enisa_24h_deadline_at,
      'cra_status', cra_status,
      'affected_purl', affected_purl,
      'fixed_version', fixed_version,
      'summary', summary,
      'hops_to_finished_product', hops_from_origin,
      'propagation_path', propagation_path
    ) order by cvss_score desc, alert_id asc
  ), '[]'::jsonb)
  into v_impacts
  from impacted
  where parent_node_id is null;

  select coalesce(jsonb_agg(
    jsonb_build_object(
      'id', bn.id,
      'parent_node_id', bn.parent_node_id,
      'tier_depth', bn.tier_depth,
      'component_code', bn.component_code,
      'component_name', bn.component_name,
      'component_kind', bn.component_kind,
      'quantity_per_unit', bn.quantity_per_unit,
      'supplier_visible', (
        bn.is_public_component
        or bn.supplier_org_id = any(v_caller_orgs)
        or bn.buyer_org_id = any(v_caller_orgs)
        or v_is_auditor
      ),
      'supplier_display', case
        when bn.is_public_component
          or bn.supplier_org_id = any(v_caller_orgs)
          or bn.buyer_org_id = any(v_caller_orgs)
          or v_is_auditor
        then o.name || ' (' || o.country_code || ')'
        else 'SEALED TIER-' || bn.tier_depth::text || ' SUPPLIER [RLS BLINDED]'
      end,
      'direct_cve_count', (
        select count(*) from public.vulnerability_alerts va
        where va.bom_node_id = bn.id and va.cra_status <> 'PATCHED'
      ),
      'has_transitive_cve', exists (
        with recursive down_tree as (
          select id from public.bom_nodes where id = bn.id
          union all
          select child.id from public.bom_nodes child join down_tree dt on child.parent_node_id = dt.id
        )
        select 1 from public.vulnerability_alerts va
        where va.bom_node_id in (select id from down_tree) and va.cra_status <> 'PATCHED'
      )
    ) order by bn.tier_depth asc, bn.id asc
  ), '[]'::jsonb)
  into v_nodes
  from public.bom_nodes bn
  join public.organizations o on o.id = bn.supplier_org_id
  where bn.passport_id = v_passport_id;

  return jsonb_build_object(
    'found', true,
    'passport_code', p_passport_code,
    'topology', v_nodes,
    'blast_radius_impacts', v_impacts
  );
end;
$$;

create or replace function public.verify_hash_chain(p_passport_code text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_passport_id bigint;
  v_rows jsonb;
  v_all_valid boolean;
begin
  select id into v_passport_id
  from public.product_passports
  where passport_code = p_passport_code and is_published = true;

  if v_passport_id is null then
    return jsonb_build_object('found', false);
  end if;

  with checks as (
    select
      ca.id,
      bn.tier_depth,
      bn.component_code,
      ca.attestation_type,
      left(ca.prev_hash, 16) as prev_hash_prefix,
      left(ca.record_hash, 16) as stored_hash_prefix,
      private.compute_attestation_digest(
        ca.prev_hash, ca.passport_id, ca.bom_node_id, ca.supplier_org_id,
        ca.attestation_type, ca.carbon_kg_co2e_per_unit, ca.payload_json
      ) as recomputed_hash,
      ca.record_hash,
      ca.created_at
    from public.compliance_attestations ca
    join public.bom_nodes bn on bn.id = ca.bom_node_id
    where ca.passport_id = v_passport_id
    order by ca.id asc
  )
  select
    coalesce(bool_and(recomputed_hash = record_hash), false),
    coalesce(jsonb_agg(
      jsonb_build_object(
        'attestation_id', id,
        'tier_depth', tier_depth,
        'component_code', component_code,
        'attestation_type', attestation_type,
        'prev_hash_prefix', prev_hash_prefix,
        'stored_hash_prefix', stored_hash_prefix,
        'valid', (recomputed_hash = record_hash),
        'created_at', created_at
      )
    ), '[]'::jsonb)
  into v_all_valid, v_rows
  from checks;

  return jsonb_build_object(
    'found', true,
    'passport_code', p_passport_code,
    'chain_valid', v_all_valid,
    'links', v_rows
  );
end;
$$;

create or replace function public.search_passports_and_advisories(p_query text)
returns jsonb
language sql
stable
security invoker
set search_path = ''
as $$
  select jsonb_build_object(
    'query', p_query,
    'passports', coalesce((
      select jsonb_agg(jsonb_build_object(
        'passport_code', pp.passport_code,
        'product_name', pp.product_name,
        'product_category', pp.product_category,
        'eu_dpp_deadline', pp.eu_dpp_deadline,
        'score', round(greatest(
          extensions.similarity(pp.product_name, p_query),
          ts_rank(pp.search_tsv, plainto_tsquery('english', p_query))
        )::numeric, 3)
      ) order by greatest(
        extensions.similarity(pp.product_name, p_query),
        ts_rank(pp.search_tsv, plainto_tsquery('english', p_query))
      ) desc)
      from public.product_passports pp
      where pp.is_published = true
        and (
          pp.search_tsv @@ plainto_tsquery('english', p_query)
          or pp.product_name ilike '%' || p_query || '%'
          or pp.passport_code ilike '%' || p_query || '%'
          or extensions.similarity(pp.product_name, p_query) > 0.12
        )
    ), '[]'::jsonb),
    'advisories', coalesce((
      select jsonb_agg(jsonb_build_object(
        'cve_id', va.cve_id,
        'severity', va.severity,
        'cvss_score', va.cvss_score,
        'affected_purl', va.affected_purl,
        'cra_status', va.cra_status,
        'summary', va.summary
      ))
      from public.vulnerability_alerts va
      where va.is_public_advisory = true
        and (
          va.search_tsv @@ plainto_tsquery('english', p_query)
          or va.cve_id ilike '%' || p_query || '%'
          or va.affected_purl ilike '%' || p_query || '%'
        )
    ), '[]'::jsonb)
  )
$$;

create or replace function public.rls_isolation_probe()
returns jsonb
language plpgsql
stable
security invoker
set search_path = ''
as $$
declare
  v_uid text := (select auth.uid());
  v_role text := current_user;
  v_orgs_cnt int := 0;
  v_bom_cnt int := 0;
  v_secrets_cnt int := 0;
  v_secrets_mode text := 'FILTERED_BY_RLS';
  v_att_cnt int := 0;
  v_att_mode text := 'FILTERED_BY_RLS';
  v_sbom_cnt int := 0;
  v_sbom_mode text := 'FILTERED_BY_RLS';
  v_vuln_cnt int := 0;
  v_memberships jsonb := '[]'::jsonb;
begin
  select count(*) into v_orgs_cnt from public.organizations;
  select count(*) into v_bom_cnt from public.bom_nodes;
  select count(*) into v_vuln_cnt from public.vulnerability_alerts;

  if has_table_privilege(current_user, 'public.supplier_trade_secrets', 'SELECT') then
    select count(*) into v_secrets_cnt from public.supplier_trade_secrets;
  else
    v_secrets_cnt := 0;
    v_secrets_mode := 'DENIED_BY_GRANT';
  end if;

  if has_table_privilege(current_user, 'public.compliance_attestations', 'SELECT') then
    select count(*) into v_att_cnt from public.compliance_attestations;
  else
    v_att_cnt := 0;
    v_att_mode := 'DENIED_BY_GRANT';
  end if;

  if has_table_privilege(current_user, 'public.sbom_packages', 'SELECT') then
    select count(*) into v_sbom_cnt from public.sbom_packages;
  else
    v_sbom_cnt := 0;
    v_sbom_mode := 'DENIED_BY_GRANT';
  end if;

  if has_table_privilege(current_user, 'public.org_memberships', 'SELECT') then
    select coalesce(jsonb_agg(jsonb_build_object(
      'org_id', o.id,
      'slug', o.slug,
      'name', o.name,
      'tier_level', o.tier_level,
      'tier_label', o.tier_label,
      'role_code', om.role_code
    )), '[]'::jsonb)
    into v_memberships
    from public.org_memberships om
    join public.organizations o on o.id = om.org_id
    where om.user_id = v_uid;
  end if;

  return jsonb_build_object(
    'pg_current_user', v_role,
    'auth_uid', v_uid,
    'memberships', v_memberships,
    'visible_counts', jsonb_build_object(
      'organizations', v_orgs_cnt,
      'bom_nodes', v_bom_cnt,
      'supplier_trade_secrets', jsonb_build_object('rows', v_secrets_cnt, 'enforcement', v_secrets_mode),
      'compliance_attestations', jsonb_build_object('rows', v_att_cnt, 'enforcement', v_att_mode),
      'sbom_packages', jsonb_build_object('rows', v_sbom_cnt, 'enforcement', v_sbom_mode),
      'vulnerability_alerts', v_vuln_cnt
    )
  );
end;
$$;

revoke execute on function public.get_passport_rollup(text) from public;
grant execute on function public.get_passport_rollup(text) to anon, authenticated;

revoke execute on function public.ingest_cyclonedx_sbom(bigint, jsonb, text) from public, anon;
grant execute on function public.ingest_cyclonedx_sbom(bigint, jsonb, text) to authenticated;

revoke execute on function public.compute_cve_blast_radius(text) from public;
grant execute on function public.compute_cve_blast_radius(text) to anon, authenticated;

revoke execute on function public.verify_hash_chain(text) from public;
grant execute on function public.verify_hash_chain(text) to anon, authenticated;

revoke execute on function public.search_passports_and_advisories(text) from public;
grant execute on function public.search_passports_and_advisories(text) to anon, authenticated;

revoke execute on function public.rls_isolation_probe() from public;
grant execute on function public.rls_isolation_probe() to anon, authenticated;
