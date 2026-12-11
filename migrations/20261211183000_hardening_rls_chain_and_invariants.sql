-- ============================================================================
-- TierZero Hardening Migration (Round-1 Bedrock Fable 5.2 + Astra 6.2 Audit)
-- Fixes ALL P0 & P1 SQL/RLS/RPC/Hash-Chain/Composite-FK/Clock invariants.
-- ============================================================================

-- 1. PRIVATE SCHEMA & HELPER FUNCTION ACL HARDENING
-- Remove default PUBLIC and anon execute grants on private helpers.
revoke all on schema private from public;
revoke usage on schema private from anon;
grant usage on schema private to authenticated;

revoke execute on function private.my_org_ids() from public, anon;
revoke execute on function private.is_active_auditor_for_passport(bigint) from public, anon;
revoke execute on function private.visible_counterparty_org_ids() from public, anon;
revoke execute on function private.compute_attestation_digest(text, bigint, bigint, bigint, text, numeric, jsonb) from public, anon;

grant execute on function private.my_org_ids() to authenticated;
grant execute on function private.is_active_auditor_for_passport(bigint) to authenticated;
grant execute on function private.visible_counterparty_org_ids() to authenticated;

-- 2. DECLARATIVE COMPOSITE FOREIGN KEYS, VALUE CHECKS & CYCLE PREVENTION
alter table public.product_passports
  add constraint product_passports_id_issuer_uq unique (id, issuer_org_id);

alter table public.auditor_grants
  add constraint auditor_grants_passport_issuer_fk
    foreign key (passport_id, granted_by_org_id)
    references public.product_passports (id, issuer_org_id) on delete cascade;

alter table public.bom_nodes
  add constraint bom_nodes_id_passport_uq unique (id, passport_id),
  add constraint bom_nodes_id_supplier_uq unique (id, supplier_org_id),
  add constraint bom_nodes_id_passport_supplier_uq unique (id, passport_id, supplier_org_id),
  add constraint bom_nodes_no_self_parent check (parent_node_id is distinct from id),
  add constraint bom_nodes_parent_same_passport_fk
    foreign key (parent_node_id, passport_id)
    references public.bom_nodes (id, passport_id) on delete cascade;

create index if not exists idx_bom_nodes_parent on public.bom_nodes (parent_node_id);

-- Normalize any legacy non-matching s3_evidence_key before adding constraint
do $$
begin
  alter table public.compliance_attestations disable trigger trg_block_attestation_mutation;
  update public.compliance_attestations
  set s3_evidence_key = null
  where s3_evidence_key is not null
    and s3_evidence_key !~ '^sboms/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.cdx\.json$';
  alter table public.compliance_attestations enable trigger trg_block_attestation_mutation;
end $$;

alter table public.compliance_attestations
  add constraint ca_node_binding_fk
    foreign key (bom_node_id, passport_id, supplier_org_id)
    references public.bom_nodes (id, passport_id, supplier_org_id) on delete cascade,
  add constraint ca_carbon_nonneg check (carbon_kg_co2e_per_unit >= 0),
  add constraint ca_pct_range check (
    coalesce(recycled_cobalt_pct, 0) between 0 and 100
    and coalesce(recycled_lithium_pct, 0) between 0 and 100
    and coalesce(recycled_nickel_pct, 0) between 0 and 100
  ),
  add constraint ca_s3_key_format check (
    s3_evidence_key is null
    or s3_evidence_key ~ '^sboms/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.cdx\.json$'
  );

alter table public.sbom_packages
  add constraint sbom_node_binding_fk
    foreign key (bom_node_id, passport_id, supplier_org_id)
    references public.bom_nodes (id, passport_id, supplier_org_id) on delete cascade;

alter table public.supplier_trade_secrets
  add constraint sts_node_binding_fk
    foreign key (bom_node_id, supplier_org_id)
    references public.bom_nodes (id, supplier_org_id) on delete cascade;

alter table public.vulnerability_alerts
  add constraint va_node_binding_fk
    foreign key (bom_node_id, passport_id)
    references public.bom_nodes (id, passport_id) on delete cascade;

-- 3. ISSUER-BOUND AUDITOR GRANTS (CLOSES P0-1 PRIVILEGE ESCALATION)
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
    join public.product_passports pp
      on pp.id = ag.passport_id
     and pp.issuer_org_id = ag.granted_by_org_id
    join public.org_memberships am
      on am.user_id = ag.auditor_user_id
     and am.org_id = ag.auditor_org_id
     and am.role_code = 'auditor'
    join public.organizations ao
      on ao.id = ag.auditor_org_id
     and ao.tier_level = 9
    where ag.passport_id = p_passport_id
      and ag.auditor_user_id = (select auth.uid())
      and ag.revoked_at is null
      and ag.expires_at > now()
  )
$$;
revoke execute on function private.is_active_auditor_for_passport(bigint) from public, anon;
grant execute on function private.is_active_auditor_for_passport(bigint) to authenticated;

create or replace function private.can_issue_audit_grant(
  p_passport_id bigint,
  p_granted_by bigint,
  p_auditor_user text,
  p_auditor_org bigint
)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.product_passports pp
    join public.org_memberships me on me.org_id = pp.issuer_org_id
    where pp.id = p_passport_id
      and pp.issuer_org_id = p_granted_by
      and me.user_id = (select auth.uid())
      and me.role_code = 'admin'
  )
  and exists (
    select 1
    from public.org_memberships am
    join public.organizations ao on ao.id = am.org_id
    where am.user_id = p_auditor_user
      and am.org_id = p_auditor_org
      and am.role_code = 'auditor'
      and ao.tier_level = 9
  )
$$;
revoke execute on function private.can_issue_audit_grant(bigint, bigint, text, bigint) from public, anon;
grant execute on function private.can_issue_audit_grant(bigint, bigint, text, bigint) to authenticated;

drop policy if exists "auditor_grants_insert_issuer" on public.auditor_grants;
drop policy if exists "auditor_grants_update_issuer" on public.auditor_grants;

create policy "auditor_grants_insert_issuer" on public.auditor_grants for insert to authenticated
  with check (
    private.can_issue_audit_grant(passport_id, granted_by_org_id, auditor_user_id, auditor_org_id)
    and expires_at <= now() + interval '90 days'
  );

create policy "auditor_grants_update_issuer" on public.auditor_grants for update to authenticated
  using (private.can_issue_audit_grant(passport_id, granted_by_org_id, auditor_user_id, auditor_org_id))
  with check (
    private.can_issue_audit_grant(passport_id, granted_by_org_id, auditor_user_id, auditor_org_id)
    and expires_at <= now() + interval '90 days'
  );

revoke update on public.auditor_grants from authenticated;
grant update (revoked_at, expires_at) on public.auditor_grants to authenticated;

-- 4. TIGHTEN DIRECT TABLE WRITE PRIVILEGES & ANON PARENT PUBLICATION CHECKS
drop policy if exists "bom_insert_supplier" on public.bom_nodes;
revoke insert on public.bom_nodes from authenticated;

drop policy if exists "sbom_insert_own_supplier" on public.sbom_packages;
revoke insert on public.sbom_packages from authenticated;

drop policy if exists "attestations_insert_own_supplier" on public.compliance_attestations;
revoke insert on public.compliance_attestations from authenticated;

drop policy if exists "passports_insert_issuer" on public.product_passports;
create policy "passports_insert_issuer" on public.product_passports for insert to authenticated
  with check (
    exists (
      select 1
      from public.org_memberships om
      join public.organizations o on o.id = om.org_id
      where om.org_id = issuer_org_id
        and om.user_id = (select auth.uid())
        and om.role_code = 'admin'
        and o.is_public_issuer = true
    )
  );

revoke update on public.product_passports from authenticated;
grant update (public_summary) on public.product_passports to authenticated;

revoke update on public.vulnerability_alerts from authenticated;
grant update (cra_status, fixed_version) on public.vulnerability_alerts to authenticated;

-- Ensure anon BOM and alert reads also respect parent passport publication
drop policy if exists "bom_select_anon" on public.bom_nodes;
create policy "bom_select_anon" on public.bom_nodes for select to anon
  using (
    is_public_component = true
    and exists (
      select 1 from public.product_passports pp
      where pp.id = bom_nodes.passport_id and pp.is_published = true
    )
  );

drop policy if exists "vulns_select_anon" on public.vulnerability_alerts;
create policy "vulns_select_anon" on public.vulnerability_alerts for select to anon
  using (
    is_public_advisory = true
    and exists (
      select 1 from public.product_passports pp
      where pp.id = vulnerability_alerts.passport_id and pp.is_published = true
    )
  );

-- Restrict trade secret inserts/updates to compliance/admin members owning the node
drop policy if exists "secrets_insert_own_supplier" on public.supplier_trade_secrets;
drop policy if exists "secrets_update_own_supplier" on public.supplier_trade_secrets;
create policy "secrets_insert_own_supplier" on public.supplier_trade_secrets for insert to authenticated
  with check (
    exists (
      select 1
      from public.bom_nodes bn
      join public.org_memberships om on om.org_id = bn.supplier_org_id
      where bn.id = supplier_trade_secrets.bom_node_id
        and bn.supplier_org_id = supplier_trade_secrets.supplier_org_id
        and om.user_id = (select auth.uid())
        and om.role_code in ('admin', 'compliance', 'engineer')
    )
  );
create policy "secrets_update_own_supplier" on public.supplier_trade_secrets for update to authenticated
  using (supplier_org_id in (select private.my_org_ids()))
  with check (
    exists (
      select 1
      from public.bom_nodes bn
      join public.org_memberships om on om.org_id = bn.supplier_org_id
      where bn.id = supplier_trade_secrets.bom_node_id
        and bn.supplier_org_id = supplier_trade_secrets.supplier_org_id
        and om.user_id = (select auth.uid())
        and om.role_code in ('admin', 'compliance', 'engineer')
    )
  );

-- Enforce matching passport_id on vulnerability_alerts INSERT
drop policy if exists "vulns_insert_supplier_or_issuer" on public.vulnerability_alerts;
create policy "vulns_insert_supplier_or_issuer" on public.vulnerability_alerts for insert to authenticated
  with check (
    exists (
      select 1
      from public.bom_nodes bn
      join public.product_passports pp on pp.id = bn.passport_id
      join public.org_memberships om
        on om.user_id = (select auth.uid())
       and om.role_code in ('admin', 'compliance', 'engineer')
       and (om.org_id = bn.supplier_org_id or om.org_id = pp.issuer_org_id)
      where bn.id = vulnerability_alerts.bom_node_id
        and bn.passport_id = vulnerability_alerts.passport_id
    )
  );

-- 5. STATUTORY CRA 24H CLOCK GUARD TRIGGER (PREVENTS CLIENT DEADLINE RESET)
create or replace function private.va_clock_guard()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if tg_op = 'INSERT' then
    if current_user = 'authenticated' then
      new.detected_at := now();
      new.enisa_24h_deadline_at := now() + interval '24 hours';
    else
      new.detected_at := coalesce(new.detected_at, now());
      new.enisa_24h_deadline_at := coalesce(new.enisa_24h_deadline_at, new.detected_at + interval '24 hours');
    end if;
    return new;
  elsif tg_op = 'UPDATE' then
    if current_user = 'authenticated' then
      new.detected_at := old.detected_at;
      new.enisa_24h_deadline_at := old.enisa_24h_deadline_at;
      new.passport_id := old.passport_id;
      new.bom_node_id := old.bom_node_id;
      new.cve_id := old.cve_id;
      new.actively_exploited := old.actively_exploited;
      new.is_public_advisory := old.is_public_advisory;
      -- Never allow rescan upsert to reopen an already PATCHED alert back to OPEN_24H_CLOCK
      if old.cra_status = 'PATCHED' and new.cra_status = 'OPEN_24H_CLOCK' then
        new.cra_status := old.cra_status;
      end if;
    end if;
    return new;
  end if;
  return new;
end;
$$;
revoke execute on function private.va_clock_guard() from public, anon, authenticated;

drop trigger if exists trg_va_clock_guard on public.vulnerability_alerts;
create trigger trg_va_clock_guard
  before insert or update on public.vulnerability_alerts
  for each row execute function private.va_clock_guard();

-- 6. REAL CRYPTOGRAPHIC HASH CHAIN V2 + BEFORE TRUNCATE PROTECTION
create or replace function private.compute_attestation_digest_v2(
  p_prev_hash text,
  p_passport_id bigint,
  p_bom_node_id bigint,
  p_supplier_org_id bigint,
  p_attestation_type text,
  p_carbon numeric,
  p_cobalt numeric,
  p_lithium numeric,
  p_nickel numeric,
  p_s3_key text,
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
        coalesce(round(p_cobalt, 2)::text, '') || '|' ||
        coalesce(round(p_lithium, 2)::text, '') || '|' ||
        coalesce(round(p_nickel, 2)::text, '') || '|' ||
        coalesce(p_s3_key, '') || '|' ||
        coalesce(p_payload::text, '{}'),
        'UTF8'
      ),
      'sha256'
    ),
    'hex'
  )
$$;
revoke execute on function private.compute_attestation_digest_v2(text, bigint, bigint, bigint, text, numeric, numeric, numeric, numeric, text, jsonb) from public, anon, authenticated;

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

  if current_user = 'authenticated' then
    new.created_by := (select auth.uid());
    new.created_at := now();
  end if;

  new.prev_hash := v_prev_hash;
  new.record_hash := private.compute_attestation_digest_v2(
    new.prev_hash,
    new.passport_id,
    new.bom_node_id,
    new.supplier_org_id,
    new.attestation_type,
    new.carbon_kg_co2e_per_unit,
    new.recycled_cobalt_pct,
    new.recycled_lithium_pct,
    new.recycled_nickel_pct,
    new.s3_evidence_key,
    new.payload_json
  );
  return new;
end;
$$;

drop trigger if exists trg_block_attestation_truncate on public.compliance_attestations;
create trigger trg_block_attestation_truncate
  before truncate on public.compliance_attestations
  for each statement execute function private.block_attestation_mutation();

-- Reseal any pre-existing compliance_attestations rows under v2 digest atomically
do $$
declare
  r_pp record;
  r_ca record;
  v_prev text;
  v_hash text;
begin
  alter table public.compliance_attestations disable trigger trg_block_attestation_mutation;
  for r_pp in select id, passport_code from public.product_passports order by id asc loop
    v_prev := 'GENESIS:' || r_pp.passport_code;
    for r_ca in
      select * from public.compliance_attestations
      where passport_id = r_pp.id
      order by id asc
    loop
      v_hash := private.compute_attestation_digest_v2(
        v_prev,
        r_ca.passport_id,
        r_ca.bom_node_id,
        r_ca.supplier_org_id,
        r_ca.attestation_type,
        r_ca.carbon_kg_co2e_per_unit,
        r_ca.recycled_cobalt_pct,
        r_ca.recycled_lithium_pct,
        r_ca.recycled_nickel_pct,
        r_ca.s3_evidence_key,
        r_ca.payload_json
      );
      update public.compliance_attestations
      set prev_hash = v_prev, record_hash = v_hash
      where id = r_ca.id;
      v_prev := v_hash;
    end loop;
  end loop;
  alter table public.compliance_attestations enable trigger trg_block_attestation_mutation;
end $$;

-- 7. HARDENED verify_hash_chain (GENESIS + LAG LINKAGE + ANON REDACTION)
create or replace function public.verify_hash_chain(p_passport_code text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_passport_id bigint;
  v_caller_orgs bigint[] := '{}';
  v_is_auditor boolean := false;
  v_rows jsonb;
  v_all_valid boolean;
begin
  select id into v_passport_id
  from public.product_passports
  where passport_code = p_passport_code and is_published = true;

  if v_passport_id is null then
    return jsonb_build_object('found', false, 'chain_valid', false, 'links', '[]'::jsonb);
  end if;

  if (select auth.uid()) is not null then
    select coalesce(array_agg(x.org_id), '{}') into v_caller_orgs from private.my_org_ids() as x(org_id);
    v_is_auditor := private.is_active_auditor_for_passport(v_passport_id);
  end if;

  with ordered as (
    select
      ca.id,
      bn.tier_depth,
      bn.component_code,
      (
        bn.is_public_component
        or bn.supplier_org_id = any(v_caller_orgs)
        or bn.buyer_org_id = any(v_caller_orgs)
        or v_is_auditor
      ) as node_visible,
      ca.attestation_type,
      ca.prev_hash,
      coalesce(lag(ca.record_hash) over (order by ca.id asc), 'GENESIS:' || p_passport_code) as expected_prev_hash,
      private.compute_attestation_digest_v2(
        ca.prev_hash, ca.passport_id, ca.bom_node_id, ca.supplier_org_id,
        ca.attestation_type, ca.carbon_kg_co2e_per_unit,
        ca.recycled_cobalt_pct, ca.recycled_lithium_pct, ca.recycled_nickel_pct,
        ca.s3_evidence_key, ca.payload_json
      ) as recomputed_hash,
      ca.record_hash,
      ca.created_at
    from public.compliance_attestations ca
    join public.bom_nodes bn on bn.id = ca.bom_node_id
    where ca.passport_id = v_passport_id
  ),
  checks as (
    select
      id,
      tier_depth,
      case when node_visible then component_code else 'SEALED-T' || tier_depth::text end as component_code,
      attestation_type,
      left(prev_hash, 16) as prev_hash_prefix,
      left(record_hash, 16) as stored_hash_prefix,
      (recomputed_hash = record_hash and prev_hash = expected_prev_hash) as valid,
      created_at
    from ordered
    order by id asc
  )
  select
    coalesce(bool_and(valid), false),
    coalesce(jsonb_agg(
      jsonb_build_object(
        'attestation_id', id,
        'tier_depth', tier_depth,
        'component_code', component_code,
        'attestation_type', attestation_type,
        'prev_hash_prefix', prev_hash_prefix,
        'stored_hash_prefix', stored_hash_prefix,
        'valid', valid,
        'created_at', created_at
      ) order by id asc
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
revoke execute on function public.verify_hash_chain(text) from public;
grant execute on function public.verify_hash_chain(text) to anon, authenticated;

-- 8. HARDENED get_passport_rollup (REAL CHAIN CHECK + PUBLIC ADVISORY FILTER + EU 2031 THRESHOLDS)
create or replace function public.get_passport_rollup(p_passport_code text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_passport public.product_passports%rowtype;
  v_caller_orgs bigint[] := '{}';
  v_is_auditor boolean := false;
  v_issuer_name text;
  v_total_carbon numeric;
  v_avg_cobalt numeric;
  v_avg_lithium numeric;
  v_avg_nickel numeric;
  v_meets_eu_2031 boolean := false;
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

  if (select auth.uid()) is not null then
    select coalesce(array_agg(x.org_id), '{}') into v_caller_orgs from private.my_org_ids() as x(org_id);
    v_is_auditor := private.is_active_auditor_for_passport(v_passport.id);
  end if;

  select name into v_issuer_name from public.organizations where id = v_passport.issuer_org_id;

  -- Quantity-weighted recycled material rollup across attested cell/pack nodes
  select
    coalesce(sum(ca.carbon_kg_co2e_per_unit * bn.quantity_per_unit), 0),
    round(
      sum(ca.recycled_cobalt_pct * bn.quantity_per_unit) filter (where ca.recycled_cobalt_pct is not null)
      / nullif(sum(bn.quantity_per_unit) filter (where ca.recycled_cobalt_pct is not null), 0),
      2
    ),
    round(
      sum(ca.recycled_lithium_pct * bn.quantity_per_unit) filter (where ca.recycled_lithium_pct is not null)
      / nullif(sum(bn.quantity_per_unit) filter (where ca.recycled_lithium_pct is not null), 0),
      2
    ),
    round(
      sum(ca.recycled_nickel_pct * bn.quantity_per_unit) filter (where ca.recycled_nickel_pct is not null)
      / nullif(sum(bn.quantity_per_unit) filter (where ca.recycled_nickel_pct is not null), 0),
      2
    ),
    count(*)
  into v_total_carbon, v_avg_cobalt, v_avg_lithium, v_avg_nickel, v_attestation_count
  from public.compliance_attestations ca
  join public.bom_nodes bn on bn.id = ca.bom_node_id
  where ca.passport_id = v_passport.id;

  -- EU Battery Regulation 2023/1542 Art. 8 mandatory minimum recycled shares (2031 threshold: Co>=16%, Li>=6%, Ni>=6%)
  v_meets_eu_2031 := (
    v_avg_cobalt is not null and v_avg_cobalt >= 16
    and v_avg_lithium is not null and v_avg_lithium >= 6
    and v_avg_nickel is not null and v_avg_nickel >= 6
  );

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

  with ordered as (
    select
      ca.*,
      coalesce(lag(ca.record_hash) over (order by ca.id asc), 'GENESIS:' || v_passport.passport_code) as expected_prev
    from public.compliance_attestations ca
    where ca.passport_id = v_passport.id
  )
  select count(*) into v_chain_broken
  from ordered o
  where o.prev_hash <> o.expected_prev
     or o.record_hash <> private.compute_attestation_digest_v2(
       o.prev_hash, o.passport_id, o.bom_node_id, o.supplier_org_id,
       o.attestation_type, o.carbon_kg_co2e_per_unit,
       o.recycled_cobalt_pct, o.recycled_lithium_pct, o.recycled_nickel_pct,
       o.s3_evidence_key, o.payload_json
     );

  select
    count(*) filter (where va.severity = 'CRITICAL' and va.cra_status <> 'PATCHED'),
    count(*) filter (where va.cra_status <> 'PATCHED'),
    min(va.enisa_24h_deadline_at) filter (where va.actively_exploited = true and va.cra_status = 'OPEN_24H_CLOCK')
  into v_open_critical, v_open_total, v_earliest_enisa
  from public.vulnerability_alerts va
  join public.bom_nodes bn on bn.id = va.bom_node_id
  where va.passport_id = v_passport.id
    and (
      va.is_public_advisory = true
      or v_is_auditor
      or bn.supplier_org_id = any(v_caller_orgs)
      or bn.buyer_org_id = any(v_caller_orgs)
      or v_passport.issuer_org_id = any(v_caller_orgs)
    );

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
      'meets_eu_2031_recycled_targets', v_meets_eu_2031,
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
revoke execute on function public.get_passport_rollup(text) from public;
grant execute on function public.get_passport_rollup(text) to anon, authenticated;

-- 9. HARDENED compute_cve_blast_radius (FIXES AUTH BUG 42703 + REDACTS SEALED NODES + CYCLE GUARD)
create or replace function public.compute_cve_blast_radius(p_passport_code text)
returns jsonb
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  v_passport_id bigint;
  v_issuer_org_id bigint;
  v_caller_orgs bigint[] := '{}';
  v_is_auditor boolean := false;
  v_nodes jsonb;
  v_impacts jsonb;
begin
  select id, issuer_org_id into v_passport_id, v_issuer_org_id
  from public.product_passports
  where passport_code = p_passport_code and is_published = true;

  if v_passport_id is null then
    return jsonb_build_object(
      'found', false,
      'passport_code', p_passport_code,
      'topology', '[]'::jsonb,
      'blast_radius_impacts', '[]'::jsonb
    );
  end if;

  if (select auth.uid()) is not null then
    -- FIX P1-1: alias unnamed SETOF bigint return from private.my_org_ids()
    select coalesce(array_agg(x.org_id), '{}') into v_caller_orgs from private.my_org_ids() as x(org_id);
    v_is_auditor := private.is_active_auditor_for_passport(v_passport_id);
  end if;

  with recursive node_vis as (
    select
      bn.*,
      o.name as org_name,
      o.country_code as org_country,
      (
        bn.is_public_component
        or bn.supplier_org_id = any(v_caller_orgs)
        or bn.buyer_org_id = any(v_caller_orgs)
        or v_is_auditor
      ) as vis
    from public.bom_nodes bn
    join public.organizations o on o.id = bn.supplier_org_id
    where bn.passport_id = v_passport_id
  ),
  impacted as (
    select
      va.id as alert_id,
      va.cve_id,
      va.osv_id,
      va.severity,
      va.cvss_score,
      va.actively_exploited,
      va.cra_status,
      va.enisa_24h_deadline_at,
      va.affected_purl,
      va.fixed_version,
      va.summary,
      nv.vis as origin_vis,
      nv.id as current_node_id,
      nv.parent_node_id,
      nv.tier_depth as origin_tier,
      0 as hops_from_origin,
      array[
        case when nv.vis then nv.component_code else 'SEALED-T' || nv.tier_depth::text end
      ]::text[] as propagation_path,
      array[nv.id]::bigint[] as propagation_node_ids
    from public.vulnerability_alerts va
    join node_vis nv on nv.id = va.bom_node_id
    where va.passport_id = v_passport_id
      and va.cra_status <> 'PATCHED'
      and (
        va.is_public_advisory = true
        or v_is_auditor
        or nv.supplier_org_id = any(v_caller_orgs)
        or nv.buyer_org_id = any(v_caller_orgs)
        or v_issuer_org_id = any(v_caller_orgs)
      )
    union all
    select
      imp.alert_id,
      imp.cve_id,
      imp.osv_id,
      imp.severity,
      imp.cvss_score,
      imp.actively_exploited,
      imp.cra_status,
      imp.enisa_24h_deadline_at,
      imp.affected_purl,
      imp.fixed_version,
      imp.summary,
      imp.origin_vis,
      parent.id,
      parent.parent_node_id,
      imp.origin_tier,
      imp.hops_from_origin + 1,
      imp.propagation_path || (
        case when parent.vis then parent.component_code else 'SEALED-T' || parent.tier_depth::text end
      ),
      imp.propagation_node_ids || parent.id
    from impacted imp
    join node_vis parent on parent.id = imp.parent_node_id
    where imp.hops_from_origin < 8
      and not (parent.id = any(imp.propagation_node_ids))
  )
  select coalesce(jsonb_agg(
    jsonb_build_object(
      'alert_id', alert_id,
      'cve_id', cve_id,
      'osv_id', osv_id,
      'severity', severity,
      'cvss_score', cvss_score,
      'actively_exploited', actively_exploited,
      'cra_status', cra_status,
      'enisa_24h_deadline_at', enisa_24h_deadline_at,
      'affected_purl', case when origin_vis or cra_status = 'PATCHED' then affected_purl else 'SEALED-PACKAGE [CRA Coordinated Disclosure]' end,
      'fixed_version', case when origin_vis or cra_status = 'PATCHED' then fixed_version else null end,
      'summary', case when origin_vis or cra_status = 'PATCHED' then summary else 'Active EU CRA Art. 14 vulnerability propagated from sealed Tier-' || origin_tier::text || ' sub-assembly; full package details restricted to owning supplier & EU notified body.' end,
      'origin_tier', origin_tier,
      'hops_to_finished_product', hops_from_origin,
      'propagation_path', propagation_path,
      'propagation_node_ids', propagation_node_ids
    ) order by cvss_score desc, alert_id asc
  ), '[]'::jsonb)
  into v_impacts
  from impacted
  where parent_node_id is null;

  with node_vis as (
    select
      bn.*,
      o.name as org_name,
      o.country_code as org_country,
      (
        bn.is_public_component
        or bn.supplier_org_id = any(v_caller_orgs)
        or bn.buyer_org_id = any(v_caller_orgs)
        or v_is_auditor
      ) as vis
    from public.bom_nodes bn
    join public.organizations o on o.id = bn.supplier_org_id
    where bn.passport_id = v_passport_id
  )
  select coalesce(jsonb_agg(
    jsonb_build_object(
      'id', nv.id,
      'parent_node_id', nv.parent_node_id,
      'tier_depth', nv.tier_depth,
      'component_code', case when nv.vis then nv.component_code else 'SEALED-T' || nv.tier_depth::text end,
      'component_name', case when nv.vis then nv.component_name else 'Sealed Tier-' || nv.tier_depth::text || ' Sub-Assembly [RLS Blinded]' end,
      'component_kind', case when nv.vis then nv.component_kind else null end,
      'quantity_per_unit', case when nv.vis then nv.quantity_per_unit else null end,
      'supplier_visible', nv.vis,
      'supplier_display', case
        when nv.vis then nv.org_name || ' (' || nv.org_country || ')'
        else 'SEALED TIER-' || nv.tier_depth::text || ' SUPPLIER [RLS BLINDED]'
      end,
      'direct_cve_count', (
        select count(*)
        from public.vulnerability_alerts va
        where va.bom_node_id = nv.id
          and va.cra_status <> 'PATCHED'
          and (
            va.is_public_advisory = true
            or v_is_auditor
            or nv.supplier_org_id = any(v_caller_orgs)
            or nv.buyer_org_id = any(v_caller_orgs)
            or v_issuer_org_id = any(v_caller_orgs)
          )
      ),
      'has_transitive_cve', exists (
        with recursive down_tree as (
          select nv.id as nid, 0 as d, array[nv.id]::bigint[] as seen
          union all
          select child.id, dt.d + 1, dt.seen || child.id
          from public.bom_nodes child
          join down_tree dt on child.parent_node_id = dt.nid
          where dt.d < 8 and not (child.id = any(dt.seen))
        )
        select 1
        from public.vulnerability_alerts va
        join down_tree dt on dt.nid = va.bom_node_id
        join public.bom_nodes b2 on b2.id = va.bom_node_id
        where va.cra_status <> 'PATCHED'
          and (
            va.is_public_advisory = true
            or v_is_auditor
            or b2.supplier_org_id = any(v_caller_orgs)
            or b2.buyer_org_id = any(v_caller_orgs)
            or v_issuer_org_id = any(v_caller_orgs)
          )
      )
    ) order by nv.tier_depth asc, nv.id asc
  ), '[]'::jsonb)
  into v_nodes
  from node_vis nv;

  return jsonb_build_object(
    'found', true,
    'passport_code', p_passport_code,
    'topology', v_nodes,
    'blast_radius_impacts', v_impacts
  );
end;
$$;
revoke execute on function public.compute_cve_blast_radius(text) from public;
grant execute on function public.compute_cve_blast_radius(text) to anon, authenticated;

-- 10. HARDENED ingest_cyclonedx_sbom (DEDUP PURL + PRUNE STALE + ROLE CHECK + SHA MATCH + RATE LIMIT)
drop function if exists public.ingest_cyclonedx_sbom(bigint, jsonb, text);

create or replace function public.ingest_cyclonedx_sbom(
  p_bom_node_id bigint,
  p_sbom jsonb,
  p_s3_key text default null,
  p_expected_sha256 text default null
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_node public.bom_nodes%rowtype;
  v_inserted int := 0;
  v_pruned int := 0;
  v_recent_count int := 0;
  v_sbom_hash text;
  v_att_hash text;
  v_comp_len int;
begin
  select * into v_node from public.bom_nodes where id = p_bom_node_id;
  if not found then
    raise exception 'BOM node not found' using errcode = 'P0002';
  end if;

  if not exists (
    select 1 from public.org_memberships om
    where om.org_id = v_node.supplier_org_id
      and om.user_id = (select auth.uid())
      and om.role_code in ('admin', 'compliance', 'engineer')
  ) then
    raise exception 'RLS denied: caller lacks compliance/admin role on owning supplier org' using errcode = '42501';
  end if;

  if p_s3_key is not null and p_s3_key !~ '^sboms/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.cdx\.json$' then
    raise exception 'Invalid S3 evidence key format' using errcode = '22023';
  end if;

  if p_expected_sha256 is not null and p_expected_sha256 !~ '^[0-9a-f]{64}$' then
    raise exception 'Invalid SHA-256 digest format' using errcode = '22023';
  end if;

  if jsonb_typeof(p_sbom->'components') <> 'array' then
    raise exception 'CycloneDX SBOM must contain a components array' using errcode = '22023';
  end if;

  v_comp_len := jsonb_array_length(p_sbom->'components');
  if v_comp_len = 0 or v_comp_len > 500 then
    raise exception 'CycloneDX components count must be between 1 and 500' using errcode = '22023';
  end if;

  select count(*) into v_recent_count
  from public.compliance_attestations ca
  where ca.bom_node_id = p_bom_node_id
    and ca.attestation_type = 'CRA_SBOM'
    and ca.created_at > now() - interval '1 hour';

  if v_recent_count >= 30 then
    raise exception 'Rate limit exceeded: max 30 SBOM attestations per node per hour' using errcode = 'P0001';
  end if;

  -- Prefer exact uploaded-byte SHA-256 supplied by authenticated server route; fall back to canonical JSONB digest
  v_sbom_hash := coalesce(
    p_expected_sha256,
    encode(extensions.digest(convert_to(p_sbom::text, 'UTF8'), 'sha256'), 'hex')
  );

  with raw_parsed as (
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
  parsed as (
    select distinct on (purl)
      bom_ref, pkg_name, pkg_version, purl, ecosystem, license_spdx
    from raw_parsed
    order by purl, pkg_version desc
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

  if v_inserted = 0 then
    raise exception 'CycloneDX SBOM contained 0 valid named components' using errcode = '22023';
  end if;

  -- Prune packages removed in this newer SBOM snapshot
  delete from public.sbom_packages
  where bom_node_id = p_bom_node_id
    and raw_source_hash <> v_sbom_hash;
  get diagnostics v_pruned = row_count;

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
      'stale_packages_pruned', v_pruned,
      'sbom_sha256', v_sbom_hash,
      's3_archived', (p_s3_key is not null)
    ),
    (select auth.uid())
  )
  returning record_hash into v_att_hash;

  return jsonb_build_object(
    'ok', true,
    'bom_node_id', p_bom_node_id,
    'components_ingested', v_inserted,
    'stale_packages_pruned', v_pruned,
    'sbom_sha256', v_sbom_hash,
    's3_evidence_key', p_s3_key,
    'attestation_record_hash', v_att_hash
  );
end;
$$;
revoke execute on function public.ingest_cyclonedx_sbom(bigint, jsonb, text, text) from public, anon;
grant execute on function public.ingest_cyclonedx_sbom(bigint, jsonb, text, text) to authenticated;

-- 11. BOUND PUBLIC SEARCH TO PUBLISHED PASSPORTS & MAX 20 ROWS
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
      select jsonb_agg(row_to_json(t))
      from (
        select
          pp.passport_code,
          pp.product_name,
          pp.product_category,
          pp.chemistry_spec,
          pp.eu_dpp_deadline,
          pp.cra_category
        from public.product_passports pp
        where pp.is_published = true
          and (
            pp.search_tsv @@ plainto_tsquery('english', p_query)
            or pp.passport_code ilike '%' || p_query || '%'
            or pp.product_name ilike '%' || p_query || '%'
            or extensions.similarity(pp.product_name, p_query) > 0.12
          )
        order by pp.passport_code asc
        limit 20
      ) t
    ), '[]'::jsonb),
    'advisories', coalesce((
      select jsonb_agg(row_to_json(a))
      from (
        select
          va.cve_id,
          va.severity,
          va.cvss_score,
          case when va.cra_status = 'PATCHED' then va.affected_purl else 'SEALED-PACKAGE [CRA Coordinated Disclosure]' end as affected_purl,
          va.cra_status,
          case when va.cra_status = 'PATCHED' then va.summary else 'Published EU CRA advisory (details scoped to owning supplier & EU notified body until patched).' end as summary
        from public.vulnerability_alerts va
        join public.product_passports pp on pp.id = va.passport_id
        where va.is_public_advisory = true
          and pp.is_published = true
          and (
            va.cve_id ilike '%' || p_query || '%'
            or (
              va.cra_status = 'PATCHED'
              and (
                va.search_tsv @@ plainto_tsquery('english', p_query)
                or va.affected_purl ilike '%' || p_query || '%'
              )
            )
          )
        order by va.cvss_score desc, va.cve_id asc
        limit 20
      ) a
    ), '[]'::jsonb)
  )
$$;
revoke execute on function public.search_passports_and_advisories(text) from public;
grant execute on function public.search_passports_and_advisories(text) to anon, authenticated;
