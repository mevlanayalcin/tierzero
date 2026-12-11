-- ============================================================================
-- TierZero Round-2 Final Lockdown Migration (Closes ALL Bedrock R2 Residuals)
-- 1. Revoke raw anon SELECT on vulnerability_alerts (eliminates unredacted PURL read)
-- 2. Bind ingest_cyclonedx_sbom p_s3_key strictly to passport_code + component_code
--    and lock passport row before insert (eliminates chain-ordering race)
-- 3. Compare unrounded weighted recycled shares against EU 2031 16/6/6% thresholds
-- 4. Lock demo product_passports against visitor defacement (public_summary / spam)
-- 5. Make search_passports_and_advisories security definer with strict redaction
-- ============================================================================

-- 1. Close raw anon SELECT on public.vulnerability_alerts
revoke select on public.vulnerability_alerts from anon;
drop policy if exists "vulns_select_anon" on public.vulnerability_alerts;

-- 2. Prevent public-demo credential defacement on product_passports
revoke insert, update on public.product_passports from authenticated;
drop policy if exists "passports_insert_issuer" on public.product_passports;

-- 3. Update rls_isolation_probe() to handle revoked anon vulnerability_alerts cleanly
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

  if has_table_privilege(current_user, 'public.vulnerability_alerts', 'SELECT') then
    select count(*) into v_vuln_cnt from public.vulnerability_alerts;
  else
    v_vuln_cnt := 0;
  end if;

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
revoke execute on function public.rls_isolation_probe() from public;
grant execute on function public.rls_isolation_probe() to anon, authenticated;

-- 4. Compare unrounded recycled percentages against EU 2031 16/6/6% thresholds in get_passport_rollup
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
  v_raw_cobalt numeric;
  v_raw_lithium numeric;
  v_raw_nickel numeric;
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

  select
    coalesce(sum(ca.carbon_kg_co2e_per_unit * bn.quantity_per_unit), 0),
    sum(ca.recycled_cobalt_pct * bn.quantity_per_unit) filter (where ca.recycled_cobalt_pct is not null)
      / nullif(sum(bn.quantity_per_unit) filter (where ca.recycled_cobalt_pct is not null), 0),
    sum(ca.recycled_lithium_pct * bn.quantity_per_unit) filter (where ca.recycled_lithium_pct is not null)
      / nullif(sum(bn.quantity_per_unit) filter (where ca.recycled_lithium_pct is not null), 0),
    sum(ca.recycled_nickel_pct * bn.quantity_per_unit) filter (where ca.recycled_nickel_pct is not null)
      / nullif(sum(bn.quantity_per_unit) filter (where ca.recycled_nickel_pct is not null), 0),
    count(*)
  into v_total_carbon, v_raw_cobalt, v_raw_lithium, v_raw_nickel, v_attestation_count
  from public.compliance_attestations ca
  join public.bom_nodes bn on bn.id = ca.bom_node_id
  where ca.passport_id = v_passport.id;

  -- Unrounded threshold check against EU Battery Regulation 2023/1542 Art. 8 2031 minimums (16/6/6%)
  v_meets_eu_2031 := (
    v_raw_cobalt is not null and v_raw_cobalt >= 16
    and v_raw_lithium is not null and v_raw_lithium >= 6
    and v_raw_nickel is not null and v_raw_nickel >= 6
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

  -- Only expose tier carbon breakdown when >=2 nodes exist in tier OR caller is authorized (prevents single-node inference)
  select coalesce(jsonb_agg(t order by t.tier_depth), '[]'::jsonb)
  into v_tier_breakdown
  from (
    select
      bn.tier_depth,
      count(distinct bn.id) as component_count,
      case
        when count(distinct bn.id) >= 2 or bool_and(bn.is_public_component) or v_is_auditor or v_passport.issuer_org_id = any(v_caller_orgs)
        then round(coalesce(sum(ca.carbon_kg_co2e_per_unit * bn.quantity_per_unit), 0), 2)
        else null
      end as tier_carbon_kg_co2e,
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
      'recycled_cobalt_pct', round(v_raw_cobalt, 2),
      'recycled_lithium_pct', round(v_raw_lithium, 2),
      'recycled_nickel_pct', round(v_raw_nickel, 2),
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

-- 5. Tighten compute_cve_blast_radius: separate unpatched advisory detail permission from component visibility
--    and mark redacted CRA demo text clearly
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
      ) as vis,
      (
        bn.supplier_org_id = any(v_caller_orgs)
        or bn.buyer_org_id = any(v_caller_orgs)
        or v_is_auditor
      ) as advisory_party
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
      nv.advisory_party as origin_party,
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
      imp.origin_party,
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
      'affected_purl', case when origin_party then affected_purl else 'SEALED-PACKAGE [CRA Coordinated Disclosure]' end,
      'fixed_version', case when origin_party then fixed_version else null end,
      'summary', case when origin_party then summary else 'EU CRA Art. 14 demo scenario advisory propagated from sealed Tier-' || origin_tier::text || ' sub-assembly; package-level details restricted to owning supplier & EU notified body.' end,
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

-- 6. Make search_passports_and_advisories security definer (since raw anon vulnerability_alerts SELECT is revoked)
create or replace function public.search_passports_and_advisories(p_query text)
returns jsonb
language sql
stable
security definer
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
          case when va.cra_status = 'PATCHED' then va.summary else 'Published EU CRA demo advisory (package-level details scoped to owning supplier & EU notified body until patched).' end as summary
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

-- 7. Bind p_s3_key prefix strictly to node's passport_code + component_code + sha prefix
--    and acquire passport row lock before insert (fixes Fable B1, B2 & P7 ordering race)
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
  v_passport_code text;
  v_inserted int := 0;
  v_pruned int := 0;
  v_recent_count int := 0;
  v_sbom_hash text;
  v_expected_key text;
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
    raise exception 'RLS denied: caller lacks supplier write role on owning org' using errcode = '42501';
  end if;

  -- Lock passport row BEFORE rate-limit check & insert (serializes quota and attestation id order)
  select pp.passport_code into v_passport_code
  from public.product_passports pp
  where pp.id = v_node.passport_id
  for update;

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

  v_sbom_hash := coalesce(
    p_expected_sha256,
    encode(extensions.digest(convert_to(p_sbom::text, 'UTF8'), 'sha256'), 'hex')
  );

  -- Enforce exact passport + component + digest-prefix binding on S3 evidence key
  if p_s3_key is not null then
    v_expected_key := 'sboms/' || lower(v_passport_code) || '/' || lower(v_node.component_code) || '-' || left(v_sbom_hash, 12) || '.cdx.json';
    if p_s3_key <> v_expected_key then
      raise exception 'S3 evidence key must match exact node/passport/digest binding: expected %', v_expected_key using errcode = '22023';
    end if;
  end if;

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
