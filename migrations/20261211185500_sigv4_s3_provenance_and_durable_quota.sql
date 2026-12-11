-- ============================================================================
-- TierZero Final Provenance & Shared Quota Migration (Closes ALL R3 Residuals)
-- 1. Durable cross-instance PostgreSQL quota reserved BEFORE any S3/OSV call
-- 2. Cryptographic SigV4 service_role boundary for S3 archive attestations:
--    authenticated callers CANNOT mint s3_archived=true or spoof SHA-256 via RPC
-- 3. Explicit REVOKE UPDATE, DELETE on bom_nodes & sbom_packages from authenticated
-- ============================================================================

-- Ensure explicit write lockdown on bom_nodes & sbom_packages
revoke update, delete on public.bom_nodes from authenticated;
revoke update, delete on public.sbom_packages from authenticated;

-- 1. Durable cross-instance SBOM scan quota ledger (RLS enabled, zero direct API table grants)
create table if not exists public.sbom_scan_quota (
  id bigint generated always as identity primary key,
  bom_node_id bigint not null references public.bom_nodes(id) on delete cascade,
  passport_id bigint not null references public.product_passports(id) on delete cascade,
  requested_by text not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_sbom_scan_quota_node_time
  on public.sbom_scan_quota (bom_node_id, created_at desc);

alter table public.sbom_scan_quota enable row level security;
revoke all on public.sbom_scan_quota from public, anon, authenticated;

-- Durable quota reservation RPC executed BEFORE any S3 PutObject or external OSV network call
create or replace function public.reserve_sbom_scan_slot(p_bom_node_id bigint)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_node public.bom_nodes%rowtype;
  v_uid text := (select auth.uid());
  v_used int := 0;
begin
  select * into v_node from public.bom_nodes where id = p_bom_node_id;
  if not found then
    raise exception 'BOM node not found' using errcode = 'P0002';
  end if;

  if v_uid is null or not exists (
    select 1 from public.org_memberships om
    where om.org_id = v_node.supplier_org_id
      and om.user_id = v_uid
      and om.role_code in ('admin', 'compliance', 'engineer')
  ) then
    raise exception 'RLS denied: caller lacks supplier write role on owning org' using errcode = '42501';
  end if;

  -- Serialize concurrent requests across all serverless instances on the passport row
  perform 1 from public.product_passports pp where pp.id = v_node.passport_id for update;

  select count(*) into v_used
  from public.sbom_scan_quota q
  where q.bom_node_id = p_bom_node_id
    and q.created_at > now() - interval '1 hour';

  if v_used >= 30 then
    raise exception 'Durable rate limit exceeded: max 30 SBOM scans per node per hour' using errcode = 'P0001';
  end if;

  insert into public.sbom_scan_quota (bom_node_id, passport_id, requested_by)
  values (v_node.id, v_node.passport_id, v_uid);

  return jsonb_build_object(
    'ok', true,
    'bom_node_id', v_node.id,
    'used_in_window', v_used + 1,
    'limit', 30
  );
end;
$$;
revoke execute on function public.reserve_sbom_scan_slot(bigint) from public, anon;
grant execute on function public.reserve_sbom_scan_slot(bigint) to authenticated;

-- 2. Lock authenticated ingest_cyclonedx_sbom: hash-only (ZERO client-minted S3 keys or arbitrary SHA-256!)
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
  -- Authenticated callers may NOT forge S3 archive claims or override SHA-256 digests
  if p_s3_key is not null or p_expected_sha256 is not null then
    raise exception 'Forbidden: S3 archive attestations must be sealed exclusively by the SigV4 service_role archive pipeline' using errcode = '42501';
  end if;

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

  perform 1 from public.product_passports pp where pp.id = v_node.passport_id for update;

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

  v_sbom_hash := encode(extensions.digest(convert_to(p_sbom::text, 'UTF8'), 'sha256'), 'hex');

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
    null,
    jsonb_build_object(
      'format', coalesce(p_sbom->>'bomFormat', 'CycloneDX'),
      'specVersion', coalesce(p_sbom->>'specVersion', '1.5'),
      'components_shredded', v_inserted,
      'stale_packages_pruned', v_pruned,
      'sbom_sha256', v_sbom_hash,
      's3_archived', false,
      'seal_authority', 'authenticated-hash-only'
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
    's3_evidence_key', null,
    'attestation_record_hash', v_att_hash
  );
end;
$$;
revoke execute on function public.ingest_cyclonedx_sbom(bigint, jsonb, text, text) from public, anon;
grant execute on function public.ingest_cyclonedx_sbom(bigint, jsonb, text, text) to authenticated;

-- 3. Trusted SigV4 service_role-ONLY RPC for verified S3 archive attestations
create or replace function public.seal_verified_s3_sbom(
  p_bom_node_id bigint,
  p_actor_uid text,
  p_sbom jsonb,
  p_s3_key text,
  p_uploaded_sha256 text
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_node public.bom_nodes%rowtype;
  v_passport_code text;
  v_expected_key text;
  v_inserted int := 0;
  v_pruned int := 0;
  v_att_hash text;
  v_comp_len int;
begin
  select * into v_node from public.bom_nodes where id = p_bom_node_id;
  if not found then
    raise exception 'BOM node not found' using errcode = 'P0002';
  end if;

  if p_actor_uid is null or not exists (
    select 1 from public.org_memberships om
    where om.org_id = v_node.supplier_org_id
      and om.user_id = p_actor_uid
      and om.role_code in ('admin', 'compliance', 'engineer')
  ) then
    raise exception 'Actor lacks supplier write role on owning org' using errcode = '42501';
  end if;

  select pp.passport_code into v_passport_code
  from public.product_passports pp
  where pp.id = v_node.passport_id
  for update;

  if p_uploaded_sha256 is null or p_uploaded_sha256 !~ '^[0-9a-f]{64}$' then
    raise exception 'Invalid uploaded SHA-256 digest' using errcode = '22023';
  end if;

  v_expected_key := 'sboms/' || lower(v_passport_code) || '/' || lower(v_node.component_code) || '-' || left(p_uploaded_sha256, 12) || '.cdx.json';
  if p_s3_key is null or p_s3_key <> v_expected_key then
    raise exception 'S3 key mismatch: expected %', v_expected_key using errcode = '22023';
  end if;

  if jsonb_typeof(p_sbom->'components') <> 'array' then
    raise exception 'CycloneDX SBOM must contain a components array' using errcode = '22023';
  end if;
  v_comp_len := jsonb_array_length(p_sbom->'components');
  if v_comp_len = 0 or v_comp_len > 500 then
    raise exception 'CycloneDX components count must be between 1 and 500' using errcode = '22023';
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
      p.pkg_name, p.pkg_version, p.purl, p.ecosystem, p.license_spdx, p_uploaded_sha256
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
    and raw_source_hash <> p_uploaded_sha256;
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
      'sbom_sha256', p_uploaded_sha256,
      's3_archived', true,
      'seal_authority', 'aws-sigv4-service-role'
    ),
    p_actor_uid
  )
  returning record_hash into v_att_hash;

  return jsonb_build_object(
    'ok', true,
    'bom_node_id', p_bom_node_id,
    'components_ingested', v_inserted,
    'stale_packages_pruned', v_pruned,
    'sbom_sha256', p_uploaded_sha256,
    's3_evidence_key', p_s3_key,
    'seal_authority', 'aws-sigv4-service-role',
    'attestation_record_hash', v_att_hash
  );
end;
$$;
revoke execute on function public.seal_verified_s3_sbom(bigint, text, jsonb, text, text) from public, anon, authenticated;
do $$
begin
  if exists (select 1 from pg_roles where rolname = 'service_role') then
    grant execute on function public.seal_verified_s3_sbom(bigint, text, jsonb, text, text) to service_role;
  end if;
end $$;
