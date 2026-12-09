-- Split combined anon/authenticated RLS policies so anon never references private.* helper functions
-- Keeps private.my_org_ids() and private.is_active_auditor_for_passport() strictly revoked from anon!

drop policy if exists "passports_select_public" on public.product_passports;

create policy "passports_select_anon" on public.product_passports
  for select to anon
  using (is_published = true);

create policy "passports_select_auth" on public.product_passports
  for select to authenticated
  using (
    is_published = true
    or issuer_org_id in (select private.my_org_ids())
  );

drop policy if exists "vulns_select_public_or_scoped" on public.vulnerability_alerts;

create policy "vulns_select_anon" on public.vulnerability_alerts
  for select to anon
  using (is_public_advisory = true);

create policy "vulns_select_auth" on public.vulnerability_alerts
  for select to authenticated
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
