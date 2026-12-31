-- Allow background scheduler to write system/shared-feed audit logs and update shared intelligence_sources
DROP POLICY IF EXISTS audit_logs_system_shared_insert ON audit_logs;
CREATE POLICY audit_logs_system_shared_insert ON audit_logs
  FOR ALL
  USING (organization_id IS NULL OR NULLIF(current_setting('app.current_org_id', true), '') IS NULL)
  WITH CHECK (organization_id IS NULL OR NULLIF(current_setting('app.current_org_id', true), '') IS NULL);

DROP POLICY IF EXISTS intelligence_sources_system_shared_update ON intelligence_sources;
CREATE POLICY intelligence_sources_system_shared_update ON intelligence_sources
  FOR ALL
  USING (organization_id IS NULL)
  WITH CHECK (organization_id IS NULL);
