from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.health import router as health_router
from app.api.v1.system import router as system_router
from app.modules.ai_assistant.query_intel_router import router as ai_query_intel_router
from app.modules.ai_assistant.router import router as ai_assistant_router
from app.modules.analytics.router import router as analytics_router
from app.modules.assets.router import router as assets_router
from app.modules.audit.router import router as audit_router
from app.modules.auth.router import router as auth_router
from app.modules.bookmarks.router import router as bookmarks_router
from app.modules.campaigns.router import router as campaigns_router
from app.modules.certin.router import router as certin_router
from app.modules.correlation.router import router as correlation_router
from app.modules.dashboard.router import router as dashboard_router
from app.modules.detections.router import router as detections_router
from app.modules.enrichment.osint_zero_key import router as zero_key_osint_router
from app.modules.enrichment.router import router as enrichment_router
from app.modules.feeds.auto_scheduler import router as feed_auto_scheduler_router
from app.modules.feeds.router import router as feeds_router
from app.modules.global_feed.router import router as global_feed_router
from app.modules.handovers.router import router as handovers_router
from app.modules.hunting.router import router as hunting_router
from app.modules.hunting.schema_tools import router as hunting_schema_router
from app.modules.hunting.v2_router import router as hunting_v2_router
from app.modules.hunting.workflow_contract import router as hunting_workflow_router
from app.modules.ioc_classification.router import router as ioc_classification_router
from app.modules.ioc_imports.router import router as ioc_imports_router
from app.modules.iocs.router import router as iocs_router
from app.modules.license.router import router as license_router
from app.modules.malware.router import router as malware_router
from app.modules.mitre.router import router as mitre_router
from app.modules.notifications.router import router as notifications_router
from app.modules.playbooks.router import router as playbooks_router
from app.modules.processing.router import router as processing_router
from app.modules.recommendations.router import router as recommendations_router
from app.modules.reports.router import router as reports_router
from app.modules.reports.workbench_schema import router as reports_workbench_router
from app.modules.requirements.router import router as requirements_router
from app.modules.risk_assessment.router import router as risk_assessment_router
from app.modules.search.router import router as search_router
from app.modules.settings.router import router as settings_router
from app.modules.sources.catalog_60 import router as sources_catalog_60_router
from app.modules.sources.catalog_v2 import router as sources_catalog_v2_router
from app.modules.sources.router import router as sources_router
from app.modules.stix_taxii.router import router as stix_taxii_router
from app.modules.threat_actors.router import router as threat_actors_router
from app.modules.threat_correlation.router import router as threat_correlation_router
from app.modules.users.router import router as users_router
from app.modules.vulnerabilities.router import router as vulnerabilities_router
from app.modules.wazuh.router import router as wazuh_router
from app.modules.workspace.router import router as workspace_router

api_v1_router = APIRouter()
api_v1_router.include_router(health_router)
api_v1_router.include_router(system_router)
api_v1_router.include_router(ai_assistant_router)
api_v1_router.include_router(ai_query_intel_router)
api_v1_router.include_router(analytics_router)
api_v1_router.include_router(auth_router)
api_v1_router.include_router(bookmarks_router)
api_v1_router.include_router(campaigns_router)
api_v1_router.include_router(certin_router)
api_v1_router.include_router(correlation_router)
api_v1_router.include_router(users_router)
api_v1_router.include_router(assets_router)
api_v1_router.include_router(audit_router)
api_v1_router.include_router(dashboard_router)
api_v1_router.include_router(detections_router)
api_v1_router.include_router(enrichment_router)
api_v1_router.include_router(zero_key_osint_router)
api_v1_router.include_router(feeds_router)
api_v1_router.include_router(feed_auto_scheduler_router)
api_v1_router.include_router(global_feed_router)
api_v1_router.include_router(handovers_router)
api_v1_router.include_router(hunting_router)
api_v1_router.include_router(hunting_schema_router)
api_v1_router.include_router(hunting_v2_router)
api_v1_router.include_router(hunting_workflow_router)
api_v1_router.include_router(ioc_classification_router)
api_v1_router.include_router(ioc_imports_router)
api_v1_router.include_router(iocs_router)
api_v1_router.include_router(license_router)
api_v1_router.include_router(malware_router)
api_v1_router.include_router(mitre_router)
api_v1_router.include_router(notifications_router)
api_v1_router.include_router(playbooks_router)
api_v1_router.include_router(processing_router)
api_v1_router.include_router(recommendations_router)
api_v1_router.include_router(reports_router)
api_v1_router.include_router(reports_workbench_router)
api_v1_router.include_router(requirements_router)
api_v1_router.include_router(risk_assessment_router)
api_v1_router.include_router(search_router)
api_v1_router.include_router(settings_router)
api_v1_router.include_router(sources_catalog_60_router)
api_v1_router.include_router(sources_catalog_v2_router)
api_v1_router.include_router(sources_router)
api_v1_router.include_router(stix_taxii_router)
api_v1_router.include_router(threat_actors_router)
api_v1_router.include_router(threat_correlation_router)
api_v1_router.include_router(vulnerabilities_router)
api_v1_router.include_router(wazuh_router)
api_v1_router.include_router(workspace_router)
