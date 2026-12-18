# THREATNEX — Hybrid Multi-Tenant Architecture Baseline

> **Status:** Architectural Requirement Documented in M01. No database tables, tenant columns, or PostgreSQL RLS policies are implemented in M01 (scheduled for M02, M03, M04, and M09).

## Core Isolation Rule (Hinglish Summary)
THREATNEX future me multi-user aur multi-organization platform banega. Isme do tarah ka data hoga:
1. **Shared Threat Intelligence (Common Pool):** Threat reports, public advisories (CERT-In, CISA), shared IOCs, threat actor profiles, malware families, vulnerability records (CVE/KEV/EPSS), aur MITRE ATT&CK knowledge.
2. **Private Organization Data (Strictly Isolated):** Investigations/cases, analyst notes, uploaded evidence, private reports, daily tasks, aur organization-specific settings.

## Non-Negotiable Boundary
- **Organization A kabhi bhi Organization B ka private data access nahi kar sakegi.**
- Enforcement defense-in-depth ke saath hogi:
  1. Explicit application-layer authorization checks (M03/M04/M09).
  2. PostgreSQL Row-Level Security (RLS) policies on organization-scoped tables (M02/M09).
