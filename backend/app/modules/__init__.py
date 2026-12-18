"""
THREATNEX Modular-Monolith Domain Packages (Populated Incrementally in M03–M45).

Architectural Contract:
- M02 established the database engine, pooling, session lifecycle, Alembic
  migrations, and foundation `organizations` / `users` tables in `app/db/`.
- Future feature modules (security, auth, sources, intel, iocs, enrichment,
  knowledge, investigations, reports, ai, interop) live as isolated packages here.
- Hybrid Multi-Tenant Rule (enforced starting in M03, M04, and M09):
  * Shared intelligence: public advisories, threat reports, shared IOCs, actors,
    malware, vulnerabilities, MITRE ATT&CK knowledge.
  * Private organization data: investigations, analyst notes, evidence, private
    reports, tasks, and org-specific settings — strictly isolated via PostgreSQL
    Row-Level Security (RLS) and explicit authorization checks.
"""
