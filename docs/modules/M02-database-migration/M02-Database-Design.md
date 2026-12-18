# THREATNEX M02 — Database Design Specification

## 1. Foundation Tables

M02 intentionally introduces only the two root identity/tenancy tables. Password hashes, sessions, RBAC roles, feeds, IOCs, and investigation tables belong strictly to later modules.

### Table: `organizations`
| Column | PostgreSQL Type | Nullable | Default | Constraints / Notes |
| :--- | :--- | :---: | :--- | :--- |
| `id` | `UUID` | No | `gen_random_uuid()` | Primary Key (`pk_organizations`) |
| `name` | `VARCHAR(200)` | No | — | `ck_organizations_name_not_blank` (`btrim(name) <> ''`) |
| `slug` | `VARCHAR(120)` | No | — | Unique (`uq_organizations_slug`); `ck_organizations_slug_normalized` (`slug = lower(btrim(slug)) AND btrim(slug) <> ''`) |
| `is_active` | `BOOLEAN` | No | `true` | Indexed (`ix_organizations_is_active`) |
| `created_at` | `TIMESTAMPTZ` | No | `now()` | Timezone-aware UTC timestamp |
| `updated_at` | `TIMESTAMPTZ` | No | `now()` | Timezone-aware UTC timestamp |

### Table: `users`
| Column | PostgreSQL Type | Nullable | Default | Constraints / Notes |
| :--- | :--- | :---: | :--- | :--- |
| `id` | `UUID` | No | `gen_random_uuid()` | Primary Key (`pk_users`) |
| `organization_id` | `UUID` | Yes | `NULL` | FK → `organizations.id` (`fk_users_organization_id_organizations`, `ON DELETE SET NULL`), indexed (`ix_users_organization_id`) |
| `email` | `VARCHAR(320)` | No | — | Unique (`uq_users_email`); `ck_users_email_normalized` (`email = lower(btrim(email)) AND btrim(email) <> ''`) |
| `is_active` | `BOOLEAN` | No | `true` | Indexed (`ix_users_is_active`) |
| `created_at` | `TIMESTAMPTZ` | No | `now()` | Timezone-aware UTC timestamp |
| `updated_at` | `TIMESTAMPTZ` | No | `now()` | Timezone-aware UTC timestamp |

## 2. Design Decisions
- **Native PostgreSQL UUID (`gen_random_uuid()`):** Built into PostgreSQL 13+ (Ubuntu 24.04 ships PG 16, Ubuntu 26.04 ships PG 18) with zero extra extension privileges required.
- **No Fake Auth Columns:** Password hashing (`Argon2id`) and sessions arrive in **M03**. Adding placeholder password columns now risks weak defaults or schema drift.
- **Deterministic Naming Convention:** Configured on `Base.metadata` (`pk_`, `uq_`, `ix_`, `ck_`, `fk_`) so every future Alembic migration generates predictable, cleanly reversible constraint names.
- **No Unjustified JSONB:** Neither `organizations` nor `users` requires flexible semi-structured attributes in M02; JSONB is reserved for genuinely variable payloads such as raw IOC enrichment responses in M22.
