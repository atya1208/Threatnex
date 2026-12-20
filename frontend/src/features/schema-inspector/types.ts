export interface DatabaseConfigSummary {
  configured: boolean;
  dialect: string | null;
  masked_url: string | null;
  pool_size: number;
  max_overflow: number;
  pool_timeout_seconds: number;
  pool_recycle_seconds: number;
  connect_timeout_seconds: number;
}

export interface MigrationRevisionInfo {
  revision: string;
  down_revision: string | string[] | null;
  description: string;
  is_head: boolean;
}

export interface MigrationChainSummary {
  head_revision: string | null;
  total_revisions: number;
  revisions: MigrationRevisionInfo[];
  live_state: "not_verified_live" | "unavailable";
}

export interface SchemaColumnInfo {
  name: string;
  type: string;
  nullable: boolean;
  primary_key: boolean;
  server_default: string | null;
  foreign_keys: string[];
}

export interface SchemaConstraintInfo {
  name: string | null;
  type: string;
  definition: string;
}

export interface SchemaIndexInfo {
  name: string | null;
  columns: string[];
  unique: boolean;
}

export interface SchemaTableInfo {
  name: string;
  column_count: number;
  columns: SchemaColumnInfo[];
  constraints: SchemaConstraintInfo[];
  indexes: SchemaIndexInfo[];
}

export interface SystemSchemaResponse {
  app: string;
  version: string;
  environment: string;
  source: string;
  database_config: DatabaseConfigSummary;
  migrations: MigrationChainSummary;
  tables: SchemaTableInfo[];
  timestamp_utc: string;
  request_id: string;
}
