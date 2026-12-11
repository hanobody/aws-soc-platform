-- soc_platform 完整表结构（2026-12 整理：合并原 001~019 迁移，库可随时清空重建）
-- 系统设置（app_settings）和 SQL 模板由 API 启动时写入；worker 启动时也会补齐自己需要的表和列。

CREATE TABLE IF NOT EXISTS notification_channels (
  id BIGSERIAL PRIMARY KEY,
  channel_name VARCHAR(100) NOT NULL,
  channel_type VARCHAR(50) NOT NULL,
  bot_token TEXT,
  chat_id VARCHAR(255),
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aws_accounts (
  id BIGSERIAL PRIMARY KEY,
  account_id VARCHAR(32) NOT NULL UNIQUE,
  account_name VARCHAR(120),
  note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS aws_regions (
  id BIGSERIAL PRIMARY KEY,
  region_code VARCHAR(32) NOT NULL UNIQUE,
  display_name VARCHAR(120) NOT NULL,
  region_group VARCHAR(80) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS account_notification_routes (
  id BIGSERIAL PRIMARY KEY,
  account_id VARCHAR(32) NOT NULL,
  project_name VARCHAR(120),
  environment VARCHAR(50),
  channel_id BIGINT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(account_id, channel_id)
);

CREATE TABLE IF NOT EXISTS resource_types (
  id BIGSERIAL PRIMARY KEY,
  code VARCHAR(80) NOT NULL UNIQUE,
  display_name VARCHAR(120) NOT NULL,
  aws_service VARCHAR(80) NOT NULL,
  event_source VARCHAR(255) NOT NULL,
  description TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS event_types (
  id BIGSERIAL PRIMARY KEY,
  resource_type_code VARCHAR(80) NOT NULL REFERENCES resource_types(code) ON DELETE RESTRICT,
  event_source VARCHAR(255) NOT NULL,
  event_name VARCHAR(255) NOT NULL,
  display_name VARCHAR(150) NOT NULL,
  severity VARCHAR(20) NOT NULL DEFAULT 'medium' CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  description TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE(event_source, event_name)
);

CREATE TABLE IF NOT EXISTS alert_rules (
  id BIGSERIAL PRIMARY KEY,
  rule_name VARCHAR(150),
  is_default BOOLEAN NOT NULL DEFAULT FALSE,
  account_id VARCHAR(32) NOT NULL,
  region_code VARCHAR(32),
  event_source VARCHAR(255) NOT NULL,
  event_name VARCHAR(255) NOT NULL,
  resource_type VARCHAR(100),
  resource_pattern TEXT,
  user_arn_pattern TEXT,
  source_ip_pattern TEXT,
  severity VARCHAR(20) NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  cooldown_seconds INTEGER NOT NULL DEFAULT 0,
  notification_route_id BIGINT NOT NULL REFERENCES account_notification_routes(id) ON DELETE RESTRICT,
  description TEXT,
  created_by VARCHAR(120),
  updated_by VARCHAR(120),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alert_rules_lookup
  ON alert_rules(account_id, event_source, event_name, enabled);

CREATE TABLE IF NOT EXISTS alert_events (
  id BIGSERIAL PRIMARY KEY,
  event_id VARCHAR(128),
  account_id VARCHAR(32) NOT NULL,
  region_code VARCHAR(32),
  event_source VARCHAR(255),
  event_name VARCHAR(255) NOT NULL,
  severity VARCHAR(20) NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  event_time TIMESTAMPTZ NOT NULL,
  resource_type VARCHAR(128),
  resource_id VARCHAR(255),
  resource_name VARCHAR(255),
  user_arn TEXT,
  source_ip VARCHAR(64),
  raw_event_json JSONB NOT NULL,
  alert_status VARCHAR(50) NOT NULL DEFAULT 'new',
  matched_rule_id BIGINT REFERENCES alert_rules(id) ON DELETE SET NULL,
  notification_route_id BIGINT REFERENCES account_notification_routes(id) ON DELETE SET NULL,
  notification_channel_id BIGINT REFERENCES notification_channels(id) ON DELETE SET NULL,
  notification_error TEXT,
  notified_at TIMESTAMPTZ,
  matched_rule_name_snapshot VARCHAR(150),
  matched_rule_snapshot_json JSONB,
  detection_keys TEXT[],
  actor_class VARCHAR(32),
  actor_principal VARCHAR(255),
  detection_detail TEXT,
  notify_claimed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alert_events_account_time
  ON alert_events(account_id, event_time DESC);

CREATE INDEX IF NOT EXISTS idx_alert_events_event_name
  ON alert_events(event_name);

CREATE INDEX IF NOT EXISTS idx_alert_events_rule_time
  ON alert_events(matched_rule_id, event_time DESC);

CREATE INDEX IF NOT EXISTS idx_alert_events_event_source
  ON alert_events(event_source, event_time DESC);

CREATE INDEX IF NOT EXISTS idx_alert_events_notification_status
  ON alert_events(alert_status, event_time DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_events_event_id_unique
  ON alert_events(event_id);

CREATE INDEX IF NOT EXISTS idx_alert_events_notify_queue
  ON alert_events(alert_status, id) WHERE alert_status IN ('queued', 'digest', 'sending');

CREATE TABLE IF NOT EXISTS human_activity (
  id BIGSERIAL PRIMARY KEY,
  event_id VARCHAR(128) NOT NULL UNIQUE,
  event_time TIMESTAMPTZ NOT NULL,
  account_id VARCHAR(32) NOT NULL,
  region_code VARCHAR(32),
  event_source VARCHAR(255),
  event_name VARCHAR(255) NOT NULL,
  actor_class VARCHAR(32) NOT NULL,           -- sso / root / iam_user
  actor_principal VARCHAR(255),               -- SSO 邮箱 / IAM 用户名 / root
  actor_role VARCHAR(255),                    -- SSO 权限集或角色名
  actor_arn TEXT,
  access_key_id VARCHAR(64),
  source_ip VARCHAR(64),
  user_agent TEXT,
  error_code VARCHAR(128),
  resource_type VARCHAR(128),
  resource_id VARCHAR(255),
  risk_severity VARCHAR(20),
  risk_keys TEXT[],
  request_parameters JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_human_activity_principal_time ON human_activity(actor_principal, event_time DESC);
CREATE INDEX IF NOT EXISTS idx_human_activity_account_time ON human_activity(account_id, event_time DESC);
CREATE INDEX IF NOT EXISTS idx_human_activity_risk ON human_activity(risk_severity, event_time DESC) WHERE risk_severity IS NOT NULL;

-- 内置检测目录：worker 启动时同步条目，Web「规则中心 → 内置检测」可开关、改级别
CREATE TABLE IF NOT EXISTS detection_catalog (
  detection_key VARCHAR(80) PRIMARY KEY,
  category VARCHAR(64) NOT NULL,
  title VARCHAR(255) NOT NULL,
  default_severity VARCHAR(20) NOT NULL,
  scope VARCHAR(255),
  description TEXT,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  severity_override VARCHAR(20),
  updated_by VARCHAR(128),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS rule_config_state (
  scope VARCHAR(80) PRIMARY KEY,
  version BIGINT NOT NULL DEFAULT 1,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS worker_status (
  worker_name VARCHAR(80) PRIMARY KEY,
  worker_type VARCHAR(80) NOT NULL,
  status VARCHAR(32) NOT NULL,
  last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_message TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_worker_status_type ON worker_status(worker_type);
CREATE INDEX IF NOT EXISTS idx_worker_status_heartbeat ON worker_status(last_heartbeat_at DESC);

CREATE TABLE IF NOT EXISTS app_settings (
  id BIGSERIAL PRIMARY KEY,
  setting_key VARCHAR(120) NOT NULL UNIQUE,
  setting_value TEXT,
  value_type VARCHAR(20) NOT NULL DEFAULT 'string',
  category VARCHAR(50) NOT NULL DEFAULT 'general',
  label VARCHAR(120) NOT NULL,
  description TEXT,
  is_public BOOLEAN NOT NULL DEFAULT FALSE,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cloudtrail_sql_templates (
  id BIGSERIAL PRIMARY KEY,
  template_code VARCHAR(64) NOT NULL UNIQUE,
  name VARCHAR(128) NOT NULL,
  description VARCHAR(512),
  category VARCHAR(64) NOT NULL DEFAULT 'general',
  template_type VARCHAR(32) NOT NULL DEFAULT 'personal',
  sql_text TEXT NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  is_deleted BOOLEAN NOT NULL DEFAULT FALSE,
  created_by VARCHAR(64) NOT NULL DEFAULT 'system',
  updated_by VARCHAR(64) NOT NULL DEFAULT 'system',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS cloudtrail_sql_query_history (
  id BIGSERIAL PRIMARY KEY,
  query_id VARCHAR(64) NOT NULL UNIQUE,
  template_id BIGINT REFERENCES cloudtrail_sql_templates(id) ON DELETE SET NULL,
  athena_execution_id VARCHAR(128),
  query_name VARCHAR(128),
  query_source VARCHAR(32) NOT NULL DEFAULT 'raw_sql',
  sql_text TEXT NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'QUEUED',
  result_columns_json JSONB,
  execution_statistics_json JSONB,
  error_message TEXT,
  created_by VARCHAR(64) NOT NULL DEFAULT 'system',
  submitted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  started_at TIMESTAMPTZ,
  finished_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 自动学习的基线：IAM 用户常用 IP、账号常用区域
CREATE TABLE IF NOT EXISTS ip_baseline (
  principal_key VARCHAR(300) NOT NULL,
  source_ip VARCHAR(64) NOT NULL,
  first_seen TIMESTAMPTZ NOT NULL,
  first_event_id VARCHAR(128),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (principal_key, source_ip)
);

CREATE TABLE IF NOT EXISTS region_baseline (
  account_id VARCHAR(32) NOT NULL,
  region_code VARCHAR(32) NOT NULL,
  first_seen TIMESTAMPTZ NOT NULL,
  first_event_id VARCHAR(128),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (account_id, region_code)
);
