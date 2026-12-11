package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ensureSchema 与 sql/init/001_schema.sql 中 human_activity / alert_events 的定义 保持一致。
func (c *Consumer) ensureSchema(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS worker_status (
  worker_name VARCHAR(80) PRIMARY KEY,
  worker_type VARCHAR(80) NOT NULL,
  status VARCHAR(32) NOT NULL,
  last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_message TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
)`,
		`CREATE TABLE IF NOT EXISTS human_activity (
  id BIGSERIAL PRIMARY KEY,
  event_id VARCHAR(128) NOT NULL UNIQUE,
  event_time TIMESTAMPTZ NOT NULL,
  account_id VARCHAR(32) NOT NULL,
  region_code VARCHAR(32),
  event_source VARCHAR(255),
  event_name VARCHAR(255) NOT NULL,
  actor_class VARCHAR(32) NOT NULL,
  actor_principal VARCHAR(255),
  actor_role VARCHAR(255),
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
)`,
		`CREATE INDEX IF NOT EXISTS idx_human_activity_principal_time ON human_activity(actor_principal, event_time DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_human_activity_account_time ON human_activity(account_id, event_time DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_human_activity_risk ON human_activity(risk_severity, event_time DESC) WHERE risk_severity IS NOT NULL`,
		`ALTER TABLE alert_events
  ADD COLUMN IF NOT EXISTS detection_keys TEXT[],
  ADD COLUMN IF NOT EXISTS actor_class VARCHAR(32),
  ADD COLUMN IF NOT EXISTS actor_principal VARCHAR(255),
  ADD COLUMN IF NOT EXISTS detection_detail TEXT,
  ADD COLUMN IF NOT EXISTS notify_claimed_at TIMESTAMPTZ`,
		`ALTER TABLE alert_events ALTER COLUMN matched_rule_id DROP NOT NULL`,
		`CREATE TABLE IF NOT EXISTS detection_catalog (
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
)`,
		`CREATE TABLE IF NOT EXISTS ip_baseline (
  principal_key VARCHAR(300) NOT NULL,
  source_ip VARCHAR(64) NOT NULL,
  first_seen TIMESTAMPTZ NOT NULL,
  first_event_id VARCHAR(128),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (principal_key, source_ip)
)`,
		`CREATE TABLE IF NOT EXISTS region_baseline (
  account_id VARCHAR(32) NOT NULL,
  region_code VARCHAR(32) NOT NULL,
  first_seen TIMESTAMPTZ NOT NULL,
  first_event_id VARCHAR(128),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (account_id, region_code)
)`,
		`CREATE INDEX IF NOT EXISTS idx_alert_events_notify_queue ON alert_events(alert_status, id) WHERE alert_status IN ('queued', 'digest', 'sending')`,
	}
	for _, s := range stmts {
		if _, err := c.db.Exec(ctx, s); err != nil {
			return fmt.Errorf("ensure schema: %w", err)
		}
	}
	if err := c.syncDetectionCatalog(ctx); err != nil {
		return fmt.Errorf("sync detection catalog: %w", err)
	}
	return nil
}

func (c *Consumer) insertHumanActivity(ctx context.Context, e CloudTrailEnvelope, rec *cloudTrailRecord, actor Actor, severity string, keys []string) error {
	const q = `
INSERT INTO human_activity (
  event_id, event_time, account_id, region_code, event_source, event_name,
  actor_class, actor_principal, actor_role, actor_arn, access_key_id, source_ip, user_agent,
  error_code, resource_type, resource_id, risk_severity, risk_keys, request_parameters
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19::jsonb)
ON CONFLICT (event_id) DO NOTHING`
	var riskSeverity any
	var riskKeys any
	if len(keys) > 0 {
		riskSeverity = severity
		riskKeys = keys
	}
	_, err := c.db.Exec(ctx, q,
		e.EventID, nonZeroTime(e.Event.EventTime), e.AWS.AccountID, nullIfEmpty(e.AWS.Region),
		nullIfEmpty(e.Event.EventSource), e.Event.EventName,
		string(actor.Class), nullIfEmpty(truncate(actor.Principal, 255)), nullIfEmpty(truncate(actor.Role, 255)),
		nullIfEmpty(actor.ARN), nullIfEmpty(e.Actor.AccessKeyID), nullIfEmpty(truncate(e.Network.SourceIP, 64)),
		nullIfEmpty(e.Network.UserAgent), nullIfEmpty(truncate(rec.ErrorCode, 128)),
		nullIfEmpty(truncate(e.Resource.ResourceType, 128)), nullIfEmpty(truncate(e.Resource.ResourceID, 255)),
		riskSeverity, riskKeys, jsonOrNull(e.Request.RequestParameters),
	)
	return err
}

type alertInsert struct {
	Severity string
	Status   string // queued / digest
	Titles   []string
	Keys     []string
	Detail   string
	Rule     *Rule
	Actor    Actor
}

func (c *Consumer) insertAlertEvent(ctx context.Context, e CloudTrailEnvelope, a alertInsert) (bool, error) {
	const q = `
INSERT INTO alert_events (
  event_id, account_id, region_code, event_source, event_name, severity, event_time,
  resource_type, resource_id, resource_name, user_arn, source_ip, raw_event_json, alert_status,
  matched_rule_id, matched_rule_name_snapshot, matched_rule_snapshot_json,
  notification_route_id, notification_channel_id,
  detection_keys, actor_class, actor_principal, detection_detail
) VALUES (
  $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14,$15,$16,$17::jsonb,$18,$19,$20,$21,$22,$23
)
ON CONFLICT (event_id) DO NOTHING
RETURNING id`
	channel, err := c.resolveNotificationChannel(ctx, e, a.Rule)
	if err != nil {
		return false, err
	}
	var channelID any
	status := a.Status
	if channel != nil {
		channelID = channel.ID
	} else {
		status = "pending"
	}

	var ruleID, routeID any
	snapshot := "null"
	if a.Rule != nil {
		ruleID = a.Rule.ID
		routeID = a.Rule.NotificationRouteID
		snapshot = ruleSnapshotJSON(*a.Rule)
	} else {
		b, _ := json.Marshal(map[string]any{"builtin": true, "keys": a.Keys, "titles": a.Titles})
		snapshot = string(b)
	}

	var id int64
	err = c.db.QueryRow(ctx, q,
		e.EventID, e.AWS.AccountID, nullIfEmpty(e.AWS.Region), nullIfEmpty(e.Event.EventSource), e.Event.EventName,
		a.Severity, nonZeroTime(e.Event.EventTime),
		nullIfEmpty(truncate(e.Resource.ResourceType, 128)), nullIfEmpty(truncate(e.Resource.ResourceID, 255)),
		nullIfEmpty(truncate(e.Resource.ResourceName, 255)),
		nullIfEmpty(e.Actor.ARN), nullIfEmpty(truncate(e.Network.SourceIP, 64)), jsonOrNull(e.RawEvent), status,
		ruleID, nullIfEmpty(truncate(strings.Join(a.Titles, " / "), 150)), snapshot,
		routeID, channelID,
		a.Keys, string(a.Actor.Class), nullIfEmpty(truncate(a.Actor.Principal, 255)), nullIfEmpty(a.Detail),
	).Scan(&id)
	if err == pgx.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (c *Consumer) resolveNotificationChannel(ctx context.Context, e CloudTrailEnvelope, rule *Rule) (*NotificationChannel, error) {
	type query struct {
		sql  string
		args []any
	}
	queries := []query{}
	if rule != nil && rule.NotificationRouteID != nil {
		queries = append(queries, query{`
SELECT nc.id, nc.channel_name, nc.channel_type, nc.bot_token, nc.chat_id
FROM account_notification_routes anr
JOIN notification_channels nc ON nc.id = anr.channel_id
WHERE anr.id = $1 AND anr.enabled = TRUE AND nc.enabled = TRUE
LIMIT 1`, []any{*rule.NotificationRouteID}})
	}
	queries = append(queries,
		query{`
SELECT nc.id, nc.channel_name, nc.channel_type, nc.bot_token, nc.chat_id
FROM account_notification_routes anr
JOIN notification_channels nc ON nc.id = anr.channel_id
WHERE anr.account_id IN ($1, '*') AND anr.enabled = TRUE AND nc.enabled = TRUE
ORDER BY (anr.account_id = '*') ASC, anr.id ASC
LIMIT 1`, []any{e.AWS.AccountID}},
		query{`
SELECT id, channel_name, channel_type, bot_token, chat_id
FROM notification_channels
WHERE enabled = TRUE
ORDER BY id ASC
LIMIT 1`, nil},
	)
	for _, item := range queries {
		var channel NotificationChannel
		var botToken, chatID sql.NullString
		err := c.db.QueryRow(ctx, item.sql, item.args...).Scan(&channel.ID, &channel.ChannelName, &channel.ChannelType, &botToken, &chatID)
		if err == pgx.ErrNoRows {
			continue
		}
		if err != nil {
			return nil, err
		}
		channel.BotToken = botToken.String
		channel.ChatID = chatID.String
		return &channel, nil
	}
	return nil, nil
}

func (c *Consumer) loadKnownAccounts(ctx context.Context) (map[string]string, error) {
	rows, err := c.db.Query(ctx, `SELECT account_id, COALESCE(account_name, '') FROM aws_accounts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[strings.TrimSpace(id)] = strings.TrimSpace(name)
	}
	return out, rows.Err()
}

func (c *Consumer) updateWorkerStatus(ctx context.Context, status, message string) error {
	const q = `
INSERT INTO worker_status (worker_name, worker_type, status, last_heartbeat_at, last_message, updated_at)
VALUES ($1, 'ingest-worker-s3-event', $2, NOW(), $3, NOW())
ON CONFLICT (worker_name) DO UPDATE
SET status = EXCLUDED.status,
    last_heartbeat_at = EXCLUDED.last_heartbeat_at,
    last_message = EXCLUDED.last_message,
    updated_at = EXCLUDED.updated_at`
	_, err := c.db.Exec(ctx, q, c.workerName, status, nullIfEmpty(message))
	return err
}

func truncate(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

func timePtr(t time.Time) *time.Time { return &t }
