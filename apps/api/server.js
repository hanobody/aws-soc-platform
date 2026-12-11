import "dotenv/config";
import express from "express";
import cors from "cors";
import pkg from "pg";
import fs from "fs";
import https from "https";
import { SQSClient, GetQueueAttributesCommand } from "@aws-sdk/client-sqs";
import {
  AthenaClient,
  StartQueryExecutionCommand,
  GetQueryExecutionCommand,
  GetQueryResultsCommand
} from "@aws-sdk/client-athena";

const { Pool } = pkg;

const app = express();
const port = Number(process.env.PORT || 4000);
const databaseUrl = process.env.DATABASE_URL || "postgresql://soc_admin:soc_dev_password@localhost:5433/soc_platform";
const corsOrigin = process.env.CORS_ORIGIN || "http://localhost:3000";
const awsRegion = process.env.AWS_REGION || "ap-southeast-1";
const s3ObjectCreatedQueueUrl = process.env.S3_OBJECT_CREATED_QUEUE_URL || "";
const athenaDatabase = process.env.ATHENA_DATABASE || "";
const athenaWorkGroup = process.env.ATHENA_WORKGROUP || "";
const athenaOutputLocation = process.env.ATHENA_OUTPUT_LOCATION || "";

const WORKER_POD_TARGETS = [
  { workerName: "ingest-worker-s3-event", workerType: "ingest-worker-s3-event", appLabel: "aws-soc-ingest-worker-s3-event" }
];

const ACTIVE_WORKER_TYPES = new Set(WORKER_POD_TARGETS.map((item) => item.workerType));

const pool = new Pool({ connectionString: databaseUrl });
const sqsClient = new SQSClient({ region: awsRegion });
const athenaClient = new AthenaClient({ region: awsRegion });

app.use(cors({ origin: corsOrigin, credentials: true }));
app.use(express.json({ limit: "2mb" }));

const resourceMap = {
  "aws-accounts": {
    table: "aws_accounts",
    fields: ["account_id", "account_name", "note"]
  },
  "aws-regions": {
    table: "aws_regions",
    fields: ["region_code", "display_name", "region_group"]
  },
  "resource-types": {
    table: "resource_types",
    fields: ["code", "display_name", "aws_service", "event_source", "description"]
  },
  "event-types": {
    table: "event_types",
    fields: ["resource_type_code", "event_source", "event_name", "display_name", "severity", "description"]
  },
  "alert-rules": {
    table: "alert_rules",
    fields: [
      "rule_name",
      "is_default",
      "account_id",
      "region_code",
      "event_source",
      "event_name",
      "resource_type",
      "resource_pattern",
      "user_arn_pattern",
      "source_ip_pattern",
      "severity",
      "enabled",
      "cooldown_seconds",
      "notification_route_id",
      "description",
      "created_by",
      "updated_by"
    ]
  },
  "notification-channels": {
    table: "notification_channels",
    fields: ["channel_name", "channel_type", "bot_token", "chat_id", "enabled"]
  },
  "account-routes": {
    table: "account_notification_routes",
    fields: ["account_id", "project_name", "environment", "channel_id", "enabled"]
  },
  "alert-events": {
    table: "alert_events",
    fields: [
      "account_id",
      "region_code",
      "event_name",
      "severity",
      "event_time",
      "resource_id",
      "resource_name",
      "user_arn",
      "source_ip",
      "raw_event_json",
      "alert_status"
    ]
  }
};

function toLower(value) {
  return String(value || "").toLowerCase();
}

function wildcardToRegExp(pattern) {
  const escaped = String(pattern)
    .replace(/[|\\{}()[\]^$+?.]/g, "\\$&")
    .replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`, "i");
}

function matchPattern(value, pattern) {
  if (!pattern) return true;
  if (value === null || value === undefined) return false;
  const normalized = String(pattern).trim();
  if (!normalized) return true;

  return normalized
    .split(/\r?\n|,/)
    .map((item) => item.trim())
    .filter(Boolean)
    .some((item) => wildcardToRegExp(item).test(String(value)));
}

function firstNonEmpty(...values) {
  for (const value of values) {
    if (value !== null && value !== undefined && String(value).trim() !== "") {
      return value;
    }
  }
  return null;
}

function inferResourceType(detail, eventType) {
  if (eventType?.resource_type_code) return eventType.resource_type_code;
  const request = detail.requestParameters || {};
  const response = detail.responseElements || {};
  const eventName = detail.eventName || "";
  const networkInterface = response.networkInterface || {};
  const groupItems = request.groupSet?.items || [];
  const nestedPermission = request.CreateNetworkInterfacePermissionRequest || {};
  if (
    eventName === "CreateNetworkInterface" ||
    eventName === "CreateNetworkInterfacePermission" ||
    networkInterface.networkInterfaceId ||
    response.networkInterfaceId ||
    request.networkInterfaceId ||
    nestedPermission.NetworkInterfaceId
  ) return "network-interface";
  if (request.groupId || request.groupName || groupItems.length) return "security-group";
  if (eventName.includes("Address") || request.allocationId || request.publicIp || request.domain === "vpc") return "elastic-ip";
  if (request.instanceId) return "ec2-instance";
  if (request.bucketName) return "s3-bucket";
  if (request.roleName) return "iam-role";
  if (request.userName) return "iam-user";
  return null;
}

function matchesRule(rule, context) {
  const accountMatch = rule.account_id === context.accountId || rule.account_id === "*";
  if (!accountMatch) return false;
  if (rule.region_code && rule.region_code !== "*" && toLower(rule.region_code) !== toLower(context.regionCode)) return false;
  if (toLower(rule.event_source) !== toLower(context.eventSource)) return false;
  if (toLower(rule.event_name) !== toLower(context.eventName)) return false;
  if (rule.resource_type && context.resourceType && toLower(rule.resource_type) !== toLower(context.resourceType)) return false;
  if (!matchPattern(context.resourceId, rule.resource_pattern) && !matchPattern(context.resourceName, rule.resource_pattern)) return false;
  if (!matchPattern(context.userArn, rule.user_arn_pattern)) return false;
  if (!matchPattern(context.sourceIp, rule.source_ip_pattern)) return false;
  return true;
}

function ruleSpecificity(rule) {
  let score = 0;
  if (rule.resource_pattern) score += 4;
  if (rule.user_arn_pattern) score += 2;
  if (rule.source_ip_pattern) score += 1;
  if (rule.account_id && rule.account_id !== "*") score += 1;
  if (rule.region_code && rule.region_code !== "*") score += 1;
  return score;
}

function buildInsert(resource, payload) {
  const allowed = resource.fields.filter((field) => Object.prototype.hasOwnProperty.call(payload, field));
  const columns = allowed.join(", ");
  const placeholders = allowed.map((_, index) => `$${index + 1}`).join(", ");
  const values = allowed.map((field) => payload[field]);
  return { columns, placeholders, values, allowed };
}

function buildUpdate(resource, payload) {
  const allowed = resource.fields.filter((field) => Object.prototype.hasOwnProperty.call(payload, field));
  const setClause = allowed.map((field, index) => `${field} = $${index + 1}`).join(", ");
  const values = allowed.map((field) => payload[field]);
  return { setClause, values, allowed };
}

function sanitizeResourceRow(path, row) {
  const sanitized = { ...row };

  if (path === "account-routes") delete sanitized.environment;

  return sanitized;
}

async function getWorkerPodSummary() {
  const host = process.env.KUBERNETES_SERVICE_HOST;
  const port = process.env.KUBERNETES_SERVICE_PORT || "443";
  if (!host) return null;

  const tokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token";
  const namespacePath = "/var/run/secrets/kubernetes.io/serviceaccount/namespace";
  const caPath = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
  if (!fs.existsSync(tokenPath) || !fs.existsSync(namespacePath) || !fs.existsSync(caPath)) return null;

  const token = fs.readFileSync(tokenPath, "utf8").trim();
  const namespace = fs.readFileSync(namespacePath, "utf8").trim() || "default";
  const ca = fs.readFileSync(caPath, "utf8");
  if (!token) return null;

  const summary = new Map();
  for (const target of WORKER_POD_TARGETS) {
    const url = `https://${host}:${port}/api/v1/namespaces/${namespace}/pods?labelSelector=${encodeURIComponent(`app=${target.appLabel}`)}`;
    const payload = await getJSON(url, {
      headers: { Authorization: `Bearer ${token}` },
      ca
    });
    const items = Array.isArray(payload.items) ? payload.items : [];
    const desiredPods = items.length;
    const readyPods = items.filter((pod) => (pod.status?.conditions || []).some((c) => c.type === "Ready" && c.status === "True")).length;
    summary.set(target.appLabel, {
      desiredPods,
      readyPods,
      podNames: items.map((pod) => pod.metadata?.name).filter(Boolean)
    });
  }
  return summary;
}

function getJSON(url, { headers = {}, ca } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.request(url, {
      method: "GET",
      headers,
      ca
    }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => { body += chunk; });
      res.on("end", () => {
        if ((res.statusCode || 500) < 200 || (res.statusCode || 500) >= 300) {
          reject(new Error(`k8s api ${res.statusCode}: ${body}`));
          return;
        }
        try {
          resolve(JSON.parse(body || "{}"));
        } catch (error) {
          reject(error);
        }
      });
    });
    req.on("error", reject);
    req.end();
  });
}

async function ensureRuleConfigStateTable() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS rule_config_state (
      scope VARCHAR(80) PRIMARY KEY,
      version BIGINT NOT NULL DEFAULT 1,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query(`
    INSERT INTO rule_config_state (scope, version)
    VALUES ('alert_rules', 1)
    ON CONFLICT (scope) DO NOTHING
  `);
}

async function ensureAlertRulesMetadata() {
  await pool.query(`
    ALTER TABLE alert_rules
    ADD COLUMN IF NOT EXISTS is_default BOOLEAN NOT NULL DEFAULT FALSE
  `);
  await pool.query(`
    UPDATE alert_rules
    SET is_default = TRUE
    WHERE COALESCE(is_default, FALSE) = FALSE
      AND rule_name ILIKE '默认规则 - %'
  `);
  await pool.query(`
    ALTER TABLE alert_rules
    DROP COLUMN IF EXISTS rule_mode
  `);
}

async function ensureCloudtrailSqlTables() {
  await pool.query(`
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
    )
  `);

  await pool.query(`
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
    )
  `);

  await pool.query(`
    DELETE FROM cloudtrail_sql_templates
    WHERE template_type = 'system' AND template_code NOT IN ('audit_all_writes', 'audit_by_person', 'audit_humans_summary', 'iam_identity_changes', 'sg_changes', 'network_changes', 'console_logins', 'resource_trace', 'access_denied')
  `);

  await pool.query(`
    INSERT INTO cloudtrail_sql_templates (
      template_code, name, description, category, template_type, sql_text, created_by, updated_by
    )
    VALUES
    ('audit_all_writes', '全部写操作', '选定账号、区域、日期内的所有写操作，按时间倒序。', 'cloudtrail', 'system', $$SELECT
  eventtime AS "时间",
  region AS "区域",
  eventsource AS "服务",
  eventname AS "动作",
  useridentity.type AS "身份类型",
  useridentity.arn AS "操作人",
  sourceipaddress AS "来源IP",
  errorcode AS "错误",
  requestparameters AS "请求参数"
FROM soc_logs.cloudtrail_logs
WHERE account = '{{account}}'
  AND {{regions}}
  AND {{dates}}
ORDER BY eventtime DESC
LIMIT 200$$, 'system', 'system'),
    ('audit_by_person', '某人做了什么', '按关键字匹配操作人 ARN（邮箱、用户名、角色名都行），在「关键字」里填写。', 'cloudtrail', 'system', $$SELECT
  eventtime AS "时间",
  region AS "区域",
  eventsource AS "服务",
  eventname AS "动作",
  useridentity.arn AS "操作人",
  sourceipaddress AS "来源IP",
  errorcode AS "错误",
  requestparameters AS "请求参数"
FROM soc_logs.cloudtrail_logs
WHERE account = '{{account}}'
  AND {{regions}}
  AND {{dates}}
  AND useridentity.arn LIKE '%{{keyword}}%'
ORDER BY eventtime DESC
LIMIT 200$$, 'system', 'system'),
    ('audit_humans_summary', '人为操作汇总（按人统计）', '只看员工（会话名是邮箱 / AWSReservedSSO）、Root、IAM 用户，按人和动作统计次数。', 'cloudtrail', 'system', $$SELECT
  useridentity.type AS "身份类型",
  coalesce(useridentity.username, regexp_extract(useridentity.arn, '[^/]+$')) AS "操作人",
  eventsource AS "服务",
  eventname AS "动作",
  count(*) AS "次数",
  max(eventtime) AS "最近一次"
FROM soc_logs.cloudtrail_logs
WHERE account = '{{account}}'
  AND {{regions}}
  AND {{dates}}
  AND (
    useridentity.type IN ('Root', 'IAMUser')
    OR useridentity.arn LIKE '%AWSReservedSSO_%'
    OR regexp_like(useridentity.arn, '/[^/@]+@[^/]+$')
  )
GROUP BY 1, 2, 3, 4
ORDER BY 5 DESC
LIMIT 500$$, 'system', 'system'),
    ('iam_identity_changes', 'IAM 用户 / AccessKey / 策略变更', 'IAM 是全局服务，事件在 us-east-1，区域请选 us-east-1。', 'cloudtrail', 'system', $$SELECT
  eventtime AS "时间",
  eventname AS "动作",
  useridentity.arn AS "操作人",
  sourceipaddress AS "来源IP",
  errorcode AS "错误",
  requestparameters AS "请求参数"
FROM soc_logs.cloudtrail_logs
WHERE account = '{{account}}'
  AND {{regions}}
  AND {{dates}}
  AND eventsource = 'iam.amazonaws.com'
ORDER BY eventtime DESC
LIMIT 200$$, 'system', 'system'),
    ('sg_changes', '安全组变更（标出 0.0.0.0/0）', '安全组规则的新增、修改、删除，并标出对全网开放的规则。', 'cloudtrail', 'system', $$SELECT
  eventtime AS "时间",
  region AS "区域",
  eventname AS "动作",
  json_extract_scalar(requestparameters, '$.groupId') AS "安全组",
  strpos(requestparameters, '0.0.0.0/0') > 0 OR strpos(requestparameters, '::/0') > 0 AS "对全网开放",
  useridentity.arn AS "操作人",
  sourceipaddress AS "来源IP",
  requestparameters AS "请求参数"
FROM soc_logs.cloudtrail_logs
WHERE account = '{{account}}'
  AND {{regions}}
  AND {{dates}}
  AND eventsource = 'ec2.amazonaws.com'
  AND eventname IN ('AuthorizeSecurityGroupIngress', 'AuthorizeSecurityGroupEgress', 'RevokeSecurityGroupIngress',
                    'RevokeSecurityGroupEgress', 'ModifySecurityGroupRules', 'CreateSecurityGroup', 'DeleteSecurityGroup')
ORDER BY eventtime DESC
LIMIT 200$$, 'system', 'system'),
    ('network_changes', '路由 / 网关 / Peering 变更', '路由表、IGW、NAT、VPC Peering、TGW、VPN 相关变更。', 'cloudtrail', 'system', $$SELECT
  eventtime AS "时间",
  region AS "区域",
  eventname AS "动作",
  useridentity.arn AS "操作人",
  sourceipaddress AS "来源IP",
  requestparameters AS "请求参数"
FROM soc_logs.cloudtrail_logs
WHERE account = '{{account}}'
  AND {{regions}}
  AND {{dates}}
  AND eventsource = 'ec2.amazonaws.com'
  AND (
    eventname LIKE '%Route%'
    OR eventname LIKE '%InternetGateway%'
    OR eventname LIKE '%NatGateway%'
    OR eventname LIKE '%VpcPeering%'
    OR eventname LIKE '%TransitGateway%'
    OR eventname LIKE '%Vpn%'
  )
ORDER BY eventtime DESC
LIMIT 200$$, 'system', 'system'),
    ('console_logins', '控制台登录', '登录结果、是否用了 MFA。IAM 用户 / Root 登录事件通常在 us-east-1。', 'cloudtrail', 'system', $$SELECT
  eventtime AS "时间",
  region AS "区域",
  useridentity.type AS "身份类型",
  useridentity.arn AS "操作人",
  sourceipaddress AS "来源IP",
  json_extract_scalar(responseelements, '$.ConsoleLogin') AS "结果",
  json_extract_scalar(additionaleventdata, '$.MFAUsed') AS "MFA",
  useragent AS "客户端"
FROM soc_logs.cloudtrail_logs
WHERE account = '{{account}}'
  AND {{regions}}
  AND {{dates}}
  AND eventname = 'ConsoleLogin'
ORDER BY eventtime DESC
LIMIT 200$$, 'system', 'system'),
    ('resource_trace', '资源 ID 追溯', '在「关键字」里填资源 ID（实例 i-xxx、安全组 sg-xxx、桶名等），找出所有涉及它的操作。', 'cloudtrail', 'system', $$SELECT
  eventtime AS "时间",
  region AS "区域",
  eventsource AS "服务",
  eventname AS "动作",
  useridentity.arn AS "操作人",
  sourceipaddress AS "来源IP",
  requestparameters AS "请求参数",
  responseelements AS "响应"
FROM soc_logs.cloudtrail_logs
WHERE account = '{{account}}'
  AND {{regions}}
  AND {{dates}}
  AND (strpos(requestparameters, '{{keyword}}') > 0 OR strpos(responseelements, '{{keyword}}') > 0)
ORDER BY eventtime DESC
LIMIT 200$$, 'system', 'system'),
    ('access_denied', '权限拒绝统计（疑似试探）', '按身份统计 AccessDenied 次数，次数高且动作分散的要重点看。', 'cloudtrail', 'system', $$SELECT
  useridentity.arn AS "操作人",
  sourceipaddress AS "来源IP",
  count(*) AS "拒绝次数",
  count(DISTINCT eventname) AS "不同动作数",
  array_join(slice(array_agg(DISTINCT eventname), 1, 10), ', ') AS "动作示例",
  max(eventtime) AS "最近一次"
FROM soc_logs.cloudtrail_logs
WHERE account = '{{account}}'
  AND {{regions}}
  AND {{dates}}
  AND errorcode IN ('AccessDenied', 'AccessDeniedException', 'Client.UnauthorizedOperation', 'UnauthorizedOperation')
GROUP BY 1, 2
ORDER BY 3 DESC
LIMIT 200$$, 'system', 'system')
    ON CONFLICT (template_code) DO UPDATE SET
      name = EXCLUDED.name,
      description = EXCLUDED.description,
      sql_text = EXCLUDED.sql_text,
      is_active = TRUE,
      is_deleted = FALSE,
      updated_at = NOW()
    WHERE cloudtrail_sql_templates.template_type = 'system'
  `);
}

async function ensureAppSettingsTable() {
  await pool.query(`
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
    )
  `);

  const seeds = [
    {
      key: 'cloudtrail.historyRetentionLimit',
      value: '10',
      valueType: 'number',
      category: 'general',
      label: '最近查询历史保留次数',
      description: '查询中心最近执行历史最多保留多少条记录。',
      isPublic: false
    },
    {
      key: 'athena.database',
      value: athenaDatabase || 'soc_logs',
      valueType: 'string',
      category: 'general',
      label: 'Athena 数据库',
      description: '查询中心默认使用的 Athena Database。',
      isPublic: false
    },
    {
      key: 'athena.workgroup',
      value: athenaWorkGroup || '',
      valueType: 'string',
      category: 'general',
      label: 'Athena Workgroup',
      description: '可选，留空则使用默认 workgroup。',
      isPublic: false
    },
    {
      key: 'athena.outputLocation',
      value: athenaOutputLocation || 's3://your-cloudtrail-bucket/socresults/',
      valueType: 'string',
      category: 'general',
      label: 'Athena 结果输出路径',
      description: '例如 s3://bucket/prefix/，Athena 查询结果会输出到这里。',
      isPublic: false
    },
    {
      key: 'auth.keycloak.enabled',
      value: 'false',
      valueType: 'boolean',
      category: 'auth',
      label: '启用 Keycloak',
      description: '控制 Web 登录是否使用 Keycloak SSO。',
      isPublic: true
    },
    {
      key: 'auth.keycloak.url',
      value: '',
      valueType: 'string',
      category: 'auth',
      label: 'Keycloak 地址',
      description: '例如 https://keycloak.example.com',
      isPublic: true
    },
    {
      key: 'auth.keycloak.realm',
      value: '',
      valueType: 'string',
      category: 'auth',
      label: 'Keycloak Realm',
      description: '例如 master / soc',
      isPublic: true
    },
    {
      key: 'auth.keycloak.clientId',
      value: '',
      valueType: 'string',
      category: 'auth',
      label: 'Keycloak Client ID',
      description: '前端登录使用的客户端 ID。',
      isPublic: true
    },
    {
      key: 'ingest.enabled',
      value: 'true',
      valueType: 'boolean',
      category: 'ingest',
      label: '采集开关',
      description: '',
      isPublic: false
    },
    {
      key: 'ingest.queueUrl',
      value: s3ObjectCreatedQueueUrl,
      valueType: 'string',
      category: 'ingest',
      label: 'SQS 队列地址',
      description: 'S3 ObjectCreated 事件通知投递到的 SQS 队列 URL。',
      isPublic: false
    },
    {
      key: 'ingest.maxMessages',
      value: String(process.env.S3_EVENT_SQS_MAX_MESSAGES || '10'),
      valueType: 'number',
      category: 'ingest',
      label: 'SQS 单次拉取条数',
      description: '每次从 SQS 最多读取多少条消息。',
      isPublic: false
    },
    {
      key: 'ingest.waitSeconds',
      value: String(process.env.S3_EVENT_SQS_WAIT_SECONDS || '20'),
      valueType: 'number',
      category: 'ingest',
      label: 'SQS Long Poll 秒数',
      description: 'SQS long polling 等待时长，单位秒。',
      isPublic: false
    },
    {
      key: 'ingest.visibilityTimeout',
      value: String(process.env.S3_EVENT_SQS_VISIBILITY_TIMEOUT || '300'),
      valueType: 'number',
      category: 'ingest',
      label: 'SQS 可见性超时',
      description: '消息处理中的隐藏时间，单位秒。',
      isPublic: false
    },
    {
      key: 'ingest.targets',
      value: '[]',
      valueType: 'json',
      category: 'ingest',
      label: '采集目标 AWS 账号 / 区域',
      description: '不选表示处理全部账号和区域。',
      isPublic: false
    },
    {
      key: 'ai.cloudflare.enabled',
      value: 'false',
      valueType: 'boolean',
      category: 'ai',
      label: '启用 AI 摘要',
      description: '开启后，实时告警会附带一段 AI 摘要。是否告警始终由内置规则决定。',
      isPublic: false
    },
    {
      key: 'ai.cloudflare.accountId',
      value: '',
      valueType: 'string',
      category: 'ai',
      label: 'Cloudflare Account ID',
      description: '',
      isPublic: false
    },
    {
      key: 'ai.cloudflare.gatewayId',
      value: '',
      valueType: 'string',
      category: 'ai',
      label: 'AI Gateway ID',
      description: '留空则直接调用 Workers AI；填写则经该 AI Gateway 转发（需先在 Cloudflare 创建）。',
      isPublic: false
    },
    {
      key: 'ai.cloudflare.apiToken',
      value: '',
      valueType: 'string',
      category: 'ai',
      label: 'Cloudflare API Token',
      description: '需要 Workers AI 读取/运行权限。',
      isPublic: false
    },
    {
      key: 'ai.cloudflare.model',
      value: '@cf/qwen/qwen3.8-27b',
      valueType: 'string',
      category: 'ai',
      label: '模型',
      description: 'Workers AI 模型名，例如 @cf/qwen/qwen3.8-27b（也兼容 workers-ai/ 前缀写法）。注意 Cloudflare 会下线旧模型。',
      isPublic: false
    },
    {
      key: 'ai.cloudflare.timeoutMs',
      value: '15000',
      valueType: 'number',
      category: 'ai',
      label: '超时（毫秒）',
      description: '',
      isPublic: false
    },
    {
      key: 'ai.cloudflare.systemPrompt',
      value: '你是云安全审计助手。根据给出的 AWS 高风险操作告警，用不超过 3 句中文概括：谁做了什么、最需要先核实哪一条、为什么。不要编造告警里没有的信息。',
      valueType: 'string',
      category: 'ai',
      label: '摘要提示词',
      description: '作为 system prompt 发给模型。',
      isPublic: false
    },
    {
      key: 'soc.trustedCidrs',
      value: '',
      valueType: 'string',
      category: 'detection',
      label: '可信出口 IP',
      description: '公司出口、各 NAT EIP 等，逗号或换行分隔，例如 203.0.113.10/32。为空时不启用「非可信 IP」类信号。',
      isPublic: false
    },
    {
      key: 'soc.automationPatterns',
      value: '',
      valueType: 'string',
      category: 'detection',
      label: '自动化角色白名单',
      description: '角色/用户 ARN 通配，逗号或换行分隔，例如 *:role/terraform-*。EKS、Karpenter、LB Controller 等已内置。',
      isPublic: false
    },
    {
      key: 'soc.humanRolePatterns',
      value: '',
      valueType: 'string',
      category: 'detection',
      label: '员工角色名单',
      description: '会话名是邮箱的角色（如 Keycloak SAML 登录的 AdminSAML/alice@example.com）已自动识别为员工；会话名不是邮箱的员工角色在这里补充，ARN 通配，逗号或换行分隔。',
      isPublic: false
    },
    {
      key: 'soc.baseline.learningDays',
      value: '3',
      valueType: 'number',
      category: 'detection',
      label: '基线学习期（天）',
      description: '自动学习每个 IAM 用户的常用 IP、每个账号的常用区域。学习期内只记录不告警，之后出现新 IP / 新区域就告警。',
      isPublic: false
    },
    {
      key: 'soc.accessDenied.threshold',
      value: '15',
      valueType: 'number',
      category: 'detection',
      label: 'AccessDenied 爆发阈值',
      description: '同一身份在统计窗口内的 AccessDenied 次数达到该值时告警，0 表示关闭。',
      isPublic: false
    },
    {
      key: 'soc.accessDenied.windowMinutes',
      value: '10',
      valueType: 'number',
      category: 'detection',
      label: 'AccessDenied 统计窗口（分钟）',
      description: '',
      isPublic: false
    },
    {
      key: 'soc.notify.maxEventAgeHours',
      value: '6',
      valueType: 'number',
      category: 'detection',
      label: '实时推送的最大事件延迟（小时）',
      description: '早于该时长的事件只进汇总，不实时推送，避免回放积压时刷屏。',
      isPublic: false
    },
    {
      key: 'soc.notify.digestMinutes',
      value: '60',
      valueType: 'number',
      category: 'detection',
      label: '汇总发送间隔（分钟）',
      description: 'medium / low 等级的告警按该间隔合并发送。',
      isPublic: false
    }
  ];

  const obsoleteKeys = [
    'ingest.sourceMode',
    'ingest.sqs.queueUrl',
    'ingest.sqs.maxMessages',
    'ingest.sqs.waitSeconds',
    'ingest.sqs.visibilityTimeout',
    'ingest.s3.pollIntervalMinutes',
    'ingest.s3.targets',
    'ingest.s3.bucket',
    'ingest.s3.bucketUri',
    'ingest.s3.prefix',
    'ingest.s3.region',
    'ingest.s3.accountIds',
    'ingest.iam.captureAll',
    'ingest.sts.events',
    'ingest.ec2.instanceEvents',
    'ingest.ec2.securityGroupEvents',
    'ingest.eventRules',
    'ai.cloudflare.filterEnabled',
    'ai.cloudflare.filterPrompt'
  ];

  await pool.query(`DELETE FROM app_settings WHERE setting_key = ANY($1::text[])`, [obsoleteKeys]);

  for (const seed of seeds) {
    await pool.query(
      `INSERT INTO app_settings (setting_key, setting_value, value_type, category, label, description, is_public)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (setting_key) DO UPDATE SET
         value_type = EXCLUDED.value_type,
         category = EXCLUDED.category,
         label = EXCLUDED.label,
         description = EXCLUDED.description,
         is_public = EXCLUDED.is_public`,
      [seed.key, seed.value, seed.valueType, seed.category, seed.label, seed.description, seed.isPublic]
    );
  }
}

async function getAthenaRuntimeConfig() {
  const [database, workgroup, outputLocation] = await Promise.all([
    getAppSettingValue('athena.database', athenaDatabase || null),
    getAppSettingValue('athena.workgroup', athenaWorkGroup || null),
    getAppSettingValue('athena.outputLocation', athenaOutputLocation || null)
  ]);

  return {
    database: database || null,
    workgroup: workgroup || null,
    outputLocation: outputLocation || null
  };
}

async function getSqsRuntimeConfig() {
  const queueUrl = await getAppSettingValue('ingest.queueUrl', s3ObjectCreatedQueueUrl);
  return {
    queueUrl: queueUrl || s3ObjectCreatedQueueUrl
  };
}

function parseSettingValue(row) {
  const raw = row.setting_value;
  if (row.value_type === 'boolean') return String(raw).toLowerCase() === 'true';
  if (row.value_type === 'number') {
    const parsed = Number(raw);
    return Number.isFinite(parsed) ? parsed : null;
  }
  if (row.value_type === 'json') {
    try {
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }
  return raw ?? '';
}

async function getAppSettingsRows({ isPublic } = {}) {
  const clauses = [];
  const values = [];
  if (typeof isPublic === 'boolean') {
    values.push(isPublic);
    clauses.push(`is_public = $${values.length}`);
  }
  const whereSql = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const result = await pool.query(
    `SELECT *
     FROM app_settings
     ${whereSql}
     ORDER BY category, id`,
    values
  );
  return result.rows.map((row) => ({ ...row, parsed_value: parseSettingValue(row) }));
}

async function getAppSettingValue(key, fallback = null) {
  const result = await pool.query(
    `SELECT * FROM app_settings WHERE setting_key = $1`,
    [key]
  );
  if (!result.rows.length) return fallback;
  const parsed = parseSettingValue(result.rows[0]);
  return parsed ?? fallback;
}

async function enforceCloudtrailHistoryRetention() {
  const configured = await getAppSettingValue('cloudtrail.historyRetentionLimit', 10);
  const limit = Math.max(1, Math.min(Number(configured) || 10, 200));

  await pool.query(
    `DELETE FROM cloudtrail_sql_query_history
     WHERE id NOT IN (
       SELECT id
       FROM cloudtrail_sql_query_history
       ORDER BY submitted_at DESC, id DESC
       LIMIT $1
     )`,
    [limit]
  );
}

async function syncCloudtrailSqlQueryStatus(queryId) {
  const localResult = await pool.query(
    `SELECT *
     FROM cloudtrail_sql_query_history
     WHERE query_id = $1`,
    [queryId]
  );

  if (!localResult.rows.length) {
    const error = new Error("Query not found");
    error.statusCode = 404;
    throw error;
  }

  const local = localResult.rows[0];
  if (!local.athena_execution_id) return local;

  const execution = await athenaClient.send(new GetQueryExecutionCommand({
    QueryExecutionId: local.athena_execution_id
  }));

  const status = execution.QueryExecution?.Status || {};
  const statistics = execution.QueryExecution?.Statistics || {};
  const state = mapAthenaStateToLocal(status.State);
  const reason = status.StateChangeReason || null;
  const startedAt = status.SubmissionDateTime || local.started_at || null;
  const finishedAt = status.CompletionDateTime || local.finished_at || null;

  const updateResult = await pool.query(
    `UPDATE cloudtrail_sql_query_history
     SET status = $2,
         error_message = $3,
         started_at = COALESCE($4, started_at),
         finished_at = COALESCE($5, finished_at),
         execution_statistics_json = COALESCE($6::jsonb, execution_statistics_json),
         updated_at = NOW()
     WHERE query_id = $1
     RETURNING *`,
    [
      queryId,
      state,
      reason,
      startedAt,
      finishedAt,
      Object.keys(statistics).length ? JSON.stringify(statistics) : null
    ]
  );

  return updateResult.rows[0];
}

async function bumpRuleConfigVersion(client = pool) {
  await client.query(`
    INSERT INTO rule_config_state (scope, version, updated_at)
    VALUES ('alert_rules', 2, NOW())
    ON CONFLICT (scope) DO UPDATE
    SET version = rule_config_state.version + 1,
        updated_at = NOW()
  `);
}

function buildRuleSnapshot(rule) {
  return {
    id: rule.id,
    rule_name: rule.rule_name,
    is_default: rule.is_default,
    account_id: rule.account_id,
    region_code: rule.region_code,
    event_source: rule.event_source,
    event_name: rule.event_name,
    resource_type: rule.resource_type,
    resource_pattern: rule.resource_pattern,
    user_arn_pattern: rule.user_arn_pattern,
    source_ip_pattern: rule.source_ip_pattern,
    severity: rule.severity,
    cooldown_seconds: rule.cooldown_seconds,
    notification_route_id: rule.notification_route_id,
    description: rule.description,
    enabled: rule.enabled
  };
}

async function validateAlertRuleNotificationRoute(client, payload = {}, { existingRule = null } = {}) {
  const invalid = (message) => {
    const error = new Error(message);
    error.statusCode = 400;
    return error;
  };
  const hasRouteField = Object.prototype.hasOwnProperty.call(payload || {}, "notification_route_id");
  const nextRouteId = hasRouteField ? payload.notification_route_id : existingRule?.notification_route_id;
  const nextEnabled = Object.prototype.hasOwnProperty.call(payload || {}, "enabled")
    ? payload.enabled
    : (existingRule?.enabled ?? true);

  if (nextRouteId === null || nextRouteId === undefined || nextRouteId === "") {
    throw invalid("通知渠道为必填项，请先关联通知渠道。");
  }

  const routeResult = await client.query(
    `SELECT anr.id, anr.enabled AS route_enabled, nc.id AS channel_id, nc.enabled AS channel_enabled
     FROM account_notification_routes anr
     JOIN notification_channels nc ON nc.id = anr.channel_id
     WHERE anr.id = $1
     LIMIT 1`,
    [nextRouteId]
  );

  if (!routeResult.rows.length) {
    throw invalid("关联的通知渠道不存在，请重新选择。");
  }

  const route = routeResult.rows[0];
  if (nextEnabled && (!route.route_enabled || !route.channel_enabled)) {
    throw invalid("关联的通知渠道未启用，不能启用该规则。");
  }
}

function buildAlertEventsWhere(query = {}) {
  const clauses = [];
  const values = [];

  const addIlike = (column, value) => {
    if (!value || !String(value).trim()) return;
    values.push(`%${String(value).trim()}%`);
    clauses.push(`${column} ILIKE $${values.length}`);
  };

  addIlike("ae.event_id", query.eventId);
  addIlike("ae.event_name", query.eventName);
  addIlike("ae.resource_id", query.resourceId);
  addIlike("ae.user_arn", query.actorArn);
  addIlike("ae.source_ip", query.sourceIp);
  addIlike("COALESCE(ae.matched_rule_name_snapshot, ar.rule_name)", query.ruleName);

  if (query.actor && String(query.actor).trim()) {
    values.push(`%${String(query.actor).trim()}%`);
    clauses.push(`(ae.actor_principal ILIKE $${values.length} OR ae.user_arn ILIKE $${values.length})`);
  }
  if (query.severity) {
    const list = String(query.severity).split(",").map((v) => v.trim()).filter(Boolean);
    if (list.length) {
      values.push(list);
      clauses.push(`ae.severity = ANY($${values.length}::text[])`);
    }
  }
  if (query.actorClass && String(query.actorClass).trim()) {
    values.push(String(query.actorClass).trim());
    clauses.push(`ae.actor_class = $${values.length}`);
  }
  if (query.detectionKey && String(query.detectionKey).trim()) {
    values.push(String(query.detectionKey).trim());
    clauses.push(`$${values.length} = ANY(ae.detection_keys)`);
  }
  if (query.hideSelftest !== "false") {
    clauses.push(`NOT (COALESCE(ae.detection_keys, ARRAY[]::text[]) @> ARRAY['selftest'])`);
  }
  if (query.start) {
    values.push(new Date(query.start));
    clauses.push(`ae.event_time >= $${values.length}`);
  }
  if (query.end) {
    values.push(new Date(query.end));
    clauses.push(`ae.event_time < $${values.length}`);
  }

  if (query.awsAccountId && String(query.awsAccountId).trim()) {
    values.push(String(query.awsAccountId).trim());
    clauses.push(`ae.account_id = $${values.length}`);
  }

  if (query.awsRegion && String(query.awsRegion).trim()) {
    values.push(String(query.awsRegion).trim());
    clauses.push(`ae.region_code = $${values.length}`);
  }

  if (query.alertStatus && String(query.alertStatus).trim()) {
    values.push(String(query.alertStatus).trim());
    clauses.push(`ae.alert_status = $${values.length}`);
  }

  return {
    whereSql: clauses.length ? `WHERE ${clauses.join(" AND ")}` : "",
    values
  };
}

function buildAlertRulesWhere(query = {}) {
  const clauses = [];
  const values = [];

  const addIlike = (column, value) => {
    if (!value || !String(value).trim()) return;
    values.push(`%${String(value).trim()}%`);
    clauses.push(`${column} ILIKE $${values.length}`);
  };

  addIlike("ar.rule_name", query.ruleName);
  addIlike("ar.event_name", query.eventName);
  addIlike("ar.event_source", query.eventSource);
  addIlike("ar.resource_type", query.resourceType);
  addIlike("ar.resource_pattern", query.resourcePattern);
  addIlike("nc.channel_name", query.notificationChannel);

  if (query.accountId && String(query.accountId).trim()) {
    values.push(String(query.accountId).trim());
    clauses.push(`ar.account_id = $${values.length}`);
  }

  if (query.regionCode && String(query.regionCode).trim()) {
    values.push(String(query.regionCode).trim());
    clauses.push(`ar.region_code = $${values.length}`);
  }

  if (query.severity && String(query.severity).trim()) {
    values.push(String(query.severity).trim());
    clauses.push(`ar.severity = $${values.length}`);
  }

  if (query.enabled !== undefined && query.enabled !== null && String(query.enabled).trim() !== "") {
    values.push(String(query.enabled).trim() === "true");
    clauses.push(`ar.enabled = $${values.length}`);
  }

  if (query.isDefault !== undefined && query.isDefault !== null && String(query.isDefault).trim() !== "") {
    values.push(String(query.isDefault).trim() === "true");
    clauses.push(`ar.is_default = $${values.length}`);
  }

  return {
    whereSql: clauses.length ? `WHERE ${clauses.join(" AND ")}` : "",
    values
  };
}

function buildSqlTemplatesWhere(query = {}) {
  const clauses = ["is_deleted = FALSE"];
  const values = [];

  const addIlike = (column, value) => {
    if (!value || !String(value).trim()) return;
    values.push(`%${String(value).trim()}%`);
    clauses.push(`${column} ILIKE $${values.length}`);
  };

  addIlike("name", query.keyword);
  addIlike("category", query.categoryKeyword);

  if (query.templateType && String(query.templateType).trim()) {
    values.push(String(query.templateType).trim());
    clauses.push(`template_type = $${values.length}`);
  }

  if (query.category && String(query.category).trim()) {
    values.push(String(query.category).trim());
    clauses.push(`category = $${values.length}`);
  }

  if (query.isActive !== undefined && query.isActive !== null && String(query.isActive).trim() !== "") {
    values.push(String(query.isActive).trim() === "true");
    clauses.push(`is_active = $${values.length}`);
  }

  return {
    whereSql: `WHERE ${clauses.join(" AND ")}`,
    values
  };
}

const SQL_PARAM_PATTERN = /\{\{\s*(account|regions|dates|keyword)\s*\}\}/g;

function formatDateParts(date) {
  return {
    year: String(date.getUTCFullYear()),
    month: String(date.getUTCMonth() + 1).padStart(2, "0"),
    day: String(date.getUTCDate()).padStart(2, "0")
  };
}

function buildDatesCondition(startDate, endDate) {
  const parse = (value) => {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(value || ""))) return null;
    const d = new Date(`${value}T00:00:00Z`);
    return Number.isNaN(d.getTime()) ? null : d;
  };
  const today = new Date().toISOString().slice(0, 10);
  const start = parse(startDate) || parse(today);
  const end = parse(endDate) || start;
  if (end < start) throw Object.assign(new Error("结束日期不能早于开始日期"), { statusCode: 400 });
  const days = Math.round((end - start) / 86400000) + 1;
  if (days > 31) throw Object.assign(new Error("日期范围最多 31 天"), { statusCode: 400 });
  const byMonth = new Map();
  for (let i = 0; i < days; i += 1) {
    const { year, month, day } = formatDateParts(new Date(start.getTime() + i * 86400000));
    const key = `${year}-${month}`;
    if (!byMonth.has(key)) byMonth.set(key, { year, month, days: [] });
    byMonth.get(key).days.push(day);
  }
  const parts = [...byMonth.values()].map(
    (m) => `(year = '${m.year}' AND month = '${m.month}' AND day IN (${m.days.map((d) => `'${d}'`).join(", ")}))`
  );
  return `(${parts.join(" OR ")})`;
}

async function renderSqlParams(sqlText, params = {}) {
  const used = new Set([...String(sqlText).matchAll(SQL_PARAM_PATTERN)].map((m) => m[1]));
  if (!used.size) return sqlText;
  const values = {};
  if (used.has("account")) {
    const account = String(params.account || "").trim();
    if (!/^\d{12}$/.test(account)) throw Object.assign(new Error("请选择要查询的 AWS 账号"), { statusCode: 400 });
    values.account = account;
  }
  if (used.has("regions")) {
    let regions = Array.isArray(params.regions) ? params.regions.map((r) => String(r).trim()).filter(Boolean) : [];
    if (regions.some((r) => !/^[a-z]{2}(-[a-z]+)+-\d$/.test(r))) throw Object.assign(new Error("区域格式不正确"), { statusCode: 400 });
    if (!regions.length) {
      const { rows } = await pool.query("SELECT region_code FROM aws_regions ORDER BY region_code");
      regions = rows.map((r) => r.region_code);
    }
    values.regions = `region IN (${regions.map((r) => `'${r}'`).join(", ")})`;
  }
  if (used.has("dates")) {
    values.dates = buildDatesCondition(params.startDate, params.endDate);
  }
  if (used.has("keyword")) {
    const keyword = String(params.keyword || "").trim();
    if (!keyword) throw Object.assign(new Error("这个模板需要填写关键字"), { statusCode: 400 });
    if (keyword.length > 200) throw Object.assign(new Error("关键字过长"), { statusCode: 400 });
    values.keyword = keyword.replace(/'/g, "''");
  }
  return String(sqlText).replace(SQL_PARAM_PATTERN, (_m, name) => values[name]);
}

function normalizeAthenaSql(sqlText) {
  const text = String(sqlText || "").trim();
  if (!text) {
    const error = new Error("SQL 不能为空");
    error.statusCode = 400;
    throw error;
  }

  const withoutTrailingSemicolon = text.replace(/;+\s*$/, "");
  if (withoutTrailingSemicolon.includes(";")) {
    const error = new Error("只允许执行单条 SQL");
    error.statusCode = 400;
    throw error;
  }

  if (!/^\s*(select|with)\b/i.test(withoutTrailingSemicolon)) {
    const error = new Error("当前仅支持 SELECT / WITH 查询");
    error.statusCode = 400;
    throw error;
  }

  return withoutTrailingSemicolon;
}

async function buildAthenaStartParams(queryString) {
  const athenaConfig = await getAthenaRuntimeConfig();
  const params = { QueryString: queryString };

  if (athenaConfig.database) {
    params.QueryExecutionContext = { Database: athenaConfig.database };
  }
  if (athenaConfig.workgroup) {
    params.WorkGroup = athenaConfig.workgroup;
  }
  if (athenaConfig.outputLocation) {
    params.ResultConfiguration = { OutputLocation: athenaConfig.outputLocation };
  }

  return params;
}

function mapAthenaStateToLocal(state) {
  if (!state) return "QUEUED";
  if (["QUEUED", "RUNNING", "SUCCEEDED", "FAILED", "CANCELLED"].includes(state)) return state;
  return "QUEUED";
}

function parseAthenaRows(result, skipHeaderRow) {
  const columns = result.ResultSet?.ResultSetMetadata?.ColumnInfo?.map((column) => column.Name) || [];
  const rows = result.ResultSet?.Rows || [];
  const dataRows = skipHeaderRow ? rows.slice(1) : rows;
  const items = dataRows.map((row) => {
    const values = row.Data || [];
    return columns.reduce((acc, column, index) => {
      acc[column] = values[index]?.VarCharValue ?? null;
      return acc;
    }, {});
  });

  return { columns, items };
}

app.get("/health", async (_req, res) => {
  const athenaConfig = await getAthenaRuntimeConfig();
  const now = await pool.query("SELECT NOW() AS now");
  res.json({
    ok: true,
    dbTime: now.rows[0].now,
    athena: {
      region: awsRegion,
      database: athenaConfig.database,
      workgroup: athenaConfig.workgroup,
      outputLocationConfigured: !!athenaConfig.outputLocation
    }
  });
});

app.get('/settings', async (_req, res) => {
  const rows = await getAppSettingsRows();
  res.json({ data: rows });
});

app.get('/settings/public', async (_req, res) => {
  const rows = await getAppSettingsRows({ isPublic: true });
  res.json({
    data: rows.reduce((acc, row) => {
      acc[row.setting_key] = row.parsed_value;
      return acc;
    }, {})
  });
});

app.put('/settings', async (req, res) => {
  const items = Array.isArray(req.body?.items)
    ? req.body.items
    : Object.entries(req.body || {}).map(([setting_key, setting_value]) => ({ setting_key, setting_value }));

  if (!items.length) {
    return res.status(400).json({ message: 'No settings provided' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    for (const item of items) {
      if (!item?.setting_key) continue;
      const existing = await client.query(
        `SELECT value_type FROM app_settings WHERE setting_key = $1`,
        [item.setting_key]
      );
      if (!existing.rows.length) continue;
      const valueType = existing.rows[0].value_type;
      let settingValue = item.setting_value;
      if (valueType === 'boolean') settingValue = String(Boolean(settingValue));
      else if (valueType === 'number') settingValue = String(Number(settingValue));
      else if (valueType === 'json') settingValue = JSON.stringify(settingValue ?? null);
      else settingValue = settingValue == null ? '' : String(settingValue);

      await client.query(
        `UPDATE app_settings
         SET setting_value = $2, updated_at = NOW()
         WHERE setting_key = $1`,
        [item.setting_key, settingValue]
      );
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }

  if (items.some((item) => item?.setting_key === 'cloudtrail.historyRetentionLimit')) {
    await enforceCloudtrailHistoryRetention();
  }

  const rows = await getAppSettingsRows();
  res.json({ data: rows });
});

app.get("/cloudtrail-sql-templates", async (req, res) => {
  const current = Number(req.query.current || 1);
  const pageSize = Number(req.query.pageSize || 20);
  const offset = (current - 1) * pageSize;
  const filter = buildSqlTemplatesWhere(req.query || {});

  const countResult = await pool.query(
    `SELECT COUNT(*)::int AS count FROM cloudtrail_sql_templates ${filter.whereSql}`,
    filter.values
  );
  const dataResult = await pool.query(
    `SELECT *
     FROM cloudtrail_sql_templates
     ${filter.whereSql}
     ORDER BY template_type = 'system' DESC, updated_at DESC, id DESC
     LIMIT $${filter.values.length + 1} OFFSET $${filter.values.length + 2}`,
    [...filter.values, pageSize, offset]
  );

  res.json({ data: dataResult.rows, total: countResult.rows[0].count });
});

app.get("/cloudtrail-sql-templates/:id", async (req, res) => {
  const result = await pool.query(
    `SELECT *
     FROM cloudtrail_sql_templates
     WHERE id = $1 AND is_deleted = FALSE`,
    [req.params.id]
  );

  if (!result.rows.length) {
    return res.status(404).json({ message: "Template not found" });
  }

  res.json({ data: result.rows[0] });
});

app.post("/cloudtrail-sql-templates", async (req, res) => {
  const payload = req.body || {};
  const name = String(payload.name || "").trim();
  const sqlText = String(payload.sql_text || "").trim();

  if (!name || !sqlText) {
    return res.status(400).json({ message: "name 和 sql_text 不能为空" });
  }

  const templateCode = String(payload.template_code || `tpl_${Date.now()}`).trim();
  const result = await pool.query(
    `INSERT INTO cloudtrail_sql_templates (
      template_code, name, description, category, template_type, sql_text, is_active, created_by, updated_by
     ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
     RETURNING *`,
    [
      templateCode,
      name,
      payload.description || null,
      payload.category || "general",
      payload.template_type || "personal",
      sqlText,
      payload.is_active !== undefined ? Boolean(payload.is_active) : true,
      payload.created_by || "web",
      payload.updated_by || payload.created_by || "web"
    ]
  );

  res.status(201).json({ data: result.rows[0] });
});

app.patch("/cloudtrail-sql-templates/:id", async (req, res) => {
  const allowedFields = ["name", "description", "category", "template_type", "sql_text", "is_active", "updated_by"];
  const payload = req.body || {};
  const fields = allowedFields.filter((field) => Object.prototype.hasOwnProperty.call(payload, field));

  if (!fields.length) {
    return res.status(400).json({ message: "No valid fields provided" });
  }

  const values = fields.map((field) => payload[field]);
  const setClause = fields.map((field, index) => `${field} = $${index + 1}`).join(", ");
  const result = await pool.query(
    `UPDATE cloudtrail_sql_templates
     SET ${setClause}, updated_at = NOW()
     WHERE id = $${fields.length + 1} AND is_deleted = FALSE
     RETURNING *`,
    [...values, req.params.id]
  );

  if (!result.rows.length) {
    return res.status(404).json({ message: "Template not found" });
  }

  res.json({ data: result.rows[0] });
});

app.delete("/cloudtrail-sql-templates/:id", async (req, res) => {
  const existing = await pool.query(
    `SELECT id, template_type
     FROM cloudtrail_sql_templates
     WHERE id = $1 AND is_deleted = FALSE`,
    [req.params.id]
  );

  if (!existing.rows.length) {
    return res.status(404).json({ message: "Template not found" });
  }
  if (existing.rows[0].template_type === "system") {
    return res.status(400).json({ message: "系统模板不允许删除" });
  }

  const result = await pool.query(
    `UPDATE cloudtrail_sql_templates
     SET is_deleted = TRUE, is_active = FALSE, updated_at = NOW()
     WHERE id = $1 AND is_deleted = FALSE
     RETURNING *`,
    [req.params.id]
  );

  if (!result.rows.length) {
    return res.status(404).json({ message: "Template not found" });
  }

  res.json({ data: result.rows[0] });
});

app.get("/cloudtrail-sql-queries", async (req, res) => {
  const current = Number(req.query.current || 1);
  const pageSize = Number(req.query.pageSize || 20);
  const offset = (current - 1) * pageSize;
  const countResult = await pool.query("SELECT COUNT(*)::int AS count FROM cloudtrail_sql_query_history");
  const dataResult = await pool.query(
    `SELECT q.*, t.name AS template_name
     FROM cloudtrail_sql_query_history q
     LEFT JOIN cloudtrail_sql_templates t ON t.id = q.template_id
     ORDER BY q.submitted_at DESC, q.id DESC
     LIMIT $1 OFFSET $2`,
    [pageSize, offset]
  );

  res.json({ data: dataResult.rows, total: countResult.rows[0].count });
});

app.post("/cloudtrail-sql-queries/execute", async (req, res) => {
  const payload = req.body || {};
  const sqlText = normalizeAthenaSql(await renderSqlParams(payload.sqlText || payload.sql_text, payload.params || {}));
  const queryId = `ctsql_${Date.now()}`;
  const querySource = payload.templateId ? (payload.isEdited ? "template_edited" : "template") : "raw_sql";

  await pool.query(
    `INSERT INTO cloudtrail_sql_query_history (
      query_id, template_id, query_name, query_source, sql_text, status, created_by
     ) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
    [
      queryId,
      payload.templateId || null,
      payload.queryName || null,
      querySource,
      sqlText,
      "QUEUED",
      payload.createdBy || "web"
    ]
  );

  await enforceCloudtrailHistoryRetention();

  try {
    const startResult = await athenaClient.send(new StartQueryExecutionCommand(await buildAthenaStartParams(sqlText)));
    const updated = await pool.query(
      `UPDATE cloudtrail_sql_query_history
       SET athena_execution_id = $2,
           status = 'QUEUED',
           updated_at = NOW()
       WHERE query_id = $1
       RETURNING *`,
      [queryId, startResult.QueryExecutionId || null]
    );
    return res.status(202).json({ data: updated.rows[0] });
  } catch (error) {
    await pool.query(
      `UPDATE cloudtrail_sql_query_history
       SET status = 'FAILED', error_message = $2, finished_at = NOW(), updated_at = NOW()
       WHERE query_id = $1`,
      [queryId, error.message || "Athena query start failed"]
    );
    return res.status(500).json({ message: error.message || "Athena query start failed", queryId });
  }
});

app.get("/cloudtrail-sql-queries/:queryId", async (req, res) => {
  const query = await syncCloudtrailSqlQueryStatus(req.params.queryId);
  res.json({ data: query });
});

app.get("/cloudtrail-sql-queries/:queryId/results", async (req, res) => {
  const synced = await syncCloudtrailSqlQueryStatus(req.params.queryId);
  if (synced.status !== "SUCCEEDED") {
    return res.status(409).json({ message: `Query status is ${synced.status}`, data: synced });
  }

  const nextToken = req.query.nextToken ? String(req.query.nextToken) : undefined;
  const maxResults = Math.min(Number(req.query.maxResults || 100), 1000);
  const result = await athenaClient.send(new GetQueryResultsCommand({
    QueryExecutionId: synced.athena_execution_id,
    NextToken: nextToken,
    MaxResults: maxResults
  }));

  const parsed = parseAthenaRows(result, !nextToken);
  await pool.query(
    `UPDATE cloudtrail_sql_query_history
     SET result_columns_json = COALESCE($2::jsonb, result_columns_json), updated_at = NOW()
     WHERE query_id = $1`,
    [req.params.queryId, parsed.columns.length ? JSON.stringify(parsed.columns) : null]
  );

  res.json({
    data: {
      queryId: req.params.queryId,
      columns: parsed.columns,
      items: parsed.items,
      nextToken: result.NextToken || null,
      status: synced.status,
      executionStatistics: synced.execution_statistics_json || null
    }
  });
});

app.get("/dashboard/stats", async (_req, res) => {
  await ensureDetectionCatalogTable();
  const { rows } = await pool.query(`
    SELECT
      (SELECT COUNT(*)::int FROM aws_accounts) AS aws_accounts,
      (SELECT COUNT(*)::int FROM detection_catalog WHERE enabled) AS builtin_enabled,
      (SELECT COUNT(*)::int FROM detection_catalog) AS builtin_total,
      (SELECT COUNT(*)::int FROM alert_rules WHERE enabled) AS custom_rules,
      (SELECT COUNT(*)::int FROM alert_events WHERE created_at >= NOW() - INTERVAL '24 hours') AS alerts_24h,
      (SELECT COUNT(*)::int FROM alert_events WHERE created_at >= NOW() - INTERVAL '24 hours' AND severity IN ('high','critical')) AS high_alerts_24h,
      (SELECT COUNT(*)::int FROM human_activity WHERE event_time >= NOW() - INTERVAL '24 hours') AS human_ops_24h,
      (SELECT COUNT(DISTINCT actor_principal)::int FROM human_activity WHERE event_time >= NOW() - INTERVAL '24 hours') AS human_actors_24h
  `);
  const r = rows[0];
  res.json({
    data: {
      awsAccounts: r.aws_accounts,
      builtinEnabled: r.builtin_enabled,
      builtinTotal: r.builtin_total,
      customRules: r.custom_rules,
      alerts24h: r.alerts_24h,
      highAlerts24h: r.high_alerts_24h,
      humanOps24h: r.human_ops_24h,
      humanActors24h: r.human_actors_24h
    }
  });
});

app.get("/dashboard/recent-alerts", async (_req, res) => {
  const result = await pool.query(
    `SELECT id, account_id, event_name, severity, alert_status, event_time
     FROM alert_events
     ORDER BY event_time DESC
     LIMIT 10`
  );

  res.json({ data: result.rows });
});

app.get("/dashboard/top-accounts", async (_req, res) => {
  const result = await pool.query(
    `SELECT account_id, COUNT(*)::int AS count
     FROM alert_events
     GROUP BY account_id
     ORDER BY count DESC, account_id ASC
     LIMIT 5`
  );

  res.json({ data: result.rows });
});

app.get("/dashboard/top-events", async (_req, res) => {
  const result = await pool.query(
    `SELECT event_name, COUNT(*)::int AS count
     FROM alert_events
     GROUP BY event_name
     ORDER BY count DESC, event_name ASC
     LIMIT 5`
  );

  res.json({ data: result.rows });
});

app.get("/dashboard/workers", async (_req, res) => {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS worker_status (
      worker_name VARCHAR(80) PRIMARY KEY,
      worker_type VARCHAR(80) NOT NULL,
      status VARCHAR(32) NOT NULL,
      last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      last_message TEXT,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  const result = await pool.query(`
    SELECT
      worker_name, worker_type, status, last_heartbeat_at, last_message, updated_at,
      EXTRACT(EPOCH FROM (NOW() - last_heartbeat_at))::int AS stale_seconds,
      CASE
        WHEN NOW() - last_heartbeat_at <= INTERVAL '45 seconds' THEN 'healthy'
        WHEN NOW() - last_heartbeat_at <= INTERVAL '120 seconds' THEN 'stale'
        ELSE 'offline'
      END AS health
    FROM worker_status
    ORDER BY worker_type, worker_name
  `);
  const dbRows = (result.rows || []).filter((row) => ACTIVE_WORKER_TYPES.has(row.worker_type));
  const podSummary = await getWorkerPodSummary().catch(() => null);
  if (!podSummary) {
    return res.json({ data: dbRows });
  }

  const byWorkerName = new Map(dbRows.map((row) => [row.worker_name, row]));
  const merged = WORKER_POD_TARGETS.map((target) => {
    const dbRow = byWorkerName.get(target.workerName) || {};
    const podRow = podSummary.get(target.appLabel) || { desiredPods: 0, readyPods: 0, podNames: [] };
    const healthy = podRow.desiredPods > 0 && podRow.readyPods === podRow.desiredPods;
    const partial = podRow.readyPods > 0 && podRow.readyPods < podRow.desiredPods;
    return {
      worker_name: target.workerName,
      worker_type: target.workerType,
      status: `${dbRow.status || (podRow.desiredPods > 0 ? "running" : "stopped")} · pods ${podRow.readyPods}/${podRow.desiredPods}`,
      last_heartbeat_at: dbRow.last_heartbeat_at || null,
      last_message: dbRow.last_message || null,
      updated_at: dbRow.updated_at || null,
      stale_seconds: dbRow.stale_seconds ?? null,
      health: healthy ? "healthy" : partial ? "stale" : "offline",
      desired_pods: podRow.desiredPods,
      ready_pods: podRow.readyPods,
      pod_names: podRow.podNames
    };
  });

  res.json({ data: merged });
});

app.get("/dashboard/queue", async (_req, res) => {
  try {
    const { queueUrl } = await getSqsRuntimeConfig();
    const response = await sqsClient.send(new GetQueueAttributesCommand({
      QueueUrl: queueUrl,
      AttributeNames: [
        "ApproximateNumberOfMessages",
        "ApproximateNumberOfMessagesNotVisible",
        "ApproximateNumberOfMessagesDelayed",
        "CreatedTimestamp",
        "LastModifiedTimestamp"
      ]
    }));

    const attributes = response.Attributes || {};
    res.json({
      data: {
        mode: 's3-event-sqs',
        queueUrl,
        visible: Number(attributes.ApproximateNumberOfMessages || 0),
        inFlight: Number(attributes.ApproximateNumberOfMessagesNotVisible || 0),
        delayed: Number(attributes.ApproximateNumberOfMessagesDelayed || 0),
        createdAt: attributes.CreatedTimestamp ? new Date(Number(attributes.CreatedTimestamp) * 1000).toISOString() : null,
        updatedAt: attributes.LastModifiedTimestamp ? new Date(Number(attributes.LastModifiedTimestamp) * 1000).toISOString() : null,
        ok: true
      }
    });
  } catch (error) {
    res.json({
      data: {
        mode: 's3-event-sqs',
        queueUrl: (await getSqsRuntimeConfig()).queueUrl,
        visible: null,
        inFlight: null,
        delayed: null,
        ok: false,
        error: error.message || "failed_to_read_queue"
      }
    });
  }
});

app.get("/dashboard/pipeline", async (_req, res) => {
  const [ingestSummary, alertSummary, minuteBuckets] = await Promise.all([
    pool.query(`
      SELECT
        COUNT(*)::int AS matched_last_5m,
        COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '1 minute')::int AS matched_last_1m
      FROM alert_events
      WHERE created_at >= NOW() - INTERVAL '5 minutes'
    `),
    pool.query(`
      SELECT
        COUNT(*)::int AS alerts_last_5m,
        COUNT(*) FILTER (WHERE alert_status = 'sent')::int AS sent_last_5m,
        COUNT(*) FILTER (WHERE alert_status = 'notify_failed')::int AS notify_failed_last_5m
      FROM alert_events
      WHERE created_at >= NOW() - INTERVAL '5 minutes'
    `),
    pool.query(`
      WITH buckets AS (
        SELECT generate_series(
          date_trunc('minute', NOW() - INTERVAL '4 minutes'),
          date_trunc('minute', NOW()),
          INTERVAL '1 minute'
        ) AS bucket
      ),
      matched AS (
        SELECT date_trunc('minute', created_at) AS bucket, COUNT(*)::int AS count
        FROM alert_events
        WHERE created_at >= NOW() - INTERVAL '5 minutes'
        GROUP BY 1
      ),
      alerts AS (
        SELECT date_trunc('minute', created_at) AS bucket,
               COUNT(*)::int AS alerts_count,
               COUNT(*) FILTER (WHERE alert_status = 'sent')::int AS sent_count
        FROM alert_events
        WHERE created_at >= NOW() - INTERVAL '5 minutes'
        GROUP BY 1
      )
      SELECT
        to_char(b.bucket, 'HH24:MI') AS minute,
        COALESCE(m.count, 0) AS matched,
        COALESCE(a.alerts_count, 0) AS alerts,
        COALESCE(a.sent_count, 0) AS sent
      FROM buckets b
      LEFT JOIN matched m ON m.bucket = b.bucket
      LEFT JOIN alerts a ON a.bucket = b.bucket
      ORDER BY b.bucket
    `)
  ]);

  res.json({
    data: {
      ingest: ingestSummary.rows[0] || {},
      alerts: alertSummary.rows[0] || {},
      timeline: minuteBuckets.rows || []
    }
  });
});

app.get("/dashboard/severity-distribution", async (_req, res) => {
  const result = await pool.query(
    `SELECT severity, COUNT(*)::int AS count
     FROM alert_events
     GROUP BY severity
     ORDER BY count DESC, severity ASC`
  );

  res.json({ data: result.rows });
});

app.get("/alert-events/:id/raw", async (req, res) => {
  const result = await pool.query(
    `SELECT id, raw_event_json
     FROM alert_events
     WHERE id = $1`,
    [req.params.id]
  );

  if (!result.rows.length) {
    return res.status(404).json({ message: "Not found" });
  }

  res.json({ data: result.rows[0] });
});

Object.entries(resourceMap).forEach(([path, resource]) => {
  app.get(`/${path}`, async (req, res) => {
    const current = Number(req.query.current || 1);
    const pageSize = Number(req.query.pageSize || 20);
    const offset = (current - 1) * pageSize;

    if (path === "alert-events") {
      const filter = buildAlertEventsWhere(req.query || {});
      const baseFrom = `
        FROM alert_events ae
        LEFT JOIN alert_rules ar ON ar.id = ae.matched_rule_id
        LEFT JOIN notification_channels nc ON nc.id = ae.notification_channel_id
        LEFT JOIN aws_accounts acct ON acct.account_id = ae.account_id
      `;
      const countResult = await pool.query(
        `SELECT COUNT(*)::int AS count ${baseFrom} ${filter.whereSql}`,
        filter.values
      );
      const dataResult = await pool.query(
        `SELECT
           ae.id, ae.event_id, ae.account_id, ae.region_code, ae.event_source, ae.event_name, ae.severity, ae.event_time,
           ae.resource_type, ae.resource_id, ae.resource_name, ae.user_arn, ae.source_ip, ae.alert_status,
           ae.notification_error, ae.notified_at, ae.created_at, ae.matched_rule_id, ae.detection_keys,
           ae.actor_class, ae.actor_principal, ae.detection_detail,
           COALESCE(ae.matched_rule_name_snapshot, ar.rule_name) AS matched_rule_name,
           acct.account_name,
           nc.channel_name AS notification_channel_name
         ${baseFrom}
         ${filter.whereSql}
         ORDER BY ae.event_time DESC NULLS LAST, ae.id DESC
         LIMIT $${filter.values.length + 1} OFFSET $${filter.values.length + 2}`,
        [...filter.values, pageSize, offset]
      );

      return res.json({ data: dataResult.rows.map((row) => sanitizeResourceRow(path, row)), total: countResult.rows[0].count });
    }

    if (path === "alert-rules") {
      const filter = buildAlertRulesWhere(req.query || {});
      const baseFrom = `
        FROM alert_rules ar
        LEFT JOIN account_notification_routes anr ON anr.id = ar.notification_route_id
        LEFT JOIN notification_channels nc ON nc.id = anr.channel_id
      `;
      const countResult = await pool.query(
        `SELECT COUNT(*)::int AS count ${baseFrom} ${filter.whereSql}`,
        filter.values
      );
      const dataResult = await pool.query(
        `SELECT ar.*, nc.channel_name AS notification_channel_name
         ${baseFrom}
         ${filter.whereSql}
         ORDER BY ar.id DESC
         LIMIT $${filter.values.length + 1} OFFSET $${filter.values.length + 2}`,
        [...filter.values, pageSize, offset]
      );

      return res.json({ data: dataResult.rows.map((row) => sanitizeResourceRow(path, row)), total: countResult.rows[0].count });
    }

    const countResult = await pool.query(`SELECT COUNT(*)::int AS count FROM ${resource.table}`);
    const dataResult = await pool.query(
      `SELECT * FROM ${resource.table} ORDER BY id DESC LIMIT $1 OFFSET $2`,
      [pageSize, offset]
    );

    res.json({ data: dataResult.rows.map((row) => sanitizeResourceRow(path, row)), total: countResult.rows[0].count });
  });

  app.get(`/${path}/:id`, async (req, res) => {
    const result = await pool.query(`SELECT * FROM ${resource.table} WHERE id = $1`, [req.params.id]);
    if (!result.rows.length) {
      return res.status(404).json({ message: "Not found" });
    }
    res.json({ data: sanitizeResourceRow(path, result.rows[0]) });
  });

  app.post(`/${path}`, async (req, res) => {
    if (path === "alert-rules") {
      req.body = {
        ...req.body,
        is_default: false
      };
    }
    const insert = buildInsert(resource, req.body || {});
    if (!insert.allowed.length) {
      return res.status(400).json({ message: "No valid fields provided" });
    }
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      if (path === "alert-rules") {
        await validateAlertRuleNotificationRoute(client, req.body || {});
      }
      const result = await client.query(
        `INSERT INTO ${resource.table} (${insert.columns}) VALUES (${insert.placeholders}) RETURNING *`,
        insert.values
      );
      if (path === "alert-rules") {
        await bumpRuleConfigVersion(client);
      }
      await client.query("COMMIT");
      return res.status(201).json({ data: result.rows[0] });
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  });

  app.patch(`/${path}/:id`, async (req, res) => {
    if (path === "alert-rules" && Object.prototype.hasOwnProperty.call(req.body || {}, "is_default")) {
      delete req.body.is_default;
    }
    const update = buildUpdate(resource, req.body || {});
    if (!update.allowed.length) {
      return res.status(400).json({ message: "No valid fields provided" });
    }

    const needsUpdatedAt = ["aws_accounts", "aws_regions", "resource_types", "event_types", "alert_rules", "notification_channels", "account_notification_routes"].includes(resource.table);
    const setClause = needsUpdatedAt ? `${update.setClause}, updated_at = NOW()` : update.setClause;
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      let existingRule = null;
      if (path === "alert-rules") {
        const existingResult = await client.query(`SELECT * FROM alert_rules WHERE id = $1`, [req.params.id]);
        if (!existingResult.rows.length) {
          await client.query("ROLLBACK");
          return res.status(404).json({ message: "Not found" });
        }
        existingRule = existingResult.rows[0];
        await validateAlertRuleNotificationRoute(client, req.body || {}, { existingRule });
      }
      const result = await client.query(
        `UPDATE ${resource.table} SET ${setClause} WHERE id = $${update.values.length + 1} RETURNING *`,
        [...update.values, req.params.id]
      );

      if (!result.rows.length) {
        await client.query("ROLLBACK");
        return res.status(404).json({ message: "Not found" });
      }
      if (path === "alert-rules") {
        await bumpRuleConfigVersion(client);
      }
      await client.query("COMMIT");
      return res.json({ data: result.rows[0] });
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  });

  app.delete(`/${path}/:id`, async (req, res) => {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      if (path === "alert-rules") {
        const guard = await client.query(`SELECT id, is_default FROM alert_rules WHERE id = $1`, [req.params.id]);
        if (!guard.rows.length) {
          await client.query("ROLLBACK");
          return res.status(404).json({ message: "Not found" });
        }
        if (guard.rows[0].is_default) {
          await client.query("ROLLBACK");
          return res.status(400).json({ message: "默认规则禁止删除，可改为禁用。" });
        }
      }
      const result = await client.query(`DELETE FROM ${resource.table} WHERE id = $1 RETURNING *`, [req.params.id]);
      if (!result.rows.length) {
        await client.query("ROLLBACK");
        return res.status(404).json({ message: "Not found" });
      }
      if (path === "alert-rules") {
        await bumpRuleConfigVersion(client);
      }
      await client.query("COMMIT");
      return res.json({ data: result.rows[0] });
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  });
});

app.post("/alert-rules/bulk-update", async (req, res) => {
  const ids = Array.isArray(req.body?.ids) ? req.body.ids.map((value) => Number(value)).filter((value) => Number.isFinite(value) && value > 0) : [];
  const patch = req.body?.patch || {};
  if (!ids.length) {
    return res.status(400).json({ message: "ids 不能为空" });
  }

  const allowedFields = ["enabled", "severity", "notification_route_id", "description", "updated_by"];
  const entries = Object.entries(patch).filter(([key]) => allowedFields.includes(key));
  if (!entries.length) {
    return res.status(400).json({ message: "patch 没有可更新字段" });
  }

  const values = [];
  const setClauses = entries.map(([key, value], index) => {
    values.push(value);
    return `${key} = $${index + 1}`;
  });
  values.push(ids);

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    if (Object.prototype.hasOwnProperty.call(patch, "notification_route_id") || Object.prototype.hasOwnProperty.call(patch, "enabled")) {
      const existingRules = await client.query(
        `SELECT * FROM alert_rules WHERE id = ANY($1::bigint[])`,
        [ids]
      );
      for (const rule of existingRules.rows) {
        await validateAlertRuleNotificationRoute(client, patch, { existingRule: rule });
      }
    }
    const result = await client.query(
      `UPDATE alert_rules
       SET ${setClauses.join(", ")}, updated_at = NOW()
       WHERE id = ANY($${values.length}::bigint[])
       RETURNING *`,
      values
    );
    await bumpRuleConfigVersion(client);
    await client.query("COMMIT");
    return res.json({ updated: result.rows.length, data: result.rows });
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
});

async function ensureDetectionCatalogTable() {
  await pool.query(`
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
    )
  `);
}

app.get("/detections", async (_req, res) => {
  await ensureDetectionCatalogTable();
  const { rows } = await pool.query(`
    WITH hits AS (
      SELECT k AS detection_key, COUNT(*)::int AS hits_7d, MAX(ae.event_time) AS last_hit_at
      FROM alert_events ae, unnest(ae.detection_keys) AS k
      WHERE ae.created_at >= NOW() - INTERVAL '7 days'
      GROUP BY k
    )
    SELECT dc.*, COALESCE(h.hits_7d, 0) AS hits_7d, h.last_hit_at
    FROM detection_catalog dc
    LEFT JOIN hits h ON h.detection_key = dc.detection_key
    ORDER BY dc.category, dc.detection_key
  `);
  res.json({ data: rows, total: rows.length });
});

app.patch("/detections/:key", async (req, res) => {
  const body = req.body || {};
  const sets = [];
  const values = [req.params.key];
  if (Object.prototype.hasOwnProperty.call(body, "enabled")) {
    values.push(Boolean(body.enabled));
    sets.push(`enabled = $${values.length}`);
  }
  if (Object.prototype.hasOwnProperty.call(body, "severity_override")) {
    const sev = body.severity_override ? String(body.severity_override) : null;
    if (sev && !["low", "medium", "high", "critical"].includes(sev)) {
      return res.status(400).json({ message: "severity_override 只能是 low/medium/high/critical 或空" });
    }
    values.push(sev);
    sets.push(`severity_override = $${values.length}`);
  }
  if (!sets.length) return res.status(400).json({ message: "没有可更新的字段" });
  values.push(body.updated_by || "web");
  sets.push(`updated_by = $${values.length}`, "updated_at = NOW()");
  const { rows } = await pool.query(
    `UPDATE detection_catalog SET ${sets.join(", ")} WHERE detection_key = $1 RETURNING *`,
    values
  );
  if (!rows.length) return res.status(404).json({ message: "Not found" });
  res.json({ data: rows[0] });
});

app.get("/human-activity", async (req, res) => {
  const q = req.query || {};
  const current = Math.max(1, Number(q.current || 1));
  const pageSize = Math.min(200, Math.max(1, Number(q.pageSize || 50)));
  const where = [];
  const values = [];
  const add = (sql, value) => {
    values.push(value);
    where.push(sql.replace("?", `$${values.length}`));
  };
  if (q.actor) {
    values.push(`%${q.actor}%`);
    where.push(`(actor_principal ILIKE $${values.length} OR actor_arn ILIKE $${values.length})`);
  }
  if (q.account_id) add("account_id = ?", String(q.account_id));
  if (q.event_name) add("event_name ILIKE ?", `%${q.event_name}%`);
  if (q.actor_class) add("actor_class = ?", String(q.actor_class));
  if (q.source_ip) add("source_ip LIKE ?", `${q.source_ip}%`);
  if (q.risky === "true") where.push("risk_severity IS NOT NULL");
  if (q.failed === "true") where.push("error_code IS NOT NULL");
  if (q.start) add("event_time >= ?", new Date(q.start));
  if (q.end) add("event_time < ?", new Date(q.end));
  const whereSql = where.length ? `WHERE ${where.join(" AND ")}` : "";
  const count = await pool.query(`SELECT COUNT(*)::int AS count FROM human_activity ${whereSql}`, values);
  const data = await pool.query(
    `SELECT ha.id, ha.event_id, ha.event_time, ha.account_id, a.account_name, ha.region_code, ha.event_source, ha.event_name,
            ha.actor_class, ha.actor_principal, ha.actor_role, ha.actor_arn, ha.access_key_id, ha.source_ip, ha.user_agent,
            ha.error_code, ha.resource_type, ha.resource_id, ha.risk_severity, ha.risk_keys
     FROM human_activity ha
     LEFT JOIN aws_accounts a ON a.account_id = ha.account_id
     ${whereSql.replace(/\b(actor_principal|actor_arn|account_id|event_name|actor_class|source_ip|risk_severity|error_code|event_time)\b/g, "ha.$1")}
     ORDER BY ha.event_time DESC, ha.id DESC
     LIMIT $${values.length + 1} OFFSET $${values.length + 2}`,
    [...values, pageSize, (current - 1) * pageSize]
  );
  res.json({ data: data.rows, total: count.rows[0].count });
});

app.get("/human-activity/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM human_activity WHERE id = $1", [req.params.id]);
  if (!rows.length) return res.status(404).json({ message: "Not found" });
  res.json({ data: rows[0] });
});

app.get("/human-activity-summary", async (req, res) => {
  const hours = Math.min(24 * 31, Math.max(1, Number(req.query.hours || 24)));
  const { rows } = await pool.query(
    `SELECT actor_principal, actor_class, MAX(actor_role) AS actor_role,
            COUNT(*)::int AS ops, COUNT(*) FILTER (WHERE risk_severity IS NOT NULL)::int AS risky_ops,
            COUNT(DISTINCT account_id)::int AS accounts, MAX(event_time) AS last_at
     FROM human_activity
     WHERE event_time >= NOW() - make_interval(hours => $1)
     GROUP BY actor_principal, actor_class
     ORDER BY risky_ops DESC, ops DESC
     LIMIT 100`,
    [hours]
  );
  res.json({ data: rows });
});

app.use((error, _req, res, _next) => {
  console.error(error);
  res.status(error.statusCode || 500).json({ message: error.message || "Internal Server Error" });
});

Promise.all([
  ensureRuleConfigStateTable(),
  ensureAlertRulesMetadata(),
  ensureCloudtrailSqlTables(),
  ensureAppSettingsTable()
])
  .then(() => {
    app.listen(port, () => {
      console.log(`AWS SOC API listening on http://localhost:${port}`);
    });
  })
  .catch((error) => {
    console.error("Failed to initialize API runtime state", error);
    process.exit(1);
  });
