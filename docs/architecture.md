# Architecture

## Current flow

```text
S3 CloudTrail object
  -> S3 ObjectCreated
  -> SQS
  -> ingest-worker-s3-event-go (streaming parse)
  -> classify actor (sso / root / iam_user / automation / machine / service)
  -> built-in risk catalog + credential-leak signals + alert_rules
  -> human writes -> human_activity (audit trail)
  -> hits -> alert_events (queued / digest)
  -> notifier loop: batch + rate limit -> Telegram
```

See `docs/detection.md` for the detection design.

## 设计取舍

- 只处理管理事件的写操作（Trail 设为 Write-only），量比全量小一到两个数量级。
- 先分类身份再检测：人为操作全部留痕，机器身份不留痕但风险检测照样生效（覆盖凭证泄露）。
- 内置检测在代码里（`detect.go` / `catalog.go`），启动时同步到 `detection_catalog` 供页面开关；`alert_rules` 只是补充。
- IP / 区域基线自动学习，不依赖手工维护白名单。
- AI 只生成摘要，不决定是否告警；失败时按模板发送。
- 不用 EventBridge / Lambda：S3 → SQS 已足够，允许 5～15 分钟延迟。

## 组件

| 组件 | 职责 |
|---|---|
| `apps/ingest-worker-s3-event-go` | 消费 SQS、流式解析 CloudTrail、身份分类、检测、写库、合并推送 |
| `apps/api` | 配置 CRUD、告警 / 审计查询、检测目录开关、Athena 查询、设置 |
| `apps/web` | Dashboard、告警事件、操作审计、规则中心、基础配置、查询中心、设置 |

## 主要表

| 表 | 用途 |
|---|---|
| `human_activity` | 人为写操作审计 |
| `alert_events` | 告警（含检测项、等级、推送状态） |
| `detection_catalog` | 内置检测目录与开关 |
| `ip_baseline` / `region_baseline` | 自动学习的基线 |
| `alert_rules` | 自定义规则 |
| `notification_channels` / `account_notification_routes` | 通知渠道与路由 |
| `aws_accounts` / `aws_regions` | 账号、区域 |
| `app_settings` | 运行时设置（检测、AI、Keycloak、Athena） |
| `cloudtrail_sql_templates` / `cloudtrail_sql_query_history` | 查询中心 |
| `worker_status` | worker 心跳 |
