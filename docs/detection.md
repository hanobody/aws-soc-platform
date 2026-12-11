# 检测设计：审计人为操作 + 识别凭证泄露

## 目标

- 监督**人**在 AWS 上做的写操作，发现高风险或不合理的动作（私建用户/AK、安全组开 0.0.0.0/0、改路由、关审计……）。
- 识别**凭证泄露**：AK/SK 或角色凭证被别人拿去用。
- EKS、Karpenter、LB Controller 等自动化的日常操作不打扰人。

## 前提

- 各账户 CloudTrail 只记录**管理事件 + 写入**（读事件可在 CloudTrail 事件历史中查 90 天）。
- 链路：各账户 Trail → 主账户 S3 → S3 ObjectCreated → SQS → `ingest-worker-s3-event`。
- SQS 需要配置 **DLQ**（建议 maxReceiveCount=5），避免坏文件无限重试。

## 处理流程

```text
流式解析 CloudTrail 文件（不整文件读入内存）
  └─ 逐条记录（readOnly=true 的直接丢弃）
       ├─ 身份分类
       │    sso         AWSReservedSSO_* 会话，principal = 员工邮箱
       │    root        根用户
       │    iam_user    长期 AK / IAM 用户
       │    automation  白名单中的角色（EKS/Karpenter/Terraform…）
       │    machine     其他角色会话（可能是泄露的凭证）
       │    service     AWS 服务自身发起 → 直接忽略
       ├─ 内置风险检测（detect.go）+ 凭证泄露信号 + 控制台自定义规则（alert_rules）
       ├─ sso/root/iam_user 的写操作 → human_activity（审计留痕）
       └─ 有命中 → alert_events
            high/critical 且事件不太旧 → queued（20 秒内合并推送）
            其他 → digest（每 SOC_DIGEST_MINUTES 分钟汇总一次）
```

## 内置检测（节选）

| 等级 | key | 说明 | 对谁生效 |
|---|---|---|---|
| critical | `root.activity` | Root 任何写操作 | root |
| critical | `iam.create_access_key` / `iam.create_user` | 私建 AK / 用户 | 人 + 机器（AK 对自动化也生效） |
| critical | `audit.*` | 关闭/篡改 CloudTrail、GuardDuty、Config、Security Hub | 所有身份 |
| critical/high | `network.sg_world_open` | 安全组对 0.0.0.0/0 或 ::/0 开放；敏感端口（22/3389/数据库等）或全端口为 critical | 人 + 机器 |
| critical | `s3.public_policy` / `s3.public_acl` / `data.public_share` / `data.rds_public` | 桶、快照、AMI、RDS 对公网开放 | 人 + 机器 |
| critical | `iam.admin_grant` / `iam.role_trust_external` / `iam.role_trust_anyone` | 授予管理员权限；角色信任组织外账户（以 aws_accounts 表为准） | 人 + 机器 |
| high | `network.route_change` / `network.edge_change` | 路由表、IGW/NAT/Peering/TGW/VPN 变更 | 人 + 机器 |
| high | `sso.permission_change` / `org.policy_change` | SSO 权限集、账户分配、SCP 变更 | 人 + 机器 |
| high | `machine.iam_write` | 未登记的角色修改 IAM（泄露后的持久化手段） | 机器 |
| high | `signal.instance_cred_outside` | 实例角色凭证从非可信 IP 使用 | 机器（需配置可信 IP） |
| high | `signal.ak_untrusted_ip` | 长期 AK 从非可信 IP 使用 | iam_user（需配置可信 IP） |
| high | `signal.attack_tool_ua` | Kali / Pacu 等渗透工具 UA | 所有非服务身份 |
| medium | `signal.access_denied_burst` | 同一身份 10 分钟内大量 AccessDenied（默认 15 次） | 非自动化 |

补充规则：
- 调用失败（带 errorCode）的高危动作降一级，标题注明「未成功」。
- 人为操作命中风险且来源 IP 不在可信列表时，升一级。

完整列表见 `apps/ingest-worker-s3-event-go/cmd/ingest-worker-s3-event/detect.go`。

## 配置

环境变量（ConfigMap）和 `app_settings` 中的同名键会合并：

| 环境变量 | app_settings 键 | 说明 |
|---|---|---|
| `SOC_TRUSTED_CIDRS` | `soc.trustedCidrs`（JSON 数组） | 公司出口、NAT EIP 等可信 IP。为空则不启用 IP 类信号 |
| `SOC_AUTOMATION_PATTERNS` | `soc.automationPatterns`（JSON 数组） | 额外的自动化角色 ARN 通配，例如 `*:role/terraform-*` |
| `SOC_ACCESS_DENIED_THRESHOLD` | `soc.accessDenied.threshold` | AccessDenied 爆发阈值，默认 15 |
| — | `soc.accessDenied.windowMinutes` | 统计窗口，默认 10 |
| `SOC_MAX_NOTIFY_AGE_HOURS` | `soc.notify.maxEventAgeHours` | 早于该时长的事件不实时推送，默认 6 |
| `SOC_DIGEST_MINUTES` | `soc.notify.digestMinutes` | 汇总间隔，默认 60 |
| `AI_SUMMARY_URL` / `AI_SUMMARY_MODEL` | — | 可选的 AI 摘要；token 放在 `aws-soc-secrets` 的 `AI_SUMMARY_TOKEN` / `AI_GATEWAY_TOKEN` |

通过 SQL 写入 app_settings 的示例：

```sql
INSERT INTO app_settings (setting_key, setting_value, value_type, category, label)
VALUES ('soc.trustedCidrs', '["203.0.113.10/32","198.51.100.0/28"]', 'json', 'detection', '可信出口 IP')
ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value;
```

注意：`ingest.targets` 仍然生效。如果它只列了部分账户/区域，其余账户的事件会被忽略；要覆盖全部账户，请设为 `[]`。
`ingest.eventRules` 已不再使用。

## 凭证泄露：自动学习的基线

- `ip_baseline`：每个 IAM 用户（`账号:用户名`）用过的公网 IP。出现新 IP → `signal.iam_user_new_ip`（high）；学习期后出现从没调用过的 IAM 用户 → `signal.iam_user_first_seen`（medium）。自动化白名单里的 IAM 用户也检查。AWS 服务代调（如 `ecr.amazonaws.com`）、私网地址、可信 IP 不告警。
- `region_baseline`：每个账号有过「非 AWS 服务」写操作的区域。出现新区域 → `region.first_use`（IAM 用户 / 未登记角色 high，其他 medium）。
- 学习期 `soc.baseline.learningDays`（默认 3 天）内只记录不告警；IP 按全局最早记录计算，区域按账号计算。每个新组合只告警一次。
- 上线时用 Athena 最近 30 天数据预热过（`first_event_id = 'bootstrap'`）。预热时 Athena 表只能查 8 个区域，其他区域首次出现时会各报一次。
- 误报处理：确认是正常的新 IP / 新区域后无需操作，同一组合不会再报；要清掉某条基线直接删表里对应行。

挖矿相关：`compute.launch_by_key`（IAM 用户 / 未登记角色启动实例，GPU、metal、12xlarge 以上或 ≥10 台升 critical）、`compute.large_launch`（员工启动大规格 / 批量实例）、`compute.quota_increase`（申请提高配额）。

## 规则怎么配置

三层，从上到下优先使用：

1. **内置检测**（Web「审计中心 → 规则中心 → 内置检测」）：检测逻辑写在 worker 代码里（`detect.go`、`catalog.go`），启动时同步到 `detection_catalog` 表。页面上可以单条关闭或改风险等级，约 30 秒生效。新增一种检测需要改代码。
2. **身份名单**（Web「设置 → 检测配置」）：
   - 自动化角色白名单 `soc.automationPatterns`：CI/Terraform 等正常自动化，命中后大部分检测不再报（关闭审计、创建 AK 仍会报）。
   - 员工角色名单 `soc.humanRolePatterns`：会话名是邮箱的角色（Keycloak SAML 登录的 `AdminSAML/alice@example.com`）已自动识别为员工；会话名不是邮箱的员工角色在这里补充。
   - 可信 IP `soc.trustedCidrs`：公司出口、NAT EIP。配置后启用「AK / 实例凭证从外部 IP 使用」等信号，员工从非可信 IP 做高危操作会升一级。
3. **自定义规则**（「规则中心 → 自定义规则」）：补充内置没覆盖的场景，按 事件源 + 事件名 精确匹配，可限定账号、区域、资源 / 操作人 / IP 通配，可指定单独的通知渠道。事件名候选来自「规则字典」。

风险等级决定通知方式：high / critical 实时推送（约 20 秒合并一次），medium / low 进每小时汇总。所有告警都在「告警事件」里可查；员工、Root、IAM 用户的每一次写操作都在「操作审计」里可查。

## 查询中心

表 `soc_logs.cloudtrail_logs` 用分区投影：`account` 是 injected 类型（WHERE 必须写死一个账号），`region` 是枚举，`year/month/day` 是日期。模板里用占位符，页面上选条件后由 API 渲染：

| 占位符 | 渲染结果 |
|---|---|
| `{{account}}` | 选中的账号 ID（必选） |
| `{{regions}}` | `region IN (...)`，不选为全部区域 |
| `{{dates}}` | 按日期范围生成的 `year/month/day` 条件，最多 31 天，UTC |
| `{{keyword}}` | 关键字（单引号已转义），用于「某人做了什么」「资源 ID 追溯」 |

Trail 已改为只写，读操作查不到；需要时用 CloudTrail 控制台「事件历史记录」（最近 90 天）。

## AI 的定位

AI 只给实时告警生成一句话摘要，不决定报不报。调用失败时使用模板发送；连续失败 3 次后熔断 10 分钟。
发送给 AI 的只有格式化后的告警文本，不包含原始事件 JSON。

## 常用查询

```sql
-- 某人最近 7 天做了什么
SELECT event_time, account_id, event_source, event_name, resource_id, risk_severity, error_code
FROM human_activity
WHERE actor_principal = 'zhangsan@corp.com' AND event_time > NOW() - INTERVAL '7 days'
ORDER BY event_time DESC;

-- 本周每人的高风险操作数量
SELECT actor_principal, COUNT(*) FROM human_activity
WHERE risk_severity IN ('high','critical') AND event_time > date_trunc('week', NOW())
GROUP BY 1 ORDER BY 2 DESC;
```
