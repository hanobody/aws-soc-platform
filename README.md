# aws-soc-platform

面向 **AWS 多账号** 的 CloudTrail 审计平台：盯住「人」做了什么写操作，识别高危动作和凭证泄露，自动化流量（EKS、CI 等）不打扰。

```text
各账号 CloudTrail（管理事件，只写）
  → 中央 S3 桶 → S3 ObjectCreated → SQS（+ DLQ）
  → ingest-worker（流式解析 → 身份分类 → 内置检测 / 基线 / 自定义规则）
  → human_activity（人为操作审计） + alert_events（告警）
  → Telegram（高危实时合并推送，中低危定时汇总，可选 AI 摘要）
```

## 能做什么

- **操作审计**：员工（AWS SSO / SAML 联合登录，会话名是邮箱）、Root、IAM 用户的每一次写操作都留痕，可按人、账号、动作、IP、时间查询。
- **内置检测**（约 50 条，可在页面上开关、改级别）：私建用户 / AccessKey、授予管理员、角色信任外部账户、关闭 CloudTrail / GuardDuty / Config、安全组 / NACL 对 0.0.0.0/0 开放、S3 / 快照 / RDS 公开、路由 / 网关 / Peering 变更、KMS 删除、Root 操作、控制台登录异常等。
- **凭证泄露信号**：IAM 用户 AK 从陌生 IP 调用（自动学习每个用户的常用 IP）、账号首次在某区域写操作、实例角色凭证在 AWS 之外使用（按 AWS 官方 IP 段判断）、渗透工具 UA、AccessDenied 爆发、未登记角色修改 IAM。
- **挖矿 / 资源滥用**：长期 AK 或未登记角色启动实例（GPU / 超大 / 批量升 critical）、申请提高配额。
- **自定义规则**：按事件源 + 事件名匹配，可限定账号、区域、资源、操作人、IP。
- **查询中心**：基于 Athena 的 CloudTrail SQL 控制台，内置审计模板，账号 / 区域 / 日期作为参数选择。

检测设计和规则说明见 [docs/detection.md](docs/detection.md)。

## 目录结构

```text
apps/
  api/                         Node.js API（Express + pg + AWS SDK）
  web/                         控制台（React + Refine + Ant Design）
  ingest-worker-s3-event-go/   Go worker：SQS 消费、检测、通知
    cmd/ingest-worker-s3-event/
      main.go        消费循环、配置加载、单条事件处理
      identity.go    身份分类（员工 / Root / IAM 用户 / 自动化 / 未登记角色 / AWS 服务）
      detect.go      内置检测
      catalog.go     检测目录（同步到 detection_catalog，供页面开关）
      baseline.go    IP / 区域基线学习
      rules.go       自定义规则匹配
      notify.go      合并推送、汇总、Telegram 限速、AI 摘要
      store.go       表结构与写库
k8s/
  eks/                         Kubernetes 基础清单（镜像只写名字）
  overlays/example/            示例 overlay：镜像仓库、版本、SQS 地址
sql/
  init/001_schema.sql          全量表结构
  init/002_seed.sql            基础数据（示例账号、区域、事件字典）
  queries/                     Athena 示例查询
docs/
local/                         私有部署配置（.gitignore 忽略，不提交）
```

## 部署

前置：

1. 各账号 CloudTrail 写入同一个 S3 桶，只记录管理事件的写操作。
2. S3 桶的 ObjectCreated 通知发到 SQS 队列，队列配置 DLQ（maxReceiveCount=5）。
3. 一个 PostgreSQL 数据库；Athena 表 `soc_logs.cloudtrail_logs`（分区投影：account / region / year / month / day）。

步骤：

```bash
# 1. 构建并推送镜像（amd64 节点）
docker buildx build --platform linux/amd64 -f apps/api/Dockerfile -t <registry>/aws-soc-platform-api:<tag> --push .
docker buildx build --platform linux/amd64 -f apps/web/Dockerfile -t <registry>/aws-soc-platform-web:<tag> --push .
docker buildx build --platform linux/amd64 -f apps/ingest-worker-s3-event-go/Dockerfile -t <registry>/aws-soc-platform-ingest-worker-s3-event:<tag> --push .

# 2. 初始化数据库
psql "$DATABASE_URL" -f sql/init/001_schema.sql -f sql/init/002_seed.sql

# 3. 准备私有 overlay 和 Secret
mkdir -p local/k8s && cp k8s/overlays/example/kustomization.yaml local/k8s/
#    把 resources 改成 ../../k8s/eks，填自己的镜像仓库、版本、SQS 地址
#    参考 k8s/eks/02-secrets.example.yaml 创建 aws-soc-secrets / aws-soc-aws-creds

# 4. 部署
kubectl apply -k local/k8s
```

部署后在控制台里：

- 「基础配置 → AWS 账号」换成自己的账号；「通知渠道」填 Telegram bot token 和 chat id。
- 「设置 → 检测配置」填可信出口 IP、自动化角色白名单。
- 「设置 → AI 摘要」可选填 Cloudflare Workers AI。

详见 [docs/deployment-eks.md](docs/deployment-eks.md)、[docs/operations.md](docs/operations.md)。

## 本地开发

```bash
npm install --workspaces
npm run api:dev        # 需要 .env（参考 .env.example）
npm run web:dev
make test-worker       # Go worker 单元测试
```

## 局限

- 只看管理事件的写操作：读操作（侦察）和 S3 对象级操作看不到，建议配合 GuardDuty。
- CloudTrail 投递到 S3 有 5～15 分钟延迟，不是实时拦截。
