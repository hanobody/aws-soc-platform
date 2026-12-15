# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

AWS 多账号 CloudTrail 审计平台：审计「人」的写操作，识别高危动作和凭证泄露（AK/SK、角色凭证），自动化流量不打扰。与用户交流用中文。

## 命令

```bash
npm install --workspaces
npm run api:dev          # apps/api，node --watch，需要 .env（参考 .env.example）
npm run web:dev          # apps/web，vite，端口 3000
make test-worker         # Go worker 单元测试（本机无 Go 时自动用容器）
```

本机没有 Go 时，worker 的完整检查（格式、vet、测试）：

```bash
cd apps/ingest-worker-s3-event-go && docker run --rm -v "$PWD":/src -v soc-gomod:/go/pkg/mod -w /src golang:1.25-alpine sh -c 'gofmt -l ./cmd; go vet ./... && go test ./...'
```

单个测试：在上面的容器命令里改成 `go test ./... -run TestInstanceCredOutsideAWS`。测试都在 `cmd/ingest-worker-s3-event/detect_test.go`。

web 的构建以 Dockerfile 为准（本机 `npx vite build` 曾报 ERR_MODULE_NOT_FOUND）。api 和 web 没有测试和 lint。

## 架构

```text
各账号 CloudTrail（仅管理事件、只写）→ 中央 S3 → ObjectCreated → SQS（+DLQ）
  → Go worker：流式解析 → 身份分类 → 内置检测 / 基线 / 自定义规则
  → human_activity（人为操作审计） + alert_events（告警）
  → notifierLoop → Telegram（可选 AI 摘要）
```

不用 EventBridge / Lambda，允许 5～15 分钟延迟。

### Worker（`apps/ingest-worker-s3-event-go/cmd/ingest-worker-s3-event/`，单个 package main）

- 入口在 `main.go`：`handleMessage` → `processObject`（流式解析 gzip）→ `handleRecord`（逐条事件）。
- **先分类身份，再检测**（`identity.go` 的 `classifyActor`）。身份类别有 sso、root、iam_user、machine（未登记角色）、automation、service。会话名是邮箱的算人；只有人的操作写入 `human_activity`，但检测对所有身份都生效，这样才能覆盖凭证泄露。
- **内置检测写在代码里**：`detect.go` 实现检测，`catalog.go` 是检测目录。启动时 `ensureSchema` 把目录同步到 `detection_catalog` 表，页面上只能开关检测或覆盖级别。新增检测时两个文件都要改。`alert_rules` 里的自定义规则（`rules.go`）只是补充。
- **基线**（`baseline.go`）：`ip_baseline`（IAM 用户 × IP）和 `region_baseline`（账号 × 区域）自动学习，默认学习期 3 天，之后每个新组合只告警一次。
- **实例凭证外用**（`awsranges.go`）：按 AWS 官方 ip-ranges.json 的 EC2 网段判断，每 12 小时刷新。网段没加载时不告警。这样改是因为以前按可信 IP 判断，SSM 心跳造成了大量误报。
- **通知由数据库驱动**（`notify.go`）：`handleRecord` 只往 `alert_events` 写 `queued`（high/critical）或 `digest`（medium/low）。`notifierLoop` 用 `FOR UPDATE SKIP LOCKED` 认领后合并发送，可以多副本运行，重启也不丢。认领后状态依次为 `sending`、`sent` / `notify_failed` / `pending`（没有渠道）。AI 只生成摘要，不决定是否告警，失败后按模板发送，连续失败 3 次熔断 10 分钟。
- **运行时配置来自数据库**：每 30 秒从 `app_settings`（`ingest.*`、`soc.*`、`ai.cloudflare.*`）和 `aws_accounts` 重新加载，环境变量只做补充或默认值，改页面设置不用重启。
- worker 和 api 都会在启动时建表或补列（worker 的 `store.go` 里的 `ensureSchema`，api 的 `ensure*Table` 系列函数）。改表结构要同时改 `sql/init/001_schema.sql` 和对应的 ensure 代码。

### API（`apps/api/server.js`，单文件 Express + pg）

- 配置类资源由 `resourceMap` 生成通用的 CRUD 路由，`alert-events` 等走特殊分支。
- 另有 `/human-activity`、`/detections`、`/settings`、`/dashboard/*`，以及 Athena 查询中心 `/cloudtrail-sql-*`（表 `soc_logs.cloudtrail_logs`，分区投影：account / region / year / month / day）。

### Web（`apps/web`，React + Refine + Ant Design）

- Keycloak 登录配置从 `app_settings` 的 `auth.keycloak.*` 读取（`authProvider.js`），不写在构建变量里。
- 列表页使用 `tableLayout="fixed"` 加 `components/CellText.jsx`（单行省略，悬停显示全文），配合横向滚动，避免长内容把表格撑变形。

## 部署

- `k8s/eks` 是公开的基础清单，只写镜像名，SQS 地址是占位符。真实配置放在 `local/`：镜像仓库、版本、SQS 地址在 `local/k8s/kustomization.yaml`，真实账号种子数据在 `local/sql/002_seed.real.sql`。`local/` 已被 gitignore，**不要提交**。
- 发布流程：在仓库根目录 `docker buildx build --platform linux/amd64 -f apps/<svc>/Dockerfile -t <registry>/aws-soc-platform-<svc>:<tag> --push .`，再改 `local/k8s/kustomization.yaml` 里对应服务的 `newTag`，然后执行 `kubectl apply -k local/k8s`。服务名为 api、web、ingest-worker-s3-event。
- 集群命名空间是 `soc`。数据库 `soc_platform` 和 Keycloak 的数据库在同一个 PostgreSQL 实例上，只能动 `soc_platform`。查库可以用 `kubectl -n soc exec deploy/aws-soc-api -- node -e '...'`，连接 `process.env.DATABASE_URL`。

## 仓库约定

- GitHub 仓库是公开的：提交前确认没有真实账号 ID、桶名、镜像仓库用户名、AK、Telegram token。
- 提交作者用 hanobody，提交信息和 PR 里不加 Claude 署名（Co-Authored-By / Generated with）。
