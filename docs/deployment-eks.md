# EKS 部署

## 清单结构

```text
k8s/eks/                    基础清单（公开）：镜像只写名字 aws-soc-platform-*:latest
k8s/overlays/example/       示例 overlay
local/k8s/                  你自己的 overlay（.gitignore 忽略）
```

`k8s/eks` 里的 Deployment 不带镜像仓库和版本，ConfigMap 里的 SQS 地址也是占位值，必须通过 overlay 覆盖：

```bash
mkdir -p local/k8s
cp k8s/overlays/example/kustomization.yaml local/k8s/
# 修改 resources 为 ../../k8s/eks，填 images 和 S3_OBJECT_CREATED_QUEUE_URL
```

## Secret

参考 `k8s/eks/02-secrets.example.yaml`：

- `aws-soc-secrets`：`DATABASE_URL`，可选 `AI_SUMMARY_TOKEN`、`AI_GATEWAY_TOKEN`
- `aws-soc-aws-creds`：`AWS_ACCESS_KEY_ID`、`AWS_SECRET_ACCESS_KEY`（需要 SQS 收删、S3 读、Athena 查询、Glue 读）

## 部署与验证

```bash
export KUBECONFIG=/path/to/your.kubeconfig
kubectl apply -k local/k8s
kubectl -n soc rollout status deploy/aws-soc-api
kubectl -n soc rollout status deploy/aws-soc-web
kubectl -n soc rollout status deploy/aws-soc-ingest-worker-s3-event
kubectl -n soc logs deploy/aws-soc-ingest-worker-s3-event --tail=50
```

worker 启动时会自动建 `human_activity`、`detection_catalog`、`ip_baseline`、`region_baseline` 等表，并同步内置检测目录。

## 首次上线建议

- SQS 积压的旧消息（尤其是改成「只写」之前的全量日志）可以直接清空，原始日志仍在 S3，可用 Athena 查。
- 早于 `SOC_MAX_NOTIFY_AGE_HOURS`（默认 6 小时）的事件只进汇总，不实时推送。
- IP / 区域基线有学习期（默认 3 天）；可以用 Athena 历史数据预热 `ip_baseline` / `region_baseline`（`first_event_id = 'bootstrap'`）。
