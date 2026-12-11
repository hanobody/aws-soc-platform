# Operations

## Rollout status

```bash
export KUBECONFIG=/path/to/your.kubeconfig
kubectl -n soc get deploy,pod,svc
kubectl -n soc rollout status deploy/aws-soc-api
kubectl -n soc rollout status deploy/aws-soc-web
kubectl -n soc rollout status deploy/aws-soc-ingest-worker-s3-event
```

## Logs

```bash
kubectl -n soc logs deploy/aws-soc-api --tail=200
kubectl -n soc logs deploy/aws-soc-web --tail=200
kubectl -n soc logs deploy/aws-soc-ingest-worker-s3-event --tail=200
```

## Quick checks

### API

```bash
kubectl -n soc port-forward svc/aws-soc-api 14000:4000
curl -s http://127.0.0.1:14000/health
curl -s http://127.0.0.1:14000/dashboard/workers
curl -s http://127.0.0.1:14000/settings/public
```

### Web

```bash
kubectl -n soc port-forward svc/aws-soc-web 13000:80
```

## 数据说明

- `human_activity`：员工 / Root / IAM 用户的全部写操作
- `alert_events`：命中内置检测或自定义规则的事件；`alert_status` 为 queued（待实时推送）/ digest（待汇总）/ sent / pending（无渠道）/ notify_failed
- `detection_catalog`：内置检测目录，`enabled` / `severity_override` 由页面修改
- `ip_baseline` / `region_baseline`：自动学习的基线，删掉某行即「忘记」该 IP / 区域
