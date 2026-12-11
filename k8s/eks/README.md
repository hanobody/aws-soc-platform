# k8s/eks

基础清单：namespace、configmap、serviceaccount、API RBAC、三个 Deployment、Service。

镜像只写名字（`aws-soc-platform-*:latest`），SQS 地址是占位值，部署时用 overlay 覆盖，见 `../overlays/example` 和 `docs/deployment-eks.md`。

```bash
kubectl apply -k local/k8s
```
