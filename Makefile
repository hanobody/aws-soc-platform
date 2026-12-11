SHELL := /bin/bash

API_URL := http://localhost:4000

.PHONY: test-worker dashboard-workers dashboard-queue detections

# Go worker 单元测试（本机无 Go 时用容器）
test-worker:
	cd apps/ingest-worker-s3-event-go && (command -v go >/dev/null && go test ./... || docker run --rm -v "$$PWD":/src -w /src golang:1.25-alpine go test ./...)

dashboard-workers:
	curl -s $(API_URL)/dashboard/workers | python3 -m json.tool

dashboard-queue:
	curl -s $(API_URL)/dashboard/queue | python3 -m json.tool

detections:
	curl -s $(API_URL)/detections | python3 -m json.tool
