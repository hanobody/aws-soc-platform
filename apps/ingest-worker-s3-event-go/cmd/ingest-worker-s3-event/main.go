package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 处理链路：
//   S3 ObjectCreated → SQS → 流式解析 CloudTrail 文件 → 逐条：
//     身份分类（SSO / Root / IAM 用户 / 未登记角色 / 自动化 / AWS 服务）
//     → 内置风险检测 + 凭证泄露信号 + 控制台自定义规则
//     → 人为写操作写入 human_activity（审计留痕）
//     → 命中的写入 alert_events（high/critical 实时，medium/low 汇总）
//     → notifierLoop 合并、限速后发送

const (
	defaultAWSRegion                = "ap-southeast-1"
	defaultObjectCreatedQueueURL    = ""
	defaultDatabaseURL              = "postgresql://soc_admin:soc_dev_password@localhost:5433/soc_platform"
	defaultS3EventVisibilitySeconds = 300
)

type Consumer struct {
	sqsClient      *sqs.Client
	s3Client       *s3.Client
	db             *pgxpool.Pool
	workerName     string
	messageWorkers int
	objectWorkers  int
	matchWorkers   int

	configMu sync.RWMutex
	config   RuntimeConfig
	detect   *DetectConfig
	rules    ruleCache

	denied   *deniedTracker
	ai       *aiSummarizer
	baseline *baselineTracker

	stats struct {
		records, human, alerts, skippedService atomic.Int64
	}
}

type RuntimeConfig struct {
	Enabled          bool
	QueueURL         string
	BatchSize        int32
	WaitTime         int32
	Visibility       int32
	Targets          []TargetScope
	MaxNotifyAgeHour int // 超过该时长的旧事件只进汇总，不实时推送（避免积压回放时刷屏）
	DigestMinutes    int
}

type TargetScope struct {
	AccountID string   `json:"accountId"`
	Regions   []string `json:"regions"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	region := envOrDefault("AWS_REGION", defaultAWSRegion)
	queueURL := envOrDefault("S3_OBJECT_CREATED_QUEUE_URL", defaultObjectCreatedQueueURL)
	databaseURL := envOrDefault("DATABASE_URL", defaultDatabaseURL)

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		log.Fatalf("load aws config: %v", err)
	}
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		log.Fatalf("connect postgres: %v", err)
	}
	defer db.Close()

	consumer := &Consumer{
		sqsClient:      sqs.NewFromConfig(awsCfg),
		s3Client:       s3.NewFromConfig(awsCfg),
		db:             db,
		workerName:     envOrDefault("WORKER_NAME", "ingest-worker-s3-event"),
		messageWorkers: clamp(envInt("S3_EVENT_MESSAGE_WORKERS", 4), 1, 32),
		objectWorkers:  clamp(envInt("S3_EVENT_OBJECT_WORKERS", 4), 1, 32),
		matchWorkers:   clamp(envInt("S3_EVENT_MATCH_WORKERS", 8), 1, 64),
		denied:         newDeniedTracker(),
		ai:             newAISummarizer(),
		config: RuntimeConfig{
			Enabled:          true,
			QueueURL:         queueURL,
			BatchSize:        int32(clamp(envInt("S3_EVENT_SQS_MAX_MESSAGES", 10), 1, 10)),
			WaitTime:         int32(clamp(envInt("S3_EVENT_SQS_WAIT_SECONDS", 20), 0, 20)),
			Visibility:       int32(clamp(envInt("S3_EVENT_SQS_VISIBILITY_TIMEOUT", defaultS3EventVisibilitySeconds), 0, 43200)),
			MaxNotifyAgeHour: clamp(envInt("SOC_MAX_NOTIFY_AGE_HOURS", 6), 1, 24*14),
			DigestMinutes:    clamp(envInt("SOC_DIGEST_MINUTES", 60), 5, 24*60),
		},
	}

	consumer.baseline = newBaselineTracker(pgBaselineStore{c: consumer})
	if err := consumer.ensureSchema(ctx); err != nil {
		log.Fatalf("%v", err)
	}
	if err := consumer.reloadRuntimeConfig(ctx); err != nil {
		log.Fatalf("initial config load failed: %v", err)
	}
	go consumer.heartbeatLoop(ctx)
	go consumer.notifierLoop(ctx)
	go ec2Ranges.runRefresher(ctx)

	cfg := consumer.getRuntimeConfig()
	_ = consumer.updateWorkerStatus(context.Background(), "starting", fmt.Sprintf("enabled=%t queue=%s region=%s ai_summary=%t", cfg.Enabled, cfg.QueueURL, region, consumer.ai.enabled()))
	defer func() { _ = consumer.updateWorkerStatus(context.Background(), "stopped", "consumer stopped") }()

	log.Printf("s3 event ingest worker started queue=%s region=%s enabled=%t ai_summary=%t", cfg.QueueURL, region, cfg.Enabled, consumer.ai.enabled())
	if err := consumer.Run(ctx); err != nil && ctx.Err() == nil {
		log.Fatalf("consumer stopped with error: %v", err)
	}
	log.Printf("s3 event ingest worker stopped")
}

// ---------------------------------------------------------------------------
// SQS 消费

func (c *Consumer) Run(ctx context.Context) error {
	reloadTicker := time.NewTicker(30 * time.Second)
	defer reloadTicker.Stop()
	consecutiveErrors := 0

	for ctx.Err() == nil {
		select {
		case <-reloadTicker.C:
			if err := c.reloadRuntimeConfig(ctx); err != nil {
				log.Printf("reload runtime config failed: %v", err)
			}
		default:
		}

		cfg := c.getRuntimeConfig()
		if !cfg.Enabled {
			_ = c.updateWorkerStatus(ctx, "paused", "ingest.enabled=false")
			sleepWithContext(ctx, 5*time.Second)
			continue
		}

		status, message, err := c.runOnce(ctx, cfg)
		_ = c.updateWorkerStatus(ctx, status, message)
		if err != nil {
			consecutiveErrors++
			log.Printf("poll failed (%d): %v", consecutiveErrors, err)
			if consecutiveErrors >= 10 {
				return err
			}
			sleepWithContext(ctx, time.Duration(consecutiveErrors)*2*time.Second)
			continue
		}
		consecutiveErrors = 0
	}
	return ctx.Err()
}

func (c *Consumer) runOnce(ctx context.Context, cfg RuntimeConfig) (string, string, error) {
	resp, err := c.sqsClient.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{
		QueueUrl:            &cfg.QueueURL,
		MaxNumberOfMessages: cfg.BatchSize,
		WaitTimeSeconds:     cfg.WaitTime,
		VisibilityTimeout:   cfg.Visibility,
	})
	if err != nil {
		return "error", fmt.Sprintf("receive message failed: %v", err), fmt.Errorf("receive message: %w", err)
	}
	if len(resp.Messages) == 0 {
		return "running", c.statsMessage("idle"), nil
	}

	sem := make(chan struct{}, c.messageWorkers)
	var wg sync.WaitGroup
	var failed atomic.Int64
	for _, msg := range resp.Messages {
		wg.Add(1)
		sem <- struct{}{}
		go func(msg types.Message) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := c.handleMessage(ctx, msg, cfg); err != nil {
				failed.Add(1)
				log.Printf("handle message failed (will retry via SQS) err=%v", err)
			}
		}(msg)
	}
	wg.Wait()
	return "running", c.statsMessage(fmt.Sprintf("batch=%d failed=%d", len(resp.Messages), failed.Load())), nil
}

func (c *Consumer) statsMessage(prefix string) string {
	return fmt.Sprintf("%s records=%d human=%d alerts=%d service_skipped=%d", prefix,
		c.stats.records.Load(), c.stats.human.Load(), c.stats.alerts.Load(), c.stats.skippedService.Load())
}

type s3EventMessage struct {
	Records []struct {
		EventSource string `json:"eventSource"`
		S3          struct {
			Bucket struct {
				Name string `json:"name"`
			} `json:"bucket"`
			Object struct {
				Key string `json:"key"`
			} `json:"object"`
		} `json:"s3"`
	} `json:"Records"`
}

func unwrapS3EventMessage(body string) (string, error) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return "", fmt.Errorf("empty message body")
	}
	var direct s3EventMessage
	if err := json.Unmarshal([]byte(trimmed), &direct); err == nil && len(direct.Records) > 0 {
		return trimmed, nil
	}
	// SNS 包装
	var wrapped struct {
		Message string `json:"Message"`
	}
	if err := json.Unmarshal([]byte(trimmed), &wrapped); err == nil && strings.TrimSpace(wrapped.Message) != "" {
		return wrapped.Message, nil
	}
	return trimmed, nil
}

func (c *Consumer) handleMessage(ctx context.Context, msg types.Message, cfg RuntimeConfig) error {
	body, err := unwrapS3EventMessage(deref(msg.Body))
	if err != nil {
		return err
	}
	var event s3EventMessage
	if err := json.Unmarshal([]byte(body), &event); err != nil {
		// 格式无法识别（例如 s3:TestEvent），删除避免反复重试
		log.Printf("drop unrecognized sqs message: %v", err)
		return c.deleteMessage(ctx, msg, cfg)
	}

	type objectRef struct{ bucket, key string }
	objects := []objectRef{}
	for _, record := range event.Records {
		if strings.TrimSpace(record.EventSource) != "aws:s3" {
			continue
		}
		bucket := strings.TrimSpace(record.S3.Bucket.Name)
		key := decodeS3ObjectKey(record.S3.Object.Key)
		if bucket == "" || key == "" || !shouldProcessCloudTrailObjectKey(key) {
			continue
		}
		objects = append(objects, objectRef{bucket, key})
	}

	sem := make(chan struct{}, c.objectWorkers)
	errs := make(chan error, len(objects))
	var wg sync.WaitGroup
	for _, obj := range objects {
		wg.Add(1)
		sem <- struct{}{}
		go func(obj objectRef) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := c.processObject(ctx, obj.bucket, obj.key, cfg); err != nil {
				errs <- fmt.Errorf("process s3 object %s/%s: %w", obj.bucket, obj.key, err)
			}
		}(obj)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		return err // 不删除消息，交给 SQS 重试；多次失败进入 DLQ
	}
	return c.deleteMessage(ctx, msg, cfg)
}

func (c *Consumer) deleteMessage(ctx context.Context, msg types.Message, cfg RuntimeConfig) error {
	_, err := c.sqsClient.DeleteMessage(ctx, &sqs.DeleteMessageInput{QueueUrl: &cfg.QueueURL, ReceiptHandle: msg.ReceiptHandle})
	if err != nil {
		return fmt.Errorf("delete sqs message: %w", err)
	}
	return nil
}

// processObject 流式解析 {"Records":[...]}，不把整个文件读进内存。
func (c *Consumer) processObject(ctx context.Context, bucket, key string, cfg RuntimeConfig) error {
	resp, err := c.s3Client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
	if err != nil {
		var nsk *s3types.NoSuchKey
		if errors.As(err, &nsk) {
			log.Printf("object gone, skip bucket=%s key=%s", bucket, key)
			return nil
		}
		return fmt.Errorf("get object: %w", err)
	}
	defer resp.Body.Close()

	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return fmt.Errorf("create gzip reader: %w", err)
	}
	defer gz.Close()

	jobs := make(chan json.RawMessage, c.matchWorkers*2)
	var firstErr error
	var errOnce sync.Once
	var wg sync.WaitGroup
	var total, alerts atomic.Int64
	for i := 0; i < c.matchWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for raw := range jobs {
				total.Add(1)
				alerted, err := c.handleRecord(ctx, raw, bucket, cfg)
				if err != nil {
					errOnce.Do(func() { firstErr = err })
					continue
				}
				if alerted {
					alerts.Add(1)
				}
			}
		}()
	}

	decodeErr := streamRecords(gz, func(raw json.RawMessage) bool {
		select {
		case jobs <- raw:
			return true
		case <-ctx.Done():
			return false
		}
	})
	close(jobs)
	wg.Wait()

	if decodeErr != nil {
		return fmt.Errorf("decode cloudtrail file: %w", decodeErr)
	}
	if firstErr != nil {
		return firstErr
	}
	if alerts.Load() > 0 {
		log.Printf("processed object key=%s records=%d alerts=%d", key, total.Load(), alerts.Load())
	}
	return nil
}

// streamRecords 逐条回调 Records 数组中的元素。
func streamRecords(r io.Reader, fn func(json.RawMessage) bool) error {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("expected object start")
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		if k, _ := keyTok.(string); k != "Records" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return err
			}
			continue
		}
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); !ok || d != '[' {
			return fmt.Errorf("expected Records array")
		}
		for dec.More() {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return err
			}
			if !fn(raw) {
				return context.Canceled
			}
		}
		if _, err := dec.Token(); err != nil { // ']'
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// 单条记录处理

func (c *Consumer) handleRecord(ctx context.Context, raw json.RawMessage, bucket string, cfg RuntimeConfig) (bool, error) {
	c.stats.records.Add(1)
	var rec cloudTrailRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		log.Printf("skip invalid cloudtrail record: %v", err)
		return false, nil
	}
	if strings.TrimSpace(rec.EventID) == "" {
		return false, nil
	}
	if ro := parseCloudTrailReadOnly(rec.ReadOnly); ro != nil && *ro {
		return false, nil // Trail 已改为只写；这里再保险一次
	}

	detect := c.getDetectConfig()
	actor := classifyActor(&rec, detect)
	if actor.Class == ActorService {
		c.stats.skippedService.Add(1)
		return false, nil
	}
	if !shouldProcessTarget(cfg.Targets, rec.RecipientAccountID, rec.AWSRegion) {
		return false, nil
	}

	envelope, err := buildEnvelope(raw, &rec, bucket)
	if err != nil {
		log.Printf("skip cloudtrail record event_id=%s: %v", rec.EventID, err)
		return false, nil
	}

	in := newDetectInput(&rec, actor, detect)
	detections := detectRisks(in)
	detections = append(detections, detectSignals(in, c.denied)...)
	if extra, err := c.baseline.check(ctx, &rec, actor, detect); err != nil {
		logBaselineError(err)
	} else {
		detections = append(detections, extra...)
	}
	detections = detect.Policy.apply(detections)

	// 人为操作 + 来源 IP 不在可信列表：命中风险时升一级
	if len(detections) > 0 && actor.Class.IsHuman() && detect.trustedConfigured() && !detect.ipTrusted(rec.SourceIPAddress) &&
		detect.Policy.enabled("context.untrusted_ip") {
		for i := range detections {
			detections[i].Severity = upgrade(detections[i].Severity)
		}
		detections = append(detections, Detection{Key: "context.untrusted_ip", Title: "来源 IP 不在可信列表", Severity: "low", Detail: "来源 IP: " + rec.SourceIPAddress})
	}

	// 控制台自定义规则
	var matchedRule *Rule
	if rule := c.getRuleCache().bestRule(envelope); rule != nil {
		cooldown := false
		if rule.CooldownSeconds > 0 {
			if cooldown, err = c.isCooldownHit(ctx, envelope, *rule); err != nil {
				return false, fmt.Errorf("check cooldown: %w", err)
			}
		}
		if !cooldown {
			matchedRule = rule
			detections = append(detections, Detection{Key: fmt.Sprintf("rule.%d", rule.ID), Title: rule.RuleName, Severity: nonEmpty(rule.Severity, "medium")})
		}
	}

	severity, titles, keys, detail := summarize(detections)

	if actor.Class.IsHuman() {
		c.stats.human.Add(1)
		if err := c.insertHumanActivity(ctx, envelope, &rec, actor, severity, keys); err != nil {
			return false, fmt.Errorf("insert human activity: %w", err)
		}
	}
	if len(detections) == 0 {
		return false, nil
	}

	status := "digest"
	if severityRank[severity] >= severityRank["high"] &&
		time.Since(envelope.Event.EventTime) <= time.Duration(cfg.MaxNotifyAgeHour)*time.Hour {
		status = "queued"
	}
	inserted, err := c.insertAlertEvent(ctx, envelope, alertInsert{
		Severity: severity, Status: status, Titles: titles, Keys: keys, Detail: detail, Rule: matchedRule, Actor: actor,
	})
	if err != nil {
		return false, fmt.Errorf("insert alert event: %w", err)
	}
	if inserted {
		c.stats.alerts.Add(1)
	}
	return inserted, nil
}

// ---------------------------------------------------------------------------
// 运行时配置（app_settings 优先，其次环境变量）

func (c *Consumer) getRuntimeConfig() RuntimeConfig {
	c.configMu.RLock()
	defer c.configMu.RUnlock()
	cfg := c.config
	cfg.Targets = cloneTargets(c.config.Targets)
	return cfg
}

func (c *Consumer) getDetectConfig() *DetectConfig {
	c.configMu.RLock()
	defer c.configMu.RUnlock()
	return c.detect
}

func (c *Consumer) getRuleCache() ruleCache {
	c.configMu.RLock()
	defer c.configMu.RUnlock()
	return c.rules
}

func (c *Consumer) reloadRuntimeConfig(ctx context.Context) error {
	current := c.getRuntimeConfig()
	cfg := RuntimeConfig{
		Enabled:          c.getBoolSetting(ctx, "ingest.enabled", current.Enabled),
		QueueURL:         nonEmpty(c.getStringSetting(ctx, "ingest.queueUrl", current.QueueURL), current.QueueURL),
		BatchSize:        int32(clamp(c.getIntSetting(ctx, "ingest.maxMessages", int(current.BatchSize)), 1, 10)),
		WaitTime:         int32(clamp(c.getIntSetting(ctx, "ingest.waitSeconds", int(current.WaitTime)), 0, 20)),
		Visibility:       int32(clamp(c.getIntSetting(ctx, "ingest.visibilityTimeout", int(current.Visibility)), 0, 43200)),
		Targets:          c.getJSONSettingTargets(ctx, "ingest.targets", current.Targets),
		MaxNotifyAgeHour: clamp(c.getIntSetting(ctx, "soc.notify.maxEventAgeHours", current.MaxNotifyAgeHour), 1, 24*14),
		DigestMinutes:    clamp(c.getIntSetting(ctx, "soc.notify.digestMinutes", current.DigestMinutes), 5, 24*60),
	}

	trusted := append(splitList(envOrDefault("SOC_TRUSTED_CIDRS", "")), c.getJSONStringList(ctx, "soc.trustedCidrs")...)
	automation := append([]string{}, defaultAutomationPatterns...)
	automation = append(automation, splitList(envOrDefault("SOC_AUTOMATION_PATTERNS", ""))...)
	automation = append(automation, c.getJSONStringList(ctx, "soc.automationPatterns")...)

	known, err := c.loadKnownAccounts(ctx)
	if err != nil {
		log.Printf("load aws_accounts failed: %v", err)
		if prev := c.getDetectConfig(); prev != nil {
			known = prev.KnownAccounts
		}
	}
	detect := &DetectConfig{
		TrustedNets:        parseCIDRs(trusted),
		Automation:         compilePatterns(automation),
		HumanRoles:         compilePatterns(c.getJSONStringList(ctx, "soc.humanRolePatterns")),
		Policy:             c.loadDetectionPolicy(ctx),
		KnownAccounts:      known,
		AccessDeniedLimit:  clamp(c.getIntSetting(ctx, "soc.accessDenied.threshold", envInt("SOC_ACCESS_DENIED_THRESHOLD", 15)), 0, 10000),
		AccessDeniedWindow: time.Duration(clamp(c.getIntSetting(ctx, "soc.accessDenied.windowMinutes", 10), 1, 1440)) * time.Minute,
		BaselineLearning:   time.Duration(clamp(c.getIntSetting(ctx, "soc.baseline.learningDays", 3), 0, 60)) * 24 * time.Hour,
	}

	c.ai.configure(buildAIConfig(
		c.getBoolSetting(ctx, "ai.cloudflare.enabled", false),
		c.getStringSetting(ctx, "ai.cloudflare.accountId", ""),
		c.getStringSetting(ctx, "ai.cloudflare.gatewayId", ""),
		c.getStringSetting(ctx, "ai.cloudflare.apiToken", ""),
		c.getStringSetting(ctx, "ai.cloudflare.model", ""),
		c.getStringSetting(ctx, "ai.cloudflare.systemPrompt", ""),
		c.getIntSetting(ctx, "ai.cloudflare.timeoutMs", 15000),
	))

	rules, err := c.loadRuleCache(ctx)
	if err != nil {
		if c.getRuleCache() == nil {
			return fmt.Errorf("load alert rules: %w", err)
		}
		log.Printf("reload alert rules failed, keep previous: %v", err)
		rules = c.getRuleCache()
	}

	c.configMu.Lock()
	c.config = cfg
	c.detect = detect
	c.rules = rules
	c.configMu.Unlock()
	return nil
}

func (c *Consumer) heartbeatLoop(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			status := "running"
			if !c.getRuntimeConfig().Enabled {
				status = "paused"
			}
			_ = c.updateWorkerStatus(context.Background(), status, c.statsMessage("heartbeat"))
		}
	}
}

func (c *Consumer) getStringSetting(ctx context.Context, key, fallback string) string {
	var value *string
	err := c.db.QueryRow(ctx, `SELECT setting_value FROM app_settings WHERE setting_key = $1`, key).Scan(&value)
	if err != nil || value == nil || strings.TrimSpace(*value) == "" {
		return fallback
	}
	return strings.TrimSpace(*value)
}

func (c *Consumer) getBoolSetting(ctx context.Context, key string, fallback bool) bool {
	switch strings.ToLower(c.getStringSetting(ctx, key, strconv.FormatBool(fallback))) {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	default:
		return fallback
	}
}

func (c *Consumer) getIntSetting(ctx context.Context, key string, fallback int) int {
	return envIntFromString(c.getStringSetting(ctx, key, strconv.Itoa(fallback)), fallback)
}

// getJSONStringList 接受 JSON 数组，或逗号/换行分隔的文本。
func (c *Consumer) getJSONStringList(ctx context.Context, key string) []string {
	raw := c.getStringSetting(ctx, key, "")
	if raw == "" {
		return nil
	}
	var values []string
	if err := json.Unmarshal([]byte(raw), &values); err == nil {
		return values
	}
	return splitList(raw)
}

func (c *Consumer) getJSONSettingTargets(ctx context.Context, key string, fallback []TargetScope) []TargetScope {
	raw := c.getStringSetting(ctx, key, "")
	if raw == "" {
		return cloneTargets(fallback)
	}
	var values []TargetScope
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return cloneTargets(fallback)
	}
	return normalizeTargets(values)
}

func splitList(raw string) []string {
	out := []string{}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
