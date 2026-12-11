package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// 通知由数据库驱动：handleRecord 只负责写入 alert_events（queued / digest），
// notifier 循环用 FOR UPDATE SKIP LOCKED 认领后合并发送，支持多副本、重启不丢。

type NotificationChannel struct {
	ID          int64
	ChannelName string
	ChannelType string
	BotToken    string
	ChatID      string
}

type queuedAlert struct {
	ID          int64
	ChannelID   sql.NullInt64
	Severity    string
	AccountID   string
	Region      string
	EventSource string
	EventName   string
	ActorClass  string
	Principal   string
	UserARN     string
	SourceIP    string
	ResType     string
	ResID       string
	Title       string
	Detail      string
	EventTime   time.Time
}

const telegramMaxText = 3800

var httpClient = &http.Client{Timeout: 20 * time.Second}

func (c *Consumer) notifierLoop(ctx context.Context) {
	instant := time.NewTicker(20 * time.Second)
	defer instant.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-instant.C:
		}
		cfg := c.getRuntimeConfig()
		if err := c.flushAlerts(ctx, "queued", false); err != nil {
			log.Printf("flush instant alerts failed: %v", err)
		}
		// 以数据库里最早一条待汇总告警的入库时间判断，重启 worker 不会重置计时
		if c.digestDue(ctx, time.Duration(cfg.DigestMinutes)*time.Minute) {
			if err := c.flushAlerts(ctx, "digest", true); err != nil {
				log.Printf("flush digest failed: %v", err)
			}
		}
	}
}

func (c *Consumer) digestDue(ctx context.Context, every time.Duration) bool {
	var oldest *time.Time
	if err := c.db.QueryRow(ctx, `SELECT MIN(created_at) FROM alert_events WHERE alert_status = 'digest'`).Scan(&oldest); err != nil {
		log.Printf("check digest due failed: %v", err)
		return false
	}
	return oldest != nil && time.Since(*oldest) >= every
}

func (c *Consumer) flushAlerts(ctx context.Context, status string, digest bool) error {
	// 认领超时（进程中途退出）的记录重新入队
	_, _ = c.db.Exec(ctx, `
UPDATE alert_events SET alert_status = CASE WHEN severity IN ('high','critical') THEN 'queued' ELSE 'digest' END
WHERE alert_status = 'sending' AND notify_claimed_at < NOW() - INTERVAL '15 minutes'`)

	limit := 40
	if digest {
		limit = 500
	}
	for round := 0; round < 20; round++ {
		alerts, err := c.claimAlerts(ctx, status, limit)
		if err != nil {
			return err
		}
		if len(alerts) == 0 {
			return nil
		}
		byChannel := map[int64][]queuedAlert{}
		for _, a := range alerts {
			if !a.ChannelID.Valid {
				c.markAlerts(ctx, []queuedAlert{a}, "pending", "no_notification_channel")
				continue
			}
			byChannel[a.ChannelID.Int64] = append(byChannel[a.ChannelID.Int64], a)
		}
		for channelID, items := range byChannel {
			channel, err := c.loadChannel(ctx, channelID)
			if err != nil || channel == nil {
				c.markAlerts(ctx, items, "notify_failed", fmt.Sprintf("load channel %d: %v", channelID, err))
				continue
			}
			var text []string
			if digest {
				text = c.formatDigest(items)
			} else {
				text = c.formatInstant(ctx, items)
			}
			if err := c.sendTelegramChunks(ctx, *channel, text); err != nil {
				var rl *rateLimitError
				if asRateLimit(err, &rl) {
					c.markAlerts(ctx, items, status, "")
					log.Printf("telegram rate limited, retry after %s", rl.retryAfter)
					sleepWithContext(ctx, rl.retryAfter)
					continue
				}
				c.markAlerts(ctx, items, "notify_failed", err.Error())
				continue
			}
			c.markAlerts(ctx, items, "sent", "")
		}
		if len(alerts) < limit {
			return nil
		}
	}
	return nil
}

func (c *Consumer) claimAlerts(ctx context.Context, status string, limit int) ([]queuedAlert, error) {
	rows, err := c.db.Query(ctx, `
UPDATE alert_events SET alert_status = 'sending', notify_claimed_at = NOW()
WHERE id IN (
  SELECT id FROM alert_events WHERE alert_status = $1 ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED
)
RETURNING id, notification_channel_id, severity, account_id, COALESCE(region_code,''), COALESCE(event_source,''),
          event_name, COALESCE(actor_class,''), COALESCE(actor_principal,''), COALESCE(user_arn,''),
          COALESCE(source_ip,''), COALESCE(resource_type,''), COALESCE(resource_id,''),
          COALESCE(matched_rule_name_snapshot,''), COALESCE(detection_detail,''), event_time`, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []queuedAlert{}
	for rows.Next() {
		var a queuedAlert
		if err := rows.Scan(&a.ID, &a.ChannelID, &a.Severity, &a.AccountID, &a.Region, &a.EventSource, &a.EventName,
			&a.ActorClass, &a.Principal, &a.UserARN, &a.SourceIP, &a.ResType, &a.ResID, &a.Title, &a.Detail, &a.EventTime); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, rows.Err()
}

func (c *Consumer) markAlerts(ctx context.Context, items []queuedAlert, status, errText string) {
	ids := make([]int64, 0, len(items))
	for _, a := range items {
		ids = append(ids, a.ID)
	}
	var notifiedAt any
	if status == "sent" {
		notifiedAt = time.Now().UTC()
	}
	_, err := c.db.Exec(context.Background(), `
UPDATE alert_events SET alert_status = $2, notified_at = COALESCE($3, notified_at), notification_error = $4
WHERE id = ANY($1)`, ids, status, notifiedAt, nullIfEmpty(errText))
	if err != nil {
		log.Printf("mark alerts %v as %s failed: %v", ids, status, err)
	}
}

func (c *Consumer) loadChannel(ctx context.Context, id int64) (*NotificationChannel, error) {
	var ch NotificationChannel
	var botToken, chatID sql.NullString
	err := c.db.QueryRow(ctx, `SELECT id, channel_name, channel_type, bot_token, chat_id FROM notification_channels WHERE id = $1`, id).
		Scan(&ch.ID, &ch.ChannelName, &ch.ChannelType, &botToken, &chatID)
	if err != nil {
		return nil, err
	}
	ch.BotToken = botToken.String
	ch.ChatID = chatID.String
	return &ch, nil
}

// ---------------------------------------------------------------------------
// 消息格式

var severityIcon = map[string]string{"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}

var actorClassLabel = map[string]string{
	"sso": "SSO", "root": "ROOT", "iam_user": "IAM用户(AK)", "machine": "未登记角色", "automation": "自动化",
}

func (c *Consumer) accountLabel(id string) string {
	cfg := c.getDetectConfig()
	if cfg != nil {
		if name := cfg.KnownAccounts[id]; name != "" {
			return fmt.Sprintf("%s(%s)", name, id)
		}
	}
	return id
}

func (c *Consumer) formatAlertLine(a queuedAlert) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s [%s] %s\n", severityIcon[a.Severity], a.Severity, nonEmpty(a.Title, a.EventName))
	fmt.Fprintf(&b, "操作人: %s（%s）\n", nonEmpty(a.Principal, a.UserARN), nonEmpty(actorClassLabel[a.ActorClass], a.ActorClass))
	fmt.Fprintf(&b, "账户: %s / %s\n", c.accountLabel(a.AccountID), nonEmpty(a.Region, "-"))
	action := strings.TrimSuffix(a.EventSource, ".amazonaws.com") + ":" + a.EventName
	if a.ResID != "" {
		action += " → " + a.ResID
	}
	fmt.Fprintf(&b, "动作: %s\n", action)
	fmt.Fprintf(&b, "来源: %s  时间: %s", nonEmpty(a.SourceIP, "-"), a.EventTime.UTC().Format("2006-01-02 15:04 UTC"))
	if a.Detail != "" {
		fmt.Fprintf(&b, "\n说明: %s", a.Detail)
	}
	return b.String()
}

func (c *Consumer) formatInstant(ctx context.Context, items []queuedAlert) []string {
	lines := make([]string, 0, len(items))
	for _, a := range items {
		lines = append(lines, c.formatAlertLine(a))
	}
	header := "🚨 SOC 高风险操作"
	if len(items) > 1 {
		header = fmt.Sprintf("🚨 SOC 高风险操作（%d 条）", len(items))
	}
	if summary := c.ai.summarize(ctx, lines); summary != "" {
		header += "\n🤖 " + summary
	}
	return chunkMessages(header, lines)
}

func (c *Consumer) formatDigest(items []queuedAlert) []string {
	bySev := map[string]int{}
	byPrincipal := map[string]int{}
	for _, a := range items {
		bySev[a.Severity]++
		byPrincipal[nonEmpty(a.Principal, a.UserARN)]++
	}
	type kv struct {
		k string
		v int
	}
	top := []kv{}
	for k, v := range byPrincipal {
		top = append(top, kv{k, v})
	}
	sort.Slice(top, func(i, j int) bool { return top[i].v > top[j].v })
	var head strings.Builder
	fmt.Fprintf(&head, "📋 SOC 汇总：%d 条（高 %d / 中 %d / 低 %d）", len(items), bySev["high"]+bySev["critical"], bySev["medium"], bySev["low"])
	head.WriteString("\n按操作人：")
	for i, item := range top {
		if i >= 10 {
			head.WriteString(" …")
			break
		}
		fmt.Fprintf(&head, "\n  %s × %d", item.k, item.v)
	}
	lines := []string{}
	for i, a := range items {
		if i >= 40 {
			lines = append(lines, fmt.Sprintf("……其余 %d 条请在控制台查看", len(items)-40))
			break
		}
		lines = append(lines, fmt.Sprintf("%s %s | %s | %s %s:%s %s",
			severityIcon[a.Severity], a.EventTime.UTC().Format("01-02 15:04"), nonEmpty(a.Principal, a.UserARN),
			a.AccountID, strings.TrimSuffix(a.EventSource, ".amazonaws.com"), a.EventName, a.Title))
	}
	return chunkMessages(head.String(), lines)
}

func chunkMessages(header string, lines []string) []string {
	out := []string{}
	cur := header
	for _, l := range lines {
		if len(cur)+len(l)+2 > telegramMaxText {
			out = append(out, cur)
			cur = "（续）"
		}
		cur += "\n\n" + l
	}
	return append(out, cur)
}

// ---------------------------------------------------------------------------
// Telegram（全局限速：每个 chat 至少间隔 3 秒）

type rateLimitError struct{ retryAfter time.Duration }

func (e *rateLimitError) Error() string {
	return fmt.Sprintf("telegram 429, retry after %s", e.retryAfter)
}

func asRateLimit(err error, target **rateLimitError) bool {
	if rl, ok := err.(*rateLimitError); ok {
		*target = rl
		return true
	}
	return false
}

var (
	telegramMu   sync.Mutex
	telegramLast = map[string]time.Time{}
)

func (c *Consumer) sendTelegramChunks(ctx context.Context, ch NotificationChannel, chunks []string) error {
	if !strings.EqualFold(strings.TrimSpace(ch.ChannelType), "telegram") {
		return fmt.Errorf("unsupported channel type: %s", ch.ChannelType)
	}
	if strings.TrimSpace(ch.BotToken) == "" || strings.TrimSpace(ch.ChatID) == "" {
		return fmt.Errorf("telegram channel missing bot token or chat id")
	}
	for _, text := range chunks {
		telegramMu.Lock()
		wait := 3*time.Second - time.Since(telegramLast[ch.ChatID])
		telegramMu.Unlock()
		if wait > 0 {
			sleepWithContext(ctx, wait)
		}
		err := sendTelegram(ch, text)
		telegramMu.Lock()
		telegramLast[ch.ChatID] = time.Now()
		telegramMu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

func sendTelegram(ch NotificationChannel, text string) error {
	values := url.Values{}
	values.Set("chat_id", ch.ChatID)
	values.Set("text", text)
	values.Set("disable_web_page_preview", "true")
	resp, err := httpClient.PostForm(fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", ch.BotToken), values)
	if err != nil {
		return fmt.Errorf("telegram request failed: %s", redactToken(err.Error(), ch.BotToken))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusTooManyRequests {
		var payload struct {
			Parameters struct {
				RetryAfter int `json:"retry_after"`
			} `json:"parameters"`
		}
		_ = json.Unmarshal(body, &payload)
		retry := time.Duration(payload.Parameters.RetryAfter) * time.Second
		if retry <= 0 {
			retry = 30 * time.Second
		}
		return &rateLimitError{retryAfter: retry}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telegram http %d: %s", resp.StatusCode, truncate(string(body), 300))
	}
	return nil
}

func redactToken(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, "***")
}

// ---------------------------------------------------------------------------
// 可选：AI 摘要（OpenAI 兼容接口，例如 Cloudflare AI Gateway 的 /compat/chat/completions）。
// 只做摘要，不决定是否告警；失败时直接用模板，连续失败会熔断 10 分钟。

type aiConfig struct {
	URL, Token, GatewayToken, Model, SystemPrompt string
	Timeout                                       time.Duration
}

type aiSummarizer struct {
	mu        sync.Mutex
	cfg       aiConfig
	failures  int
	openUntil time.Time
}

const defaultAISystemPrompt = "你是云安全审计助手。根据给出的 AWS 高风险操作告警，用不超过 3 句中文概括：谁做了什么、最需要先核实哪一条、为什么。不要编造告警里没有的信息。"

func newAISummarizer() *aiSummarizer { return &aiSummarizer{} }

// configure 由 reloadRuntimeConfig 调用。环境变量 AI_SUMMARY_URL 优先；否则用 app_settings 里的 ai.cloudflare.*：
// 填了 gatewayId → https://gateway.ai.cloudflare.com/v1/{account}/{gateway}/compat/chat/completions（模型需带 workers-ai/ 前缀）
// 没填 gatewayId → https://api.cloudflare.com/client/v4/accounts/{account}/ai/v1/chat/completions（Workers AI 直连）
func (s *aiSummarizer) configure(c aiConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.Timeout <= 0 {
		c.Timeout = 15 * time.Second
	}
	if strings.TrimSpace(c.SystemPrompt) == "" {
		c.SystemPrompt = defaultAISystemPrompt
	}
	if s.cfg.URL != c.URL || s.cfg.Model != c.Model || s.cfg.Token != c.Token {
		s.failures = 0
		s.openUntil = time.Time{}
	}
	s.cfg = c
}

func buildAIConfig(enabled bool, accountID, gatewayID, token, model, prompt string, timeoutMs int) aiConfig {
	if url := strings.TrimSpace(envOrDefault("AI_SUMMARY_URL", "")); url != "" {
		return aiConfig{
			URL: url, Model: envOrDefault("AI_SUMMARY_MODEL", model),
			Token: envOrDefault("AI_SUMMARY_TOKEN", token), GatewayToken: envOrDefault("AI_GATEWAY_TOKEN", ""),
			SystemPrompt: prompt, Timeout: time.Duration(timeoutMs) * time.Millisecond,
		}
	}
	accountID, gatewayID, model = strings.TrimSpace(accountID), strings.TrimSpace(gatewayID), strings.TrimSpace(model)
	if !enabled || accountID == "" || model == "" || strings.TrimSpace(token) == "" {
		return aiConfig{}
	}
	c := aiConfig{Token: strings.TrimSpace(token), SystemPrompt: prompt, Timeout: time.Duration(timeoutMs) * time.Millisecond}
	bare := strings.TrimPrefix(model, "workers-ai/")
	if gatewayID != "" {
		c.URL = fmt.Sprintf("https://gateway.ai.cloudflare.com/v1/%s/%s/compat/chat/completions", accountID, gatewayID)
		c.Model = "workers-ai/" + bare
		c.GatewayToken = envOrDefault("AI_GATEWAY_TOKEN", "")
	} else {
		c.URL = fmt.Sprintf("https://api.cloudflare.com/client/v4/accounts/%s/ai/v1/chat/completions", accountID)
		c.Model = bare
	}
	return c
}

func (s *aiSummarizer) enabled() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.URL != "" && s.cfg.Model != ""
}

func (s *aiSummarizer) summarize(ctx context.Context, lines []string) string {
	if !s.enabled() || len(lines) == 0 {
		return ""
	}
	s.mu.Lock()
	if time.Now().Before(s.openUntil) {
		s.mu.Unlock()
		return ""
	}
	cfg := s.cfg
	s.mu.Unlock()

	payload := map[string]any{
		"model": cfg.Model,
		"messages": []map[string]string{
			{"role": "system", "content": cfg.SystemPrompt},
			{"role": "user", "content": truncate(strings.Join(lines, "\n\n"), 12000)},
		},
		"max_tokens":  800,
		"temperature": 0.2,
	}
	if strings.Contains(cfg.URL, "cloudflare.com") {
		// Qwen3 等推理模型默认先「思考」，会把 token 用光导致 content 为空；摘要场景关掉即可
		payload["chat_template_kwargs"] = map[string]any{"enable_thinking": false}
	}
	body, _ := json.Marshal(payload)
	reqCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	if cfg.GatewayToken != "" {
		req.Header.Set("cf-aig-authorization", "Bearer "+cfg.GatewayToken)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		s.fail(redactToken(err.Error(), cfg.Token))
		return ""
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.fail(fmt.Sprintf("http %d: %s", resp.StatusCode, truncate(string(raw), 300)))
		return ""
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Choices) == 0 {
		s.fail("unexpected response: " + truncate(string(raw), 200))
		return ""
	}
	s.mu.Lock()
	s.failures = 0
	s.mu.Unlock()
	return cleanAIText(parsed.Choices[0].Message.Content)
}

// cleanAIText 去掉推理模型（如 qwen3）输出的 <think>…</think> 段落。
func cleanAIText(text string) string {
	if i := strings.Index(text, "</think>"); i >= 0 {
		text = text[i+len("</think>"):]
	}
	return strings.TrimSpace(text)
}

func (s *aiSummarizer) fail(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures++
	log.Printf("ai summary failed (%d): %s", s.failures, reason)
	if s.failures >= 3 {
		s.openUntil = time.Now().Add(10 * time.Minute)
		s.failures = 0
		log.Printf("ai summary circuit open until %s", s.openUntil.Format(time.RFC3339))
	}
}
