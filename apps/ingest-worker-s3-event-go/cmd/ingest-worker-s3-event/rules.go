package main

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Rule 是用户在控制台里配置的 alert_rules（与内置检测并存）。
type Rule struct {
	ID                  int64
	RuleName            string
	AccountID           string
	RegionCode          string
	EventSource         string
	EventName           string
	ResourceType        string
	ResourcePattern     string
	UserArnPattern      string
	SourceIPPattern     string
	Severity            string
	CooldownSeconds     int
	NotificationRouteID *int64
	compiledResource    []*regexp.Regexp
	compiledUserArn     []*regexp.Regexp
	compiledSourceIP    []*regexp.Regexp
}

// ruleCache 按 eventSource|eventName 索引，定期整体刷新，避免每条事件查库。
type ruleCache map[string][]Rule

func ruleCacheKey(source, name string) string {
	return strings.ToLower(strings.TrimSpace(source)) + "|" + strings.TrimSpace(name)
}

func (c *Consumer) loadRuleCache(ctx context.Context) (ruleCache, error) {
	rows, err := c.db.Query(ctx, `
SELECT id, rule_name, account_id, region_code, event_source, event_name, resource_type,
       resource_pattern, user_arn_pattern, source_ip_pattern, severity, cooldown_seconds, notification_route_id
FROM alert_rules
WHERE enabled = TRUE
ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cache := ruleCache{}
	for rows.Next() {
		var rule Rule
		var regionCode, resourceType, resourcePattern, userArnPattern, sourceIPPattern, severity sql.NullString
		var notificationRouteID sql.NullInt64
		if err := rows.Scan(
			&rule.ID, &rule.RuleName, &rule.AccountID, &regionCode, &rule.EventSource, &rule.EventName,
			&resourceType, &resourcePattern, &userArnPattern, &sourceIPPattern, &severity,
			&rule.CooldownSeconds, &notificationRouteID,
		); err != nil {
			return nil, err
		}
		rule.RegionCode = regionCode.String
		rule.ResourceType = resourceType.String
		rule.ResourcePattern = resourcePattern.String
		rule.UserArnPattern = userArnPattern.String
		rule.SourceIPPattern = sourceIPPattern.String
		rule.Severity = severity.String
		if notificationRouteID.Valid {
			value := notificationRouteID.Int64
			rule.NotificationRouteID = &value
		}
		if rule.compiledResource, err = compileWildcardList(rule.ResourcePattern); err != nil {
			return nil, fmt.Errorf("compile resource pattern for rule %d: %w", rule.ID, err)
		}
		if rule.compiledUserArn, err = compileWildcardList(rule.UserArnPattern); err != nil {
			return nil, fmt.Errorf("compile user arn pattern for rule %d: %w", rule.ID, err)
		}
		if rule.compiledSourceIP, err = compileWildcardList(rule.SourceIPPattern); err != nil {
			return nil, fmt.Errorf("compile source ip pattern for rule %d: %w", rule.ID, err)
		}
		key := ruleCacheKey(rule.EventSource, rule.EventName)
		cache[key] = append(cache[key], rule)
	}
	return cache, rows.Err()
}

// bestRule 返回命中的最具体的一条规则。
func (rc ruleCache) bestRule(e CloudTrailEnvelope) *Rule {
	candidates := rc[ruleCacheKey(e.Event.EventSource, e.Event.EventName)]
	matched := []Rule{}
	for _, rule := range candidates {
		if rule.AccountID != "*" && strings.TrimSpace(rule.AccountID) != e.AWS.AccountID {
			continue
		}
		if ruleMatches(rule, e) {
			matched = append(matched, rule)
		}
	}
	if len(matched) == 0 {
		return nil
	}
	sort.SliceStable(matched, func(i, j int) bool {
		return ruleSpecificity(matched[i]) > ruleSpecificity(matched[j])
	})
	return &matched[0]
}

func ruleMatches(rule Rule, e CloudTrailEnvelope) bool {
	if !stringEquals(rule.RegionCode, e.AWS.Region) {
		return false
	}
	if !stringEquals(rule.ResourceType, e.Resource.ResourceType) {
		return false
	}
	if !matchCompiled(e.Resource.ResourceID, rule.compiledResource) && !matchCompiled(e.Resource.ResourceName, rule.compiledResource) {
		return false
	}
	if !matchCompiled(e.Actor.ARN, rule.compiledUserArn) {
		return false
	}
	if !matchCompiled(e.Network.SourceIP, rule.compiledSourceIP) {
		return false
	}
	return true
}

func ruleSpecificity(rule Rule) int {
	score := 0
	if nonWildcard(rule.AccountID) {
		score += 1
	}
	if nonWildcard(rule.RegionCode) {
		score += 2
	}
	if nonWildcard(rule.ResourceType) {
		score += 2
	}
	if strings.TrimSpace(rule.ResourcePattern) != "" {
		score += 4
	}
	if strings.TrimSpace(rule.UserArnPattern) != "" {
		score += 2
	}
	if strings.TrimSpace(rule.SourceIPPattern) != "" {
		score += 1
	}
	return score
}

func compileWildcardList(pattern string) ([]*regexp.Regexp, error) {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return nil, nil
	}
	parts := strings.FieldsFunc(pattern, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ','
	})
	compiled := make([]*regexp.Regexp, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		re, err := regexp.Compile("(?i)^" + wildcardToRegex(part) + "$")
		if err != nil {
			return nil, err
		}
		compiled = append(compiled, re)
	}
	return compiled, nil
}

func wildcardToRegex(pattern string) string {
	var b strings.Builder
	for _, r := range pattern {
		if r == '*' {
			b.WriteString(".*")
			continue
		}
		b.WriteString(regexp.QuoteMeta(string(r)))
	}
	return b.String()
}

func matchCompiled(value string, patterns []*regexp.Regexp) bool {
	if len(patterns) == 0 {
		return true
	}
	if strings.TrimSpace(value) == "" {
		return false
	}
	for _, re := range patterns {
		if re.MatchString(value) {
			return true
		}
	}
	return false
}

func stringEquals(ruleValue, eventValue string) bool {
	ruleValue = strings.TrimSpace(ruleValue)
	if ruleValue == "" || ruleValue == "*" {
		return true
	}
	return strings.EqualFold(ruleValue, strings.TrimSpace(eventValue))
}

func nonWildcard(value string) bool {
	value = strings.TrimSpace(value)
	return value != "" && value != "*"
}

func (c *Consumer) isCooldownHit(ctx context.Context, e CloudTrailEnvelope, rule Rule) (bool, error) {
	const q = `
SELECT 1
FROM alert_events
WHERE matched_rule_id = $1
  AND account_id = $2
  AND event_name = $3
  AND COALESCE(resource_id, '') = COALESCE($4, '')
  AND event_time >= $5
LIMIT 1`
	var exists int
	since := e.Event.EventTime.Add(-time.Duration(rule.CooldownSeconds) * time.Second)
	err := c.db.QueryRow(ctx, q, rule.ID, e.AWS.AccountID, e.Event.EventName, nullIfEmpty(e.Resource.ResourceID), since).Scan(&exists)
	if err == pgx.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func ruleSnapshotJSON(rule Rule) string {
	return fmt.Sprintf(`{"id":%d,"rule_name":%q,"account_id":%q,"region_code":%q,"event_source":%q,"event_name":%q,"resource_type":%q,"resource_pattern":%q,"user_arn_pattern":%q,"source_ip_pattern":%q,"severity":%q,"cooldown_seconds":%d,"notification_route_id":%s}`,
		rule.ID, rule.RuleName, rule.AccountID, rule.RegionCode, rule.EventSource, rule.EventName,
		rule.ResourceType, rule.ResourcePattern, rule.UserArnPattern, rule.SourceIPPattern, rule.Severity,
		rule.CooldownSeconds, nullJSONInt64(rule.NotificationRouteID),
	)
}

func nullJSONInt64(value *int64) string {
	if value == nil {
		return "null"
	}
	return strconv.FormatInt(*value, 10)
}
