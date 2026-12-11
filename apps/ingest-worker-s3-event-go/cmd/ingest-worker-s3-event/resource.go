package main

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

func inferPartition(record cloudTrailRecord) string {
	for _, arn := range []string{record.UserIdentity.ARN} {
		if value := partitionFromARN(arn); value != "" {
			return value
		}
	}
	for _, resource := range record.Resources {
		if value := partitionFromARN(resource.ARN); value != "" {
			return value
		}
	}
	return "aws"
}

func inferResourceARN(record cloudTrailRecord, resourceID string) string {
	if looksLikeARN(resourceID) {
		return resourceID
	}
	for _, resource := range record.Resources {
		if strings.TrimSpace(resource.ARN) != "" {
			return resource.ARN
		}
	}
	return ""
}

func partitionFromARN(arn string) string {
	parts := strings.Split(strings.TrimSpace(arn), ":")
	if len(parts) >= 2 && parts[0] == "arn" && strings.TrimSpace(parts[1]) != "" {
		return parts[1]
	}
	return ""
}

func extractResourceFromRequest(eventName, eventSource, requestParameters, responseElements string) (string, string) {
	request := parseJSONObject(requestParameters)
	response := parseJSONObject(responseElements)
	eventNameLower := strings.ToLower(strings.TrimSpace(eventName))
	eventSourceLower := strings.ToLower(strings.TrimSpace(eventSource))
	resourceType := inferResourceTypeFromRequest(eventName, eventSource, requestParameters, responseElements)

	if resourceType == "ec2-instance" {
		resourceID := firstNonEmpty(
			deepStringValue(request, "instanceId"),
			deepStringValue(response, "instanceId"),
			deepStringValue(request, "instancesSet", "instanceId"),
			deepStringValue(response, "instancesSet", "instanceId"),
		)
		return resourceID, resourceID
	}

	if resourceType == "security-group" {
		resourceID := firstNonEmpty(
			stringValue(request, "groupId"),
			stringValue(response, "groupId"),
			deepStringValue(request, "groupId"),
			deepStringValue(response, "groupId"),
			findFilterValue(request, "group-id"),
			stringValue(request, "groupName"),
		)
		resourceName := firstNonEmpty(
			stringValue(request, "groupName"),
			findFilterValue(request, "group-name"),
		)
		return resourceID, resourceName
	}

	if strings.HasPrefix(resourceType, "iam-") {
		return extractIAMResource(resourceType, request, response)
	}

	resourceID := firstNonEmpty(
		stringValue(request, "groupId"),
		stringValue(response, "groupId"),
		stringValue(request, "groupRuleId"),
		stringValue(response, "groupRuleId"),
		stringValue(request, "securityGroupRuleId"),
		stringValue(response, "securityGroupRuleId"),
		findFilterValue(request, "group-id"),
		findFilterValue(request, "ip-permission.group-id"),
		findFilterValue(request, "egress.ip-permission.group-id"),
		findFilterValue(request, "security-group-rule-id"),
		findFilterValue(request, "network-interface-id"),
		findFilterValue(request, "subnet-id"),
		findFilterValue(request, "vpc-id"),
		findFilterValue(request, "prefix-list-id"),
		stringValue(request, "roleArn"),
		stringValue(request, "roleName"),
		stringValue(response, "assumedRoleUser.arn"),
		stringValue(request, "vpcId"),
		stringValue(response, "vpcId"),
		stringValue(response, "networkInterface.networkInterfaceId"),
		stringValue(response, "networkInterfaceId"),
		stringValue(request, "networkInterfaceId"),
		stringValue(request, "allocationId"),
		stringValue(response, "allocationId"),
		stringValue(request, "publicIp"),
		stringValue(response, "publicIp"),
		stringValue(request, "instanceId"),
		stringValue(response, "instanceId"),
		stringValue(request, "subnetId"),
		stringValue(response, "subnetId"),
		stringValue(request, "bucketName"),
		stringValue(request, "userName"),
	)

	resourceName := firstNonEmpty(
		stringValue(request, "groupName"),
		findFilterValue(request, "group-name"),
		stringValue(request, "roleSessionName"),
		stringValue(request, "bucketName"),
		stringValue(request, "roleName"),
		stringValue(request, "userName"),
	)

	if resourceID == "" && strings.Contains(eventNameLower, "securitygroup") {
		resourceID = firstNonEmpty(stringValue(request, "groupName"), stringValue(response, "groupName"))
	}
	if resourceID == "" && eventSourceLower == "sts.amazonaws.com" && eventNameLower == "assumerole" {
		resourceID = firstNonEmpty(stringValue(request, "roleArn"), stringValue(response, "assumedRoleUser.arn"))
	}

	return resourceID, resourceName
}

func inferResourceTypeFromRequest(eventName, eventSource, requestParameters, responseElements string) string {
	request := parseJSONObject(requestParameters)
	response := parseJSONObject(responseElements)
	eventNameLower := strings.ToLower(strings.TrimSpace(eventName))
	eventSourceLower := strings.ToLower(strings.TrimSpace(eventSource))

	switch {
	case eventSourceLower == "ec2.amazonaws.com" && allowedEC2InstanceEvents[strings.TrimSpace(eventName)]:
		return "ec2-instance"
	case eventSourceLower == "ec2.amazonaws.com" && allowedSecurityGroupEvents[strings.TrimSpace(eventName)]:
		return "security-group"
	case eventSourceLower == "iam.amazonaws.com":
		return inferIAMResourceType(request, response, eventNameLower)
	case eventSourceLower == "sts.amazonaws.com" && eventNameLower == "assumerole":
		return "iam-role"
	case strings.Contains(eventNameLower, "securitygroup") || firstNonEmpty(
		stringValue(request, "groupId"),
		stringValue(response, "groupId"),
		findFilterValue(request, "group-id"),
		findFilterValue(request, "ip-permission.group-id"),
		findFilterValue(request, "egress.ip-permission.group-id"),
	) != "":
		return "security-group"
	case strings.Contains(eventNameLower, "securitygrouprules") || strings.Contains(eventNameLower, "securitygrouprule") || firstNonEmpty(
		stringValue(request, "groupRuleId"),
		stringValue(response, "groupRuleId"),
		stringValue(request, "securityGroupRuleId"),
		stringValue(response, "securityGroupRuleId"),
		findFilterValue(request, "security-group-rule-id"),
	) != "":
		return "security-group-rule"
	case strings.Contains(eventNameLower, "networkinterface") || firstNonEmpty(
		stringValue(response, "networkInterface.networkInterfaceId"),
		stringValue(response, "networkInterfaceId"),
		stringValue(request, "networkInterfaceId"),
		findFilterValue(request, "network-interface-id"),
	) != "":
		return "network-interface"
	case strings.Contains(eventNameLower, "address") || firstNonEmpty(
		stringValue(request, "allocationId"),
		stringValue(response, "allocationId"),
		stringValue(request, "publicIp"),
		stringValue(response, "publicIp"),
	) != "":
		return "elastic-ip"
	case strings.Contains(eventNameLower, "vpc") || firstNonEmpty(
		stringValue(request, "vpcId"),
		stringValue(response, "vpcId"),
		findFilterValue(request, "vpc-id"),
	) != "":
		return "vpc"
	case strings.Contains(eventNameLower, "subnet") || firstNonEmpty(
		stringValue(request, "subnetId"),
		stringValue(response, "subnetId"),
		findFilterValue(request, "subnet-id"),
	) != "":
		return "subnet"
	case strings.Contains(eventNameLower, "instance") || firstNonEmpty(
		stringValue(request, "instanceId"),
		stringValue(response, "instanceId"),
	) != "":
		return "ec2-instance"
	case strings.Contains(eventNameLower, "prefixlist") || firstNonEmpty(
		stringValue(request, "prefixListId"),
		stringValue(response, "prefixListId"),
		findFilterValue(request, "prefix-list-id"),
	) != "":
		return "managed-prefix-list"
	case firstNonEmpty(stringValue(request, "bucketName"), stringValue(response, "bucketName")) != "":
		return "s3-bucket"
	case firstNonEmpty(stringValue(request, "roleArn"), stringValue(request, "roleName")) != "":
		return "iam-role"
	default:
		return ""
	}
}

func inferIAMResourceType(request, response map[string]any, eventNameLower string) string {
	switch {
	case firstNonEmpty(
		stringValue(request, "accessKeyId"),
		deepStringValue(response, "accessKeyId"),
	) != "" || strings.Contains(eventNameLower, "accesskey"):
		return "iam-access-key"
	case firstNonEmpty(
		stringValue(request, "roleArn"),
		stringValue(request, "roleName"),
		deepStringValue(response, "roleName"),
		stringValue(response, "assumedRoleUser.arn"),
	) != "" || strings.Contains(eventNameLower, "role"):
		return "iam-role"
	case firstNonEmpty(
		stringValue(request, "policyArn"),
		stringValue(request, "policyName"),
		deepStringValue(response, "policyArn"),
	) != "" || strings.Contains(eventNameLower, "policy"):
		return "iam-policy"
	case firstNonEmpty(
		stringValue(request, "groupName"),
		deepStringValue(response, "groupName"),
	) != "" || strings.Contains(eventNameLower, "group"):
		return "iam-group"
	case firstNonEmpty(
		stringValue(request, "instanceProfileName"),
		stringValue(request, "instanceProfileArn"),
		deepStringValue(response, "instanceProfileName"),
	) != "" || strings.Contains(eventNameLower, "instanceprofile"):
		return "iam-instance-profile"
	case firstNonEmpty(
		stringValue(request, "userName"),
		deepStringValue(response, "userName"),
	) != "" || strings.Contains(eventNameLower, "user"):
		return "iam-user"
	default:
		return "iam-entity"
	}
}

func extractIAMResource(resourceType string, request, response map[string]any) (string, string) {
	switch resourceType {
	case "iam-access-key":
		resourceID := firstNonEmpty(stringValue(request, "accessKeyId"), deepStringValue(response, "accessKeyId"))
		return resourceID, resourceID
	case "iam-role":
		resourceID := firstNonEmpty(stringValue(request, "roleArn"), stringValue(response, "assumedRoleUser.arn"), stringValue(request, "roleName"), deepStringValue(response, "roleName"))
		resourceName := firstNonEmpty(stringValue(request, "roleName"), deepStringValue(response, "roleName"), stringValue(request, "roleSessionName"))
		return resourceID, resourceName
	case "iam-policy":
		resourceID := firstNonEmpty(stringValue(request, "policyArn"), deepStringValue(response, "policyArn"), stringValue(request, "policyName"))
		resourceName := firstNonEmpty(stringValue(request, "policyName"), deepStringValue(response, "policyName"))
		return resourceID, resourceName
	case "iam-group":
		resourceID := firstNonEmpty(stringValue(request, "groupName"), deepStringValue(response, "groupName"))
		return resourceID, resourceID
	case "iam-instance-profile":
		resourceID := firstNonEmpty(stringValue(request, "instanceProfileArn"), stringValue(request, "instanceProfileName"), deepStringValue(response, "instanceProfileArn"), deepStringValue(response, "instanceProfileName"))
		resourceName := firstNonEmpty(stringValue(request, "instanceProfileName"), deepStringValue(response, "instanceProfileName"))
		return resourceID, resourceName
	case "iam-user":
		resourceID := firstNonEmpty(stringValue(request, "userName"), deepStringValue(response, "userName"))
		return resourceID, resourceID
	default:
		resourceID := firstNonEmpty(
			stringValue(request, "userName"),
			stringValue(request, "roleArn"),
			stringValue(request, "roleName"),
			stringValue(request, "policyArn"),
			stringValue(request, "groupName"),
			stringValue(request, "instanceProfileName"),
			stringValue(request, "accessKeyId"),
		)
		return resourceID, resourceID
	}
}

func parseJSONObject(raw string) map[string]any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(trimmed), &decoded); err != nil {
		return nil
	}
	return decoded
}

func stringValue(data map[string]any, path string) string {
	if data == nil {
		return ""
	}
	parts := strings.Split(path, ".")
	var current any = data
	for _, part := range parts {
		obj, ok := current.(map[string]any)
		if !ok {
			return ""
		}
		current = obj[part]
	}
	switch value := current.(type) {
	case string:
		return value
	default:
		return ""
	}
}

func nestedValue(data map[string]any, path string) any {
	if data == nil {
		return nil
	}
	parts := strings.Split(path, ".")
	var current any = data
	for _, part := range parts {
		obj, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = obj[part]
	}
	return current
}

func findFilterValue(data map[string]any, filterName string) string {
	itemsAny := nestedValue(data, "filterSet.items")
	items, ok := itemsAny.([]any)
	if !ok {
		return ""
	}
	for _, itemAny := range items {
		item, ok := itemAny.(map[string]any)
		if !ok {
			continue
		}
		name, _ := item["name"].(string)
		if strings.TrimSpace(name) != filterName {
			continue
		}
		valueItemsAny := nestedValue(item, "valueSet.items")
		valueItems, ok := valueItemsAny.([]any)
		if !ok || len(valueItems) == 0 {
			continue
		}
		if first, ok := valueItems[0].(map[string]any); ok {
			if value, ok := first["value"].(string); ok {
				return value
			}
		}
	}
	return ""
}

func deepStringValue(data map[string]any, keys ...string) string {
	for _, key := range keys {
		if value := deepFindString(data, key); value != "" {
			return value
		}
	}
	return ""
}

func deepFindString(value any, targetKey string) string {
	switch typed := value.(type) {
	case map[string]any:
		if direct, ok := typed[targetKey]; ok {
			switch v := direct.(type) {
			case string:
				if strings.TrimSpace(v) != "" {
					return v
				}
			}
		}
		for _, child := range typed {
			if result := deepFindString(child, targetKey); result != "" {
				return result
			}
		}
	case []any:
		for _, child := range typed {
			if result := deepFindString(child, targetKey); result != "" {
				return result
			}
		}
	}
	return ""
}

func rawMessageString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func normalizeRawJSON(raw json.RawMessage) json.RawMessage {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	return json.RawMessage(trimmed)
}

func parseCloudTrailReadOnly(value any) *bool {
	switch typed := value.(type) {
	case bool:
		v := typed
		return &v
	case string:
		trimmed := strings.ToLower(strings.TrimSpace(typed))
		switch trimmed {
		case "true":
			v := true
			return &v
		case "false":
			v := false
			return &v
		}
	}
	return nil
}

func decodeS3ObjectKey(key string) string {
	replaced := strings.ReplaceAll(strings.TrimSpace(key), "+", " ")
	decoded, err := url.QueryUnescape(replaced)
	if err != nil {
		return replaced
	}
	return decoded
}

func shouldProcessCloudTrailObjectKey(key string) bool {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return false
	}
	if !strings.HasPrefix(trimmed, "AWSLogs/") {
		return false
	}
	if !strings.HasSuffix(trimmed, ".json.gz") {
		return false
	}
	if strings.Contains(trimmed, "/CloudTrail-Digest/") {
		return false
	}
	return strings.Contains(trimmed, "/CloudTrail/")
}

func envOrDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func envInt(key string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	return envIntFromString(value, fallback)
}

func envIntFromString(value string, fallback int) int {
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func clamp(value, minValue, maxValue int) int {
	if value < minValue {
		return minValue
	}
	if value > maxValue {
		return maxValue
	}
	return value
}

func deref(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func nullIfEmpty(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

func nonEmpty(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func nonZeroTime(value time.Time) time.Time {
	if value.IsZero() {
		return time.Now().UTC()
	}
	return value
}

func jsonOrNull(value json.RawMessage) any {
	trimmed := strings.TrimSpace(string(value))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	return trimmed
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func looksLikeARN(value string) bool {
	return strings.HasPrefix(strings.TrimSpace(value), "arn:")
}

func cloneTargets(values []TargetScope) []TargetScope {
	cloned := make([]TargetScope, 0, len(values))
	for _, item := range values {
		regions := make([]string, 0, len(item.Regions))
		regions = append(regions, item.Regions...)
		cloned = append(cloned, TargetScope{AccountID: item.AccountID, Regions: regions})
	}
	return cloned
}

func normalizeTargets(values []TargetScope) []TargetScope {
	grouped := map[string]map[string]bool{}
	for _, item := range values {
		accountID := strings.TrimSpace(item.AccountID)
		if accountID == "" {
			continue
		}
		if _, ok := grouped[accountID]; !ok {
			grouped[accountID] = map[string]bool{}
		}
		for _, region := range item.Regions {
			trimmed := strings.TrimSpace(region)
			if trimmed == "" {
				continue
			}
			grouped[accountID][trimmed] = true
		}
	}
	result := make([]TargetScope, 0, len(grouped))
	for accountID, regionsMap := range grouped {
		regions := make([]string, 0, len(regionsMap))
		for region := range regionsMap {
			regions = append(regions, region)
		}
		sort.Strings(regions)
		if len(regions) == 0 {
			continue
		}
		result = append(result, TargetScope{AccountID: accountID, Regions: regions})
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].AccountID < result[j].AccountID
	})
	return result
}

func shouldProcessTarget(targets []TargetScope, accountID, region string) bool {
	if len(targets) == 0 {
		return true
	}
	accountID = strings.TrimSpace(accountID)
	region = strings.TrimSpace(region)
	for _, target := range targets {
		if strings.TrimSpace(target.AccountID) != accountID {
			continue
		}
		for _, candidate := range target.Regions {
			if strings.TrimSpace(candidate) == region {
				return true
			}
		}
	}
	return false
}

func sleepWithContext(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

var allowedEC2InstanceEvents = map[string]bool{
	"RunInstances":            true,
	"StartInstances":          true,
	"StopInstances":           true,
	"RebootInstances":         true,
	"TerminateInstances":      true,
	"ModifyInstanceAttribute": true,
	"MonitorInstances":        true,
	"UnmonitorInstances":      true,
}

var allowedSecurityGroupEvents = map[string]bool{
	"CreateSecurityGroup":                        true,
	"DeleteSecurityGroup":                        true,
	"AuthorizeSecurityGroupIngress":              true,
	"RevokeSecurityGroupIngress":                 true,
	"AuthorizeSecurityGroupEgress":               true,
	"RevokeSecurityGroupEgress":                  true,
	"ModifySecurityGroupRules":                   true,
	"UpdateSecurityGroupRuleDescriptionsIngress": true,
	"UpdateSecurityGroupRuleDescriptionsEgress":  true,
}
