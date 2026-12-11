package main

import (
	"regexp"
	"strings"
)

// ActorClass 描述一次 API 调用背后是谁。
type ActorClass string

const (
	ActorSSO        ActorClass = "sso"        // IAM Identity Center 或 SAML/OIDC 联合登录（如 Keycloak）的员工
	ActorRoot       ActorClass = "root"       // 根用户
	ActorIAMUser    ActorClass = "iam_user"   // 长期 AK/SK 或 IAM 用户控制台登录
	ActorMachine    ActorClass = "machine"    // 未登记的角色会话（可能是凭证泄露）
	ActorAutomation ActorClass = "automation" // 已登记的自动化（EKS、Terraform、CI 等）
	ActorService    ActorClass = "service"    // AWS 服务自身发起，直接忽略
)

// IsHuman 表示需要写入 human_activity 留痕的身份。
func (c ActorClass) IsHuman() bool {
	return c == ActorSSO || c == ActorRoot || c == ActorIAMUser
}

type Actor struct {
	Class     ActorClass
	Principal string // 员工邮箱 / IAM 用户名 / root / 会话名
	Role      string // SSO 权限集或角色名
	ARN       string
}

// 默认视为自动化的角色（匹配 sessionIssuer ARN 或调用者 ARN，大小写不敏感）。
var defaultAutomationPatterns = []string{
	"*:role/aws-service-role/*",
	"*:assumed-role/AWSServiceRoleFor*",
	"*:role/AWSServiceRoleFor*",
	"*eks*nodegroup*",
	"*NodeInstanceRole*",
	"*karpenter*",
	"*cluster-autoscaler*",
	"*aws-load-balancer-controller*",
	"*ebs-csi*",
	"*efs-csi*",
	"*external-dns*",
	"*cert-manager*",
	"*:assumed-role/eks*",
	"*AWS-QuickSetup-*",
	"*AmazonSSMRoleFor*",
}

// 会话名是邮箱的角色会话视为员工（Keycloak / Okta 等 SAML 联合登录通常把邮箱作为 RoleSessionName）。
var emailSessionPattern = regexp.MustCompile(`^[^@\s/]+@[^@\s/]+\.[A-Za-z]{2,}$`)

var instanceSessionPattern = regexp.MustCompile(`^i-[0-9a-f]{8,17}$`)

type compiledPatterns []*regexp.Regexp

func compilePatterns(patterns []string) compiledPatterns {
	out := make(compiledPatterns, 0, len(patterns))
	seen := map[string]bool{}
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" || seen[strings.ToLower(p)] {
			continue
		}
		seen[strings.ToLower(p)] = true
		re, err := regexp.Compile("(?i)^" + wildcardToRegex(p) + "$")
		if err == nil {
			out = append(out, re)
		}
	}
	return out
}

func (p compiledPatterns) matchAny(values ...string) bool {
	for _, re := range p {
		for _, v := range values {
			if v != "" && re.MatchString(v) {
				return true
			}
		}
	}
	return false
}

func classifyActor(r *cloudTrailRecord, cfg *DetectConfig) Actor {
	var automation, humanRoles compiledPatterns
	if cfg != nil {
		automation, humanRoles = cfg.Automation, cfg.HumanRoles
	}
	id := r.UserIdentity
	arn := strings.TrimSpace(id.ARN)
	actor := Actor{ARN: arn}

	switch id.Type {
	case "Root":
		actor.Class = ActorRoot
		actor.Principal = "root"
		return actor
	case "IAMUser":
		actor.Principal = id.UserName
		if actor.Principal == "" {
			actor.Principal = lastSegment(arn)
		}
		if automation.matchAny(arn) {
			actor.Class = ActorAutomation
		} else {
			actor.Class = ActorIAMUser
		}
		return actor
	case "AWSService":
		actor.Class = ActorService
		actor.Principal = id.InvokedBy
		return actor
	}

	// AssumedRole / FederatedUser / AWSAccount / WebIdentityUser 等
	issuerARN := id.SessionContext.SessionIssuer.ARN
	roleName := id.SessionContext.SessionIssuer.UserName
	session := sessionNameFromARN(arn)

	if strings.Contains(arn, ":assumed-role/AWSReservedSSO_") || strings.Contains(issuerARN, "/AWSReservedSSO_") {
		actor.Class = ActorSSO
		actor.Principal = session
		actor.Role = permissionSetFromRole(nonEmpty(roleName, roleFromAssumedARN(arn)))
		return actor
	}

	actor.Principal = session
	actor.Role = nonEmpty(roleName, roleFromAssumedARN(arn))

	// 联合登录的员工：会话名是邮箱，或角色在「员工角色」名单里
	if emailSessionPattern.MatchString(session) || humanRoles.matchAny(arn, issuerARN) {
		actor.Class = ActorSSO
		return actor
	}

	if arn == "" && id.InvokedBy != "" {
		actor.Class = ActorService
		return actor
	}
	if automation.matchAny(arn, issuerARN) {
		actor.Class = ActorAutomation
		return actor
	}
	actor.Class = ActorMachine
	return actor
}

// arn:aws:sts::123:assumed-role/RoleName/session -> session
func sessionNameFromARN(arn string) string {
	if !strings.Contains(arn, ":assumed-role/") {
		return lastSegment(arn)
	}
	parts := strings.Split(arn, "/")
	if len(parts) >= 3 {
		return parts[len(parts)-1]
	}
	return ""
}

func roleFromAssumedARN(arn string) string {
	if !strings.Contains(arn, ":assumed-role/") {
		return ""
	}
	parts := strings.Split(arn, "/")
	if len(parts) >= 3 {
		return parts[1]
	}
	return ""
}

// AWSReservedSSO_AdministratorAccess_0123456789abcdef -> AdministratorAccess
func permissionSetFromRole(role string) string {
	trimmed := strings.TrimPrefix(role, "AWSReservedSSO_")
	if idx := strings.LastIndex(trimmed, "_"); idx > 0 {
		return trimmed[:idx]
	}
	return trimmed
}

func lastSegment(arn string) string {
	if idx := strings.LastIndexAny(arn, "/:"); idx >= 0 {
		return arn[idx+1:]
	}
	return arn
}

func isInstanceSession(actor Actor) bool {
	return actor.Class == ActorMachine && instanceSessionPattern.MatchString(actor.Principal)
}
