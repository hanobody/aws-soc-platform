package main

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Detection 是一次内置检测命中。
type Detection struct {
	Key      string
	Title    string
	Severity string
	Detail   string
	Failed   bool // 操作本身失败（已降级）
}

var severityRank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

func maxSeverity(a, b string) string {
	if severityRank[b] > severityRank[a] {
		return b
	}
	return a
}

func downgrade(sev string) string {
	switch sev {
	case "critical":
		return "high"
	case "high":
		return "medium"
	default:
		return "low"
	}
}

func upgrade(sev string) string {
	switch sev {
	case "low":
		return "medium"
	case "medium":
		return "high"
	default:
		return sev
	}
}

// DetectConfig 是检测用的运行时配置，随 app_settings 定期刷新。
type DetectConfig struct {
	TrustedNets        []*net.IPNet
	Automation         compiledPatterns
	HumanRoles         compiledPatterns
	Policy             detectionPolicy
	KnownAccounts      map[string]string // account_id -> account_name
	AccessDeniedLimit  int
	AccessDeniedWindow time.Duration
	BaselineLearning   time.Duration
}

func (d *DetectConfig) trustedConfigured() bool { return d != nil && len(d.TrustedNets) > 0 }

// ipTrusted：非 IP（如 ec2.amazonaws.com、AWS Internal）视为 AWS 内部；私网地址视为可信。
func (d *DetectConfig) ipTrusted(source string) bool {
	ip := net.ParseIP(strings.TrimSpace(source))
	if ip == nil {
		return true
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	for _, n := range d.TrustedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func parseCIDRs(values []string) []*net.IPNet {
	out := []*net.IPNet{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if !strings.Contains(v, "/") {
			if strings.Contains(v, ":") {
				v += "/128"
			} else {
				v += "/32"
			}
		}
		if _, n, err := net.ParseCIDR(v); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// 检测上下文

type detectInput struct {
	rec    *cloudTrailRecord
	actor  Actor
	params map[string]any
	text   string // 压缩后的 requestParameters 文本，便于做简单包含判断
	cfg    *DetectConfig
}

func newDetectInput(rec *cloudTrailRecord, actor Actor, cfg *DetectConfig) *detectInput {
	in := &detectInput{rec: rec, actor: actor, cfg: cfg}
	if len(rec.RequestParameters) > 0 && string(rec.RequestParameters) != "null" {
		_ = json.Unmarshal(rec.RequestParameters, &in.params)
		in.text = compactJSON(rec.RequestParameters)
	}
	return in
}

func compactJSON(raw json.RawMessage) string {
	var b strings.Builder
	inString := false
	escaped := false
	for _, r := range string(raw) {
		if inString {
			b.WriteRune(r)
			if escaped {
				escaped = false
			} else if r == '\\' {
				escaped = true
			} else if r == '"' {
				inString = false
			}
			continue
		}
		switch r {
		case ' ', '\n', '\r', '\t':
			continue
		case '"':
			inString = true
		}
		b.WriteRune(r)
	}
	return b.String()
}

var (
	humanClasses  = []ActorClass{ActorSSO, ActorRoot, ActorIAMUser}
	noAutoClasses = []ActorClass{ActorSSO, ActorRoot, ActorIAMUser, ActorMachine}
	allNonService = []ActorClass{ActorSSO, ActorRoot, ActorIAMUser, ActorMachine, ActorAutomation}
)

func classIn(c ActorClass, list []ActorClass) bool {
	for _, item := range list {
		if item == c {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// 简单的「事件名 → 检测」目录

type eventRule struct {
	Key      string
	Title    string
	Severity string
	Source   string   // eventSource，空表示不限
	Names    []string // 事件名；以 * 结尾表示前缀匹配
	Classes  []ActorClass
}

var simpleRules = []eventRule{
	// 关闭审计 / 防护：对所有身份生效（包括已登记的自动化）
	{Key: "audit.cloudtrail_tamper", Title: "篡改 CloudTrail 审计", Severity: "critical", Source: "cloudtrail.amazonaws.com",
		Names: []string{"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "PutInsightSelectors", "DeleteEventDataStore", "StopEventDataStoreIngestion"}, Classes: allNonService},
	{Key: "audit.guardduty_tamper", Title: "关闭或削弱 GuardDuty", Severity: "critical", Source: "guardduty.amazonaws.com",
		Names: []string{"DeleteDetector", "DisassociateFromMasterAccount", "DisassociateFromAdministratorAccount", "DeleteMembers", "DisassociateMembers", "StopMonitoringMembers", "CreateIPSet", "UpdateIPSet", "CreateFilter", "UpdateFilter"}, Classes: allNonService},
	{Key: "audit.config_tamper", Title: "关闭 AWS Config 记录", Severity: "critical", Source: "config.amazonaws.com",
		Names: []string{"StopConfigurationRecorder", "DeleteConfigurationRecorder", "DeleteDeliveryChannel"}, Classes: allNonService},
	{Key: "audit.securityhub_tamper", Title: "关闭 Security Hub", Severity: "critical", Source: "securityhub.amazonaws.com",
		Names: []string{"DisableSecurityHub", "BatchDisableStandards", "DisassociateFromMasterAccount", "DisassociateFromAdministratorAccount"}, Classes: allNonService},
	{Key: "audit.flowlogs_delete", Title: "删除 VPC Flow Logs", Severity: "high", Source: "ec2.amazonaws.com",
		Names: []string{"DeleteFlowLogs"}, Classes: allNonService},
	{Key: "audit.access_analyzer_delete", Title: "删除 IAM Access Analyzer", Severity: "high", Source: "access-analyzer.amazonaws.com",
		Names: []string{"DeleteAnalyzer"}, Classes: allNonService},
	{Key: "org.leave", Title: "账户退出组织", Severity: "critical", Source: "organizations.amazonaws.com",
		Names: []string{"LeaveOrganization", "RemoveAccountFromOrganization"}, Classes: allNonService},

	// 私建身份 / 长期凭证
	{Key: "iam.create_access_key", Title: "创建 AccessKey", Severity: "critical", Source: "iam.amazonaws.com",
		Names: []string{"CreateAccessKey"}, Classes: allNonService},
	{Key: "iam.create_user", Title: "创建 IAM 用户", Severity: "critical", Source: "iam.amazonaws.com",
		Names: []string{"CreateUser"}, Classes: noAutoClasses},
	{Key: "iam.login_profile", Title: "设置 IAM 用户控制台密码", Severity: "high", Source: "iam.amazonaws.com",
		Names: []string{"CreateLoginProfile", "UpdateLoginProfile"}, Classes: noAutoClasses},
	{Key: "iam.mfa_removed", Title: "停用或删除 MFA", Severity: "high", Source: "iam.amazonaws.com",
		Names: []string{"DeactivateMFADevice", "DeleteVirtualMFADevice"}, Classes: noAutoClasses},
	{Key: "iam.identity_provider", Title: "新增或修改身份提供商", Severity: "high", Source: "iam.amazonaws.com",
		Names: []string{"CreateSAMLProvider", "UpdateSAMLProvider", "CreateOpenIDConnectProvider", "AddClientIDToOpenIDConnectProvider", "UpdateOpenIDConnectProviderThumbprint"}, Classes: noAutoClasses},
	{Key: "iam.ssh_or_cert", Title: "上传 SSH 公钥 / 签名证书", Severity: "high", Source: "iam.amazonaws.com",
		Names: []string{"UploadSSHPublicKey", "UploadSigningCertificate", "CreateServiceSpecificCredential"}, Classes: noAutoClasses},
	{Key: "sso.permission_change", Title: "修改 SSO 权限集或账户分配", Severity: "high", Source: "sso.amazonaws.com",
		Names: []string{"CreatePermissionSet", "UpdatePermissionSet", "AttachManagedPolicyToPermissionSet", "PutInlinePolicyToPermissionSet", "AttachCustomerManagedPolicyReferenceToPermissionSet", "PutPermissionsBoundaryToPermissionSet", "CreateAccountAssignment", "ProvisionPermissionSet"}, Classes: noAutoClasses},
	{Key: "sso.identity_change", Title: "修改 SSO 用户或组", Severity: "medium", Source: "identitystore.amazonaws.com",
		Names: []string{"CreateUser", "CreateGroupMembership", "UpdateUser"}, Classes: noAutoClasses},
	{Key: "org.policy_change", Title: "修改组织 SCP / 账户", Severity: "high", Source: "organizations.amazonaws.com",
		Names: []string{"DetachPolicy", "DeletePolicy", "UpdatePolicy", "DisablePolicyType", "CreateAccount", "InviteAccountToOrganization"}, Classes: noAutoClasses},

	// 网络路由 / 边界
	{Key: "network.route_change", Title: "修改路由表", Severity: "high", Source: "ec2.amazonaws.com",
		Names: []string{"CreateRoute", "ReplaceRoute", "DeleteRoute", "CreateRouteTable", "DeleteRouteTable", "AssociateRouteTable", "ReplaceRouteTableAssociation", "DisassociateRouteTable"}, Classes: noAutoClasses},
	{Key: "network.edge_change", Title: "修改网络出入口（IGW/NAT/Peering/TGW/VPN）", Severity: "high", Source: "ec2.amazonaws.com",
		Names: []string{"CreateInternetGateway", "AttachInternetGateway", "CreateNatGateway", "CreateVpcPeeringConnection", "AcceptVpcPeeringConnection", "CreateTransitGatewayVpcAttachment", "AcceptTransitGatewayVpcAttachment", "CreateTransitGatewayRoute", "ReplaceTransitGatewayRoute", "CreateVpnConnection", "CreateCustomerGateway", "CreateVpnGateway", "AttachVpnGateway", "ModifyVpcEndpointServicePermissions"}, Classes: noAutoClasses},

	// KMS
	{Key: "kms.destroy", Title: "禁用或计划删除 KMS 密钥", Severity: "high", Source: "kms.amazonaws.com",
		Names: []string{"ScheduleKeyDeletion", "DisableKey"}, Classes: allNonService},
	{Key: "kms.policy_change", Title: "修改 KMS 密钥策略", Severity: "high", Source: "kms.amazonaws.com",
		Names: []string{"PutKeyPolicy"}, Classes: noAutoClasses},

	// 破坏性操作（只看人）
	{Key: "destructive.delete", Title: "删除重要资源", Severity: "high",
		Names: []string{"DeleteDBInstance", "DeleteDBCluster", "DeleteBucket", "DeleteVpc", "DeleteSecret", "DeleteHostedZone", "DeleteTable", "DeleteFileSystem", "DeleteCluster", "DeleteBackupVault", "DeleteRecoveryPoint"}, Classes: humanClasses},
	{Key: "destructive.terminate", Title: "人为终止实例", Severity: "medium", Source: "ec2.amazonaws.com",
		Names: []string{"TerminateInstances"}, Classes: humanClasses},

	// EC2 其他
	{Key: "ec2.instance_profile", Title: "更换实例角色", Severity: "medium", Source: "ec2.amazonaws.com",
		Names: []string{"AssociateIamInstanceProfile", "ReplaceIamInstanceProfileAssociation"}, Classes: noAutoClasses},
	{Key: "ec2.keypair", Title: "创建或导入密钥对", Severity: "medium", Source: "ec2.amazonaws.com",
		Names: []string{"CreateKeyPair", "ImportKeyPair"}, Classes: noAutoClasses},
	{Key: "ssm.session", Title: "通过 SSM 登录实例", Severity: "low", Source: "ssm.amazonaws.com",
		Names: []string{"StartSession", "SendCommand"}, Classes: humanClasses},
}

type ruleIndex map[string][]eventRule // key: eventName（精确） 或 "*prefix"

var simpleRuleIndex = buildRuleIndex(simpleRules)

func buildRuleIndex(rules []eventRule) ruleIndex {
	idx := ruleIndex{}
	for _, r := range rules {
		for _, n := range r.Names {
			idx[n] = append(idx[n], r)
		}
	}
	return idx
}

// ---------------------------------------------------------------------------
// 检测入口

func detectRisks(in *detectInput) []Detection {
	rec := in.rec
	actor := in.actor
	out := []Detection{}

	if actor.Class == ActorService {
		return out
	}

	// Root：任何写操作都是严重
	if actor.Class == ActorRoot {
		out = append(out, Detection{Key: "root.activity", Title: "Root 账户操作", Severity: "critical"})
	}

	for _, r := range simpleRuleIndex[rec.EventName] {
		if r.Source != "" && !strings.EqualFold(r.Source, rec.EventSource) {
			continue
		}
		if !classIn(actor.Class, r.Classes) {
			continue
		}
		out = append(out, Detection{Key: r.Key, Title: r.Title, Severity: r.Severity})
	}

	out = append(out, detectParameterRisks(in)...)
	out = append(out, detectComputeAbuse(in)...)
	out = append(out, detectLoginRisks(in)...)

	// 未登记的机器身份修改 IAM：凭证泄露后常见的持久化手段
	if actor.Class == ActorMachine && rec.EventSource == "iam.amazonaws.com" {
		out = append(out, Detection{Key: "machine.iam_write", Title: "未登记角色修改 IAM", Severity: "high",
			Detail: "该角色不在自动化白名单中；若是正常的 CI/Terraform，请加入 soc.automationPatterns"})
	}

	// 失败的尝试：降一级并注明
	if strings.TrimSpace(rec.ErrorCode) != "" {
		for i := range out {
			out[i].Severity = downgrade(out[i].Severity)
			out[i].Title += "（未成功：" + rec.ErrorCode + "）"
			out[i].Failed = true
		}
	}
	return out
}

var sensitivePorts = []int{22, 23, 3389, 3306, 5432, 1433, 1521, 6379, 27017, 9200, 9300, 11211, 2375, 2376, 5601, 5984, 6443, 10250}

// ---------------------------------------------------------------------------
// 挖矿 / 资源滥用

var (
	largeInstancePattern = regexp.MustCompile(`(?i)"instancetype":"((p|g|inf|trn|dl|vt|f)\d[a-z0-9-]*\.[a-z0-9]+|[a-z0-9-]+\.(metal[a-z0-9-]*|(1[2-9]|[2-9]\d|\d{3})xlarge))"`)
	countPattern         = regexp.MustCompile(`(?i)"(maxcount|mincount|instancecount|targetcapacity|totaltargetcapacity)":"?(\d+)`)
	launchEvents         = map[string]bool{"RunInstances": true, "RequestSpotInstances": true, "RequestSpotFleet": true, "CreateFleet": true, "RunScheduledInstances": true}
)

func launchProfile(text string) (large string, count int) {
	if m := largeInstancePattern.FindStringSubmatch(text); m != nil {
		large = m[1]
	}
	for _, m := range countPattern.FindAllStringSubmatch(text, -1) {
		n := 0
		fmt.Sscanf(m[2], "%d", &n)
		if n > count {
			count = n
		}
	}
	return large, count
}

func detectComputeAbuse(in *detectInput) []Detection {
	rec, actor := in.rec, in.actor
	out := []Detection{}
	if actor.Class == ActorService || actor.Class == ActorAutomation {
		return out
	}
	byKey := actor.Class == ActorIAMUser || actor.Class == ActorMachine

	if rec.EventSource == "ec2.amazonaws.com" && launchEvents[rec.EventName] {
		large, count := launchProfile(in.text)
		suspicious := large != "" || count >= 10
		detail := fmt.Sprintf("实例类型 %s，数量 %d", nonEmpty(large, "常规"), max(count, 1))
		switch {
		case byKey && suspicious:
			out = append(out, Detection{Key: "compute.launch_by_key", Title: "疑似挖矿：长期 AK / 未登记角色启动 GPU、超大或批量实例", Severity: "critical", Detail: detail})
		case byKey:
			out = append(out, Detection{Key: "compute.launch_by_key", Title: "长期 AK / 未登记角色启动实例", Severity: "high", Detail: detail})
		case suspicious:
			out = append(out, Detection{Key: "compute.large_launch", Title: "启动 GPU、超大或批量实例", Severity: "medium", Detail: detail})
		}
	}

	if rec.EventSource == "servicequotas.amazonaws.com" && rec.EventName == "RequestServiceQuotaIncrease" {
		sev := "medium"
		if byKey {
			sev = "high"
		}
		code, _ := in.params["QuotaCode"].(string)
		svc, _ := in.params["ServiceCode"].(string)
		out = append(out, Detection{Key: "compute.quota_increase", Title: "申请提高服务配额", Severity: sev, Detail: strings.TrimSpace(svc + " " + code)})
	}
	return out
}

func detectParameterRisks(in *detectInput) []Detection {
	rec := in.rec
	out := []Detection{}
	if in.params == nil || !classIn(in.actor.Class, noAutoClasses) { // 自动化（如 LB Controller）会合法地开放 443，不在这里判断
		return out
	}
	name := rec.EventName

	switch {
	// 安全组对全网开放
	case rec.EventSource == "ec2.amazonaws.com" && (name == "AuthorizeSecurityGroupIngress" || name == "ModifySecurityGroupRules"):
		if found, ports, sensitive := worldOpenPorts(in.params); found {
			sev := "high"
			if sensitive {
				sev = "critical"
			}
			out = append(out, Detection{Key: "network.sg_world_open", Title: "安全组对 0.0.0.0/0 开放", Severity: sev,
				Detail: "端口: " + nonEmpty(ports, "未知")})
		}

	// NACL 放通全网
	case rec.EventSource == "ec2.amazonaws.com" && (name == "CreateNetworkAclEntry" || name == "ReplaceNetworkAclEntry"):
		if (strings.Contains(in.text, `"cidrBlock":"0.0.0.0/0"`) || strings.Contains(in.text, `"ipv6CidrBlock":"::/0"`)) &&
			strings.Contains(in.text, `"ruleAction":"allow"`) && strings.Contains(in.text, `"egress":false`) {
			out = append(out, Detection{Key: "network.nacl_world_open", Title: "NACL 入站放通 0.0.0.0/0", Severity: "medium"})
		}

	// S3 公开
	case rec.EventSource == "s3.amazonaws.com" && name == "PutBucketPolicy":
		if public, conditional := policyAllowsAnyone(in.params["bucketPolicy"]); public {
			sev, detail := "critical", "Principal 为 *，且没有 Condition 限制"
			if conditional {
				sev, detail = "high", "Principal 为 *，带 Condition（请确认条件是否足够严格）"
			}
			out = append(out, Detection{Key: "s3.public_policy", Title: "S3 桶策略允许任何人访问", Severity: sev, Detail: detail})
		}
	case rec.EventSource == "s3.amazonaws.com" && (name == "PutBucketAcl" || name == "CreateBucket"):
		if strings.Contains(in.text, "/global/AllUsers") || strings.Contains(in.text, "/global/AuthenticatedUsers") ||
			strings.Contains(in.text, `"public-read`) || strings.Contains(in.text, `"x-amz-acl":["public-read`) {
			out = append(out, Detection{Key: "s3.public_acl", Title: "S3 桶 ACL 设为公开", Severity: "critical"})
		}
	case strings.Contains(name, "PublicAccessBlock"):
		if strings.HasPrefix(name, "Delete") {
			out = append(out, Detection{Key: "s3.public_access_block_off", Title: "删除 S3 公共访问阻止", Severity: "high"})
		} else if strings.HasPrefix(name, "Put") && strings.Contains(in.text, ":false") {
			out = append(out, Detection{Key: "s3.public_access_block_off", Title: "关闭 S3 公共访问阻止", Severity: "high"})
		}

	// 快照 / AMI 公开共享
	case name == "ModifySnapshotAttribute" || name == "ModifyImageAttribute":
		if strings.Contains(in.text, `"group":"all"`) {
			out = append(out, Detection{Key: "data.public_share", Title: "EBS 快照 / AMI 公开共享", Severity: "critical"})
		}
	case name == "ModifyDBSnapshotAttribute" || name == "ModifyDBClusterSnapshotAttribute":
		if strings.Contains(in.text, `"valuesToAdd":["all"`) || strings.Contains(in.text, `"all"]`) {
			out = append(out, Detection{Key: "data.public_share", Title: "RDS 快照公开共享", Severity: "critical"})
		}
	case rec.EventSource == "rds.amazonaws.com" && (strings.HasPrefix(name, "ModifyDB") || strings.HasPrefix(name, "CreateDB") || strings.HasPrefix(name, "RestoreDB")):
		if strings.Contains(in.text, `"publiclyAccessible":true`) {
			out = append(out, Detection{Key: "data.rds_public", Title: "RDS 设为公网可访问", Severity: "critical"})
		}

	// Lambda 对任何人开放
	case rec.EventSource == "lambda.amazonaws.com" && strings.HasPrefix(name, "AddPermission"):
		if strings.Contains(in.text, `"principal":"*"`) {
			out = append(out, Detection{Key: "lambda.public", Title: "Lambda 授权给任何人调用", Severity: "high"})
		}
	case rec.EventSource == "lambda.amazonaws.com" && strings.HasPrefix(name, "CreateFunctionUrlConfig"):
		if strings.Contains(in.text, `"authType":"NONE"`) {
			out = append(out, Detection{Key: "lambda.public", Title: "Lambda 函数 URL 无鉴权", Severity: "high"})
		}

	// EC2 userData 修改（常见的持久化 / 提权手段）
	case name == "ModifyInstanceAttribute":
		if strings.Contains(in.text, `"userData"`) {
			out = append(out, Detection{Key: "ec2.userdata_change", Title: "修改实例 userData", Severity: "high"})
		}
	}

	// IAM 授权
	if rec.EventSource == "iam.amazonaws.com" && in.actor.Class != ActorAutomation {
		out = append(out, detectIAMPolicyRisks(in)...)
	}
	return out
}

var adminPolicySuffixes = []string{"/AdministratorAccess", "/IAMFullAccess", "/PowerUserAccess", "/AWSOrganizationsFullAccess"}

func detectIAMPolicyRisks(in *detectInput) []Detection {
	rec := in.rec
	name := rec.EventName
	out := []Detection{}

	switch name {
	case "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy":
		arn, _ := in.params["policyArn"].(string)
		for _, s := range adminPolicySuffixes {
			if strings.HasSuffix(arn, s) {
				out = append(out, Detection{Key: "iam.admin_grant", Title: "授予高权限托管策略", Severity: "critical", Detail: arn})
				return out
			}
		}
		if name == "AttachUserPolicy" {
			out = append(out, Detection{Key: "iam.user_policy", Title: "给 IAM 用户附加策略", Severity: "medium", Detail: arn})
		}
	case "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy", "CreatePolicyVersion", "CreatePolicy":
		doc, _ := in.params["policyDocument"].(string)
		if policyIsAdmin(doc) {
			out = append(out, Detection{Key: "iam.admin_grant", Title: "授予 Action:* 内联/自定义策略", Severity: "critical"})
		} else if name == "PutUserPolicy" {
			out = append(out, Detection{Key: "iam.user_policy", Title: "给 IAM 用户写内联策略", Severity: "medium"})
		}
	case "AddUserToGroup":
		group, _ := in.params["groupName"].(string)
		if strings.Contains(strings.ToLower(group), "admin") {
			out = append(out, Detection{Key: "iam.admin_grant", Title: "把用户加入管理员组", Severity: "high", Detail: group})
		}
	case "CreateRole", "UpdateAssumeRolePolicy":
		doc, _ := in.params["assumeRolePolicyDocument"].(string)
		if doc == "" {
			doc, _ = in.params["policyDocument"].(string)
		}
		if d, ok := detectExternalTrust(doc, rec.RecipientAccountID, in.cfg); ok {
			out = append(out, d)
		}
	}
	return out
}

func normalizePolicyText(doc string) string {
	return compactJSON(json.RawMessage(doc))
}

func policyIsAdmin(doc string) bool {
	t := normalizePolicyText(doc)
	if t == "" {
		return false
	}
	hasAction := strings.Contains(t, `"Action":"*"`) || strings.Contains(t, `"Action":["*"]`) || strings.Contains(t, `"Action":"iam:*"`)
	hasResource := strings.Contains(t, `"Resource":"*"`) || strings.Contains(t, `"Resource":["*"]`)
	return hasAction && hasResource && !strings.Contains(t, `"Effect":"Deny"`)
}

var trustAccountPattern = regexp.MustCompile(`(?:arn:aws[\w-]*:(?:iam|sts)::(\d{12}):|"AWS":\[?"(\d{12})")`)

func detectExternalTrust(doc, recipient string, cfg *DetectConfig) (Detection, bool) {
	t := normalizePolicyText(doc)
	if t == "" {
		return Detection{}, false
	}
	if strings.Contains(t, `"AWS":"*"`) || strings.Contains(t, `"Principal":"*"`) {
		return Detection{Key: "iam.role_trust_anyone", Title: "角色信任任何 AWS 主体", Severity: "critical"}, true
	}
	if cfg == nil || len(cfg.KnownAccounts) == 0 {
		return Detection{}, false
	}
	external := []string{}
	for _, m := range trustAccountPattern.FindAllStringSubmatch(t, -1) {
		acct := firstNonEmpty(m[1], m[2])
		if acct == "" || acct == recipient {
			continue
		}
		if _, ok := cfg.KnownAccounts[acct]; !ok {
			external = append(external, acct)
		}
	}
	if len(external) == 0 {
		return Detection{}, false
	}
	return Detection{Key: "iam.role_trust_external", Title: "角色信任外部（非组织内）账户", Severity: "critical",
		Detail: "外部账户: " + strings.Join(external, ",")}, true
}

// policyAllowsAnyone 检查 bucketPolicy（对象形式）里是否有 Allow + Principal:*。
func policyAllowsAnyone(policy any) (public bool, conditional bool) {
	obj, ok := policy.(map[string]any)
	if !ok {
		if s, ok := policy.(string); ok {
			_ = json.Unmarshal([]byte(s), &obj)
		}
	}
	if obj == nil {
		return false, false
	}
	statements := []any{}
	switch st := obj["Statement"].(type) {
	case []any:
		statements = st
	case map[string]any:
		statements = []any{st}
	}
	allUnconditional := false
	matched := false
	for _, s := range statements {
		m, ok := s.(map[string]any)
		if !ok {
			continue
		}
		if eff, _ := m["Effect"].(string); !strings.EqualFold(eff, "Allow") {
			continue
		}
		if !principalIsAnyone(m["Principal"]) {
			continue
		}
		matched = true
		if _, has := m["Condition"]; !has {
			allUnconditional = true
		}
	}
	if !matched {
		return false, false
	}
	return true, !allUnconditional
}

func principalIsAnyone(p any) bool {
	switch v := p.(type) {
	case string:
		return v == "*"
	case map[string]any:
		switch aws := v["AWS"].(type) {
		case string:
			return aws == "*"
		case []any:
			for _, item := range aws {
				if s, _ := item.(string); s == "*" {
					return true
				}
			}
		}
	}
	return false
}

// worldOpenPorts 在 requestParameters 里找带 0.0.0.0/0 或 ::/0 的规则，并给出端口范围。
func worldOpenPorts(params map[string]any) (found bool, ports string, sensitive bool) {
	ranges := []string{}
	var walk func(node any)
	walk = func(node any) {
		switch v := node.(type) {
		case map[string]any:
			if subtreeHasWorldCIDR(v) {
				if from, to, proto, ok := portRange(v); ok {
					found = true
					if proto == "-1" || proto == "all" || (from <= 0 && to >= 65535) || from < 0 {
						ranges = append(ranges, "全部")
						sensitive = true
					} else {
						if from == to {
							ranges = append(ranges, fmt.Sprintf("%d", from))
						} else {
							ranges = append(ranges, fmt.Sprintf("%d-%d", from, to))
						}
						for _, p := range sensitivePorts {
							if p >= from && p <= to {
								sensitive = true
							}
						}
					}
					return
				}
			}
			for _, child := range v {
				walk(child)
			}
		case []any:
			for _, child := range v {
				walk(child)
			}
		}
	}
	walk(params)
	if !found && subtreeHasWorldCIDR(params) {
		found = true
	}
	return found, strings.Join(ranges, ","), sensitive
}

func subtreeHasWorldCIDR(node any) bool {
	switch v := node.(type) {
	case string:
		return v == "0.0.0.0/0" || v == "::/0"
	case map[string]any:
		for _, child := range v {
			if subtreeHasWorldCIDR(child) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if subtreeHasWorldCIDR(child) {
				return true
			}
		}
	}
	return false
}

func portRange(m map[string]any) (from, to int, proto string, ok bool) {
	get := func(keys ...string) (float64, bool) {
		for _, k := range keys {
			if f, isNum := m[k].(float64); isNum {
				return f, true
			}
		}
		return 0, false
	}
	for _, k := range []string{"ipProtocol", "IpProtocol"} {
		if s, isStr := m[k].(string); isStr {
			proto = strings.ToLower(s)
		}
	}
	f, okF := get("fromPort", "FromPort")
	t, okT := get("toPort", "ToPort")
	if !okF && !okT {
		if proto == "-1" || proto == "all" {
			return -1, -1, proto, true
		}
		return 0, 0, proto, false
	}
	if !okT {
		t = f
	}
	return int(f), int(t), proto, true
}

func detectLoginRisks(in *detectInput) []Detection {
	rec := in.rec
	if rec.EventName != "ConsoleLogin" {
		return nil
	}
	out := []Detection{}
	var add struct {
		MFAUsed string `json:"MFAUsed"`
	}
	_ = json.Unmarshal(rec.AdditionalEventData, &add)
	var resp struct {
		ConsoleLogin string `json:"ConsoleLogin"`
	}
	_ = json.Unmarshal(rec.ResponseElements, &resp)

	if strings.EqualFold(resp.ConsoleLogin, "Failure") {
		if in.actor.Class == ActorRoot || in.actor.Class == ActorIAMUser {
			out = append(out, Detection{Key: "login.failure", Title: "控制台登录失败", Severity: "medium"})
		}
		return out
	}
	if in.actor.Class == ActorIAMUser && strings.EqualFold(add.MFAUsed, "No") {
		out = append(out, Detection{Key: "login.no_mfa", Title: "IAM 用户未使用 MFA 登录控制台", Severity: "high"})
	}
	if in.actor.Class == ActorIAMUser && !strings.EqualFold(add.MFAUsed, "No") {
		out = append(out, Detection{Key: "login.iam_user", Title: "IAM 用户登录控制台（应使用 SSO）", Severity: "medium"})
	}
	return out
}

// ---------------------------------------------------------------------------
// 凭证泄露信号

var suspiciousUA = []string{"kali", "parrot", "pentoo", "pacu", "cloudgoat", "stratus-red-team", "weirdaal", "nimbostratus"}

var instanceCredOnce = newOnceTracker()

func detectSignals(in *detectInput, burst *deniedTracker) []Detection {
	rec := in.rec
	actor := in.actor
	out := []Detection{}
	if actor.Class == ActorService {
		return out
	}

	ua := strings.ToLower(rec.UserAgent)
	for _, s := range suspiciousUA {
		if strings.Contains(ua, s) {
			out = append(out, Detection{Key: "signal.attack_tool_ua", Title: "可疑客户端（渗透工具特征）", Severity: "high", Detail: rec.UserAgent})
			break
		}
	}

	cfg := in.cfg
	// 实例角色凭证：只有来源 IP 落在 AWS EC2 地址段之外才算被带出（实例公网 IP / NAT EIP 都在 EC2 段内）。
	// 长期 AK 的陌生 IP 由 baseline.go 的 signal.iam_user_new_ip 负责（每个新 IP 只报一次）。
	if isInstanceSession(actor) && !cfg.ipTrusted(rec.SourceIPAddress) {
		ip := net.ParseIP(strings.TrimSpace(rec.SourceIPAddress))
		if ip != nil && ec2Ranges.ready() && !ec2Ranges.contains(ip) &&
			instanceCredOnce.first(actor.ARN+"|"+ip.String(), time.Now(), 6*time.Hour) {
			out = append(out, Detection{Key: "signal.instance_cred_outside", Title: "实例角色凭证在 AWS 之外使用", Severity: "critical",
				Detail: fmt.Sprintf("实例 %s 的角色凭证从非 AWS 地址 %s 调用（不在 AWS EC2 公网地址段内）", actor.Principal, ip)})
		}
	}

	if burst != nil && isDeniedError(rec.ErrorCode) && actor.Class != ActorAutomation {
		if n, fired := burst.hit(actor.ARN, rec.EventTimeParsed(), cfg.AccessDeniedLimit, cfg.AccessDeniedWindow); fired {
			out = append(out, Detection{Key: "signal.access_denied_burst", Title: "短时间内大量权限拒绝（疑似试探权限）", Severity: "medium",
				Detail: fmt.Sprintf("%s 内至少 %d 次", cfg.AccessDeniedWindow, n)})
		}
	}
	return out
}

func isDeniedError(code string) bool {
	switch code {
	case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Client.UnauthorizedOperation", "UnauthorizedAccess":
		return true
	}
	return false
}

// deniedTracker 按「身份 + 时间窗口」统计 AccessDenied 次数，达到阈值时触发一次。
type deniedTracker struct {
	mu      sync.Mutex
	counts  map[string]int
	maxSeen time.Time
}

func newDeniedTracker() *deniedTracker { return &deniedTracker{counts: map[string]int{}} }

func (t *deniedTracker) hit(arn string, at time.Time, limit int, window time.Duration) (int, bool) {
	if limit <= 0 || window <= 0 || arn == "" {
		return 0, false
	}
	bucket := at.Truncate(window)
	key := arn + "|" + bucket.Format(time.RFC3339)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.counts[key]++
	n := t.counts[key]
	if at.After(t.maxSeen) {
		t.maxSeen = at
	}
	if len(t.counts) > 50000 {
		cutoff := t.maxSeen.Add(-6 * window).Format(time.RFC3339)
		for k := range t.counts {
			if idx := strings.LastIndex(k, "|"); idx >= 0 && k[idx+1:] < cutoff {
				delete(t.counts, k)
			}
		}
	}
	return n, n == limit
}

// summarize 合并多个命中，返回最高等级、标题列表、key 列表、明细。
func summarize(ds []Detection) (severity string, titles []string, keys []string, detail string) {
	severity = "low"
	details := []string{}
	seen := map[string]bool{}
	for _, d := range ds {
		severity = maxSeverity(severity, d.Severity)
		if !seen[d.Key+d.Title] {
			titles = append(titles, d.Title)
			keys = append(keys, d.Key)
			seen[d.Key+d.Title] = true
		}
		if d.Detail != "" {
			details = append(details, d.Detail)
		}
	}
	return severity, titles, keys, strings.Join(details, "；")
}
