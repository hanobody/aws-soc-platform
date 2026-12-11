package main

import (
	"context"
	"log"
	"sort"
	"strings"
)

// catalogEntry 描述一条内置检测，worker 启动时同步到 detection_catalog 表，供 Web「规则中心 → 内置检测」展示和开关。
type catalogEntry struct {
	Key         string
	Category    string
	Title       string
	Severity    string
	Scope       string
	Description string
}

const (
	scopeAll      = "所有身份（含已登记自动化）"
	scopeNoAuto   = "人 + 未登记角色（自动化白名单除外）"
	scopeHuman    = "仅人（SSO / 联合登录 / Root / IAM 用户）"
	scopeMachine  = "仅未登记角色"
	scopeNonHuman = "所有非 AWS 服务身份"
)

func scopeOf(classes []ActorClass) string {
	switch {
	case len(classes) == len(allNonService):
		return scopeAll
	case len(classes) == len(noAutoClasses):
		return scopeNoAuto
	default:
		return scopeHuman
	}
}

func categoryOf(key string) string {
	prefix := key
	if i := strings.Index(key, "."); i > 0 {
		prefix = key[:i]
	}
	switch prefix {
	case "audit", "org":
		return "关闭审计 / 组织变更"
	case "iam", "sso", "root", "machine":
		return "身份与权限"
	case "network":
		return "网络暴露与路由"
	case "s3", "data", "lambda", "kms":
		return "数据暴露与密钥"
	case "destructive", "ec2", "ssm":
		return "破坏性与主机操作"
	case "login":
		return "登录"
	case "signal", "context", "region":
		return "凭证泄露信号"
	case "compute":
		return "挖矿与资源滥用"
	}
	return "其他"
}

// 参数类 / 登录类 / 信号类检测不在 simpleRules 里，单独列出。
var extraCatalog = []catalogEntry{
	{Key: "root.activity", Title: "Root 账户操作", Severity: "critical", Scope: "Root", Description: "Root 的任何写操作。"},
	{Key: "machine.iam_write", Title: "未登记角色修改 IAM", Severity: "high", Scope: scopeMachine, Description: "不在自动化白名单里的角色对 iam.amazonaws.com 做写操作，常见于凭证泄露后的持久化。正常的 CI/Terraform 角色请加入自动化白名单。"},
	{Key: "network.sg_world_open", Title: "安全组对 0.0.0.0/0 开放", Severity: "critical", Scope: scopeNoAuto, Description: "AuthorizeSecurityGroupIngress / ModifySecurityGroupRules 中出现 0.0.0.0/0 或 ::/0。敏感端口（22/3389/数据库等）或全部端口为 critical，其他端口为 high。"},
	{Key: "network.nacl_world_open", Title: "NACL 入站放通 0.0.0.0/0", Severity: "medium", Scope: scopeNoAuto, Description: "CreateNetworkAclEntry / ReplaceNetworkAclEntry 允许 0.0.0.0/0 入站。"},
	{Key: "s3.public_policy", Title: "S3 桶策略允许任何人访问", Severity: "critical", Scope: scopeNoAuto, Description: "PutBucketPolicy 中 Principal 为 *。带 Condition 时为 high。"},
	{Key: "s3.public_acl", Title: "S3 桶 ACL 设为公开", Severity: "critical", Scope: scopeNoAuto, Description: "PutBucketAcl / PutObjectAcl 授权给 AllUsers / AuthenticatedUsers。"},
	{Key: "s3.public_access_block_off", Title: "关闭 S3 公共访问阻止", Severity: "high", Scope: scopeNoAuto, Description: "DeletePublicAccessBlock，或 PutPublicAccessBlock 把任一开关设为 false。"},
	{Key: "data.public_share", Title: "快照 / AMI 公开共享", Severity: "critical", Scope: scopeNoAuto, Description: "ModifySnapshotAttribute / ModifyImageAttribute 共享给 all，或 RDS 快照共享给 all。"},
	{Key: "data.rds_public", Title: "RDS 设为公网可访问", Severity: "critical", Scope: scopeNoAuto, Description: "CreateDBInstance / ModifyDBInstance 设置 publiclyAccessible=true。"},
	{Key: "lambda.public", Title: "Lambda 对任何人开放", Severity: "high", Scope: scopeNoAuto, Description: "AddPermission 的 principal 为 *，或函数 URL 的 AuthType 为 NONE。"},
	{Key: "ec2.userdata_change", Title: "修改实例 userData", Severity: "high", Scope: scopeNoAuto, Description: "ModifyInstanceAttribute 修改 userData，可被用来在重启时执行任意命令。"},
	{Key: "iam.admin_grant", Title: "授予管理员 / 高权限", Severity: "critical", Scope: scopeNoAuto, Description: "附加 AdministratorAccess / IAMFullAccess 等高权限托管策略，写入 Action:* 的策略，或把用户加入管理员组。"},
	{Key: "iam.user_policy", Title: "给 IAM 用户附加策略", Severity: "medium", Scope: scopeNoAuto, Description: "AttachUserPolicy / PutUserPolicy（非高权限）。"},
	{Key: "iam.role_trust_anyone", Title: "角色信任任何 AWS 主体", Severity: "critical", Scope: scopeNoAuto, Description: "CreateRole / UpdateAssumeRolePolicy 的信任策略 Principal 为 *。"},
	{Key: "iam.role_trust_external", Title: "角色信任外部账户", Severity: "critical", Scope: scopeNoAuto, Description: "信任策略里出现不在「AWS 账号」列表中的账户 ID。"},
	{Key: "login.failure", Title: "控制台登录失败", Severity: "medium", Scope: scopeHuman, Description: "ConsoleLogin 结果为 Failure。"},
	{Key: "login.no_mfa", Title: "IAM 用户未使用 MFA 登录控制台", Severity: "high", Scope: "IAM 用户", Description: "ConsoleLogin 成功且 MFAUsed=No。"},
	{Key: "login.iam_user", Title: "IAM 用户登录控制台", Severity: "medium", Scope: "IAM 用户", Description: "员工应通过 SSO 登录，IAM 用户直接登录控制台属于异常。"},
	{Key: "signal.attack_tool_ua", Title: "可疑客户端（渗透工具特征）", Severity: "high", Scope: scopeNonHuman, Description: "User-Agent 含 kali / parrot / pacu / scoutsuite / prowler 等。"},
	{Key: "signal.instance_cred_outside", Title: "实例角色凭证在实例之外使用", Severity: "high", Scope: scopeMachine, Description: "会话名为 i-xxxx 的实例角色从非可信公网 IP 调用。需要配置「可信 IP」。"},
	{Key: "signal.ak_untrusted_ip", Title: "长期 AK 从非可信 IP 使用", Severity: "high", Scope: "IAM 用户", Description: "IAM 用户的 AK 从不在可信列表里的公网 IP 调用。需要配置「可信 IP」。"},
	{Key: "signal.access_denied_burst", Title: "短时间内大量权限拒绝", Severity: "medium", Scope: scopeNonHuman, Description: "同一身份在窗口期内 AccessDenied 次数超过阈值（检测配置里可调），疑似在试探权限。"},
	{Key: "signal.iam_user_new_ip", Title: "IAM 用户 AK 从陌生 IP 调用", Severity: "high", Scope: "IAM 用户（含自动化白名单里的）", Description: "自动学习每个 IAM 用户用过的公网 IP，出现从未见过的 IP 就告警，同一 IP 只报一次。学习期（检测配置里可调，默认 3 天）内只记录不告警；可信 IP 不告警。"},
	{Key: "signal.iam_user_first_seen", Title: "IAM 用户首次被使用", Severity: "medium", Scope: "IAM 用户", Description: "学习期结束后，出现此前从未调用过的 IAM 用户（新建的用户或长期闲置的用户突然被使用）。"},
	{Key: "region.first_use", Title: "账号首次在该区域写操作", Severity: "high", Scope: scopeNonHuman, Description: "自动学习每个账号有写操作的区域，出现新区域就告警。IAM 用户 / 未登记角色为 high，员工 / 自动化为 medium。每个账号单独计算学习期。"},
	{Key: "compute.launch_by_key", Title: "长期 AK / 未登记角色启动实例", Severity: "high", Scope: "IAM 用户 + 未登记角色", Description: "RunInstances / RequestSpotInstances / RequestSpotFleet / CreateFleet。GPU（p/g/inf/trn/dl）、metal、12xlarge 以上或一次 10 台以上升为 critical（疑似挖矿）。"},
	{Key: "compute.large_launch", Title: "员工启动 GPU、超大或批量实例", Severity: "medium", Scope: scopeHuman, Description: "员工启动 GPU、metal、12xlarge 以上或一次 10 台以上实例。"},
	{Key: "compute.quota_increase", Title: "申请提高服务配额", Severity: "medium", Scope: scopeNoAuto, Description: "RequestServiceQuotaIncrease。挖矿前常先申请 GPU / vCPU 配额；IAM 用户 / 未登记角色发起时为 high。"},
	{Key: "context.untrusted_ip", Title: "来源 IP 不在可信列表（升级）", Severity: "low", Scope: scopeHuman, Description: "人为操作命中其他检测且来源 IP 不可信时，整体风险升一级。需要配置「可信 IP」。"},
}

func detectionCatalog() []catalogEntry {
	byKey := map[string]catalogEntry{}
	order := []string{}
	add := func(e catalogEntry) {
		if _, ok := byKey[e.Key]; !ok {
			order = append(order, e.Key)
		}
		e.Category = categoryOf(e.Key)
		byKey[e.Key] = e
	}
	for _, r := range simpleRules {
		desc := "事件：" + strings.Join(r.Names, "、")
		if r.Source != "" {
			desc = r.Source + " " + desc
		}
		add(catalogEntry{Key: r.Key, Title: r.Title, Severity: r.Severity, Scope: scopeOf(r.Classes), Description: desc})
	}
	for _, e := range extraCatalog {
		add(e)
	}
	out := make([]catalogEntry, 0, len(order))
	for _, k := range order {
		out = append(out, byKey[k])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Category < out[j].Category })
	return out
}

func (c *Consumer) syncDetectionCatalog(ctx context.Context) error {
	entries := detectionCatalog()
	keys := make([]string, 0, len(entries))
	for _, e := range entries {
		keys = append(keys, e.Key)
		if _, err := c.db.Exec(ctx, `
INSERT INTO detection_catalog (detection_key, category, title, default_severity, scope, description)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (detection_key) DO UPDATE SET
  category = EXCLUDED.category, title = EXCLUDED.title, default_severity = EXCLUDED.default_severity,
  scope = EXCLUDED.scope, description = EXCLUDED.description`,
			e.Key, e.Category, e.Title, e.Severity, e.Scope, e.Description); err != nil {
			return err
		}
	}
	_, err := c.db.Exec(ctx, `DELETE FROM detection_catalog WHERE NOT (detection_key = ANY($1))`, keys)
	return err
}

// ---------------------------------------------------------------------------
// 运行时策略：用户在 Web 上关闭某条检测或改了级别

type detectionOverride struct {
	Disabled bool
	Severity string
}

type detectionPolicy map[string]detectionOverride

func (c *Consumer) loadDetectionPolicy(ctx context.Context) detectionPolicy {
	policy := detectionPolicy{}
	rows, err := c.db.Query(ctx, `SELECT detection_key, enabled, COALESCE(severity_override, '') FROM detection_catalog WHERE enabled = FALSE OR severity_override IS NOT NULL`)
	if err != nil {
		log.Printf("load detection policy failed: %v", err)
		return c.getDetectConfig().policyOrEmpty()
	}
	defer rows.Close()
	for rows.Next() {
		var key, sev string
		var enabled bool
		if err := rows.Scan(&key, &enabled, &sev); err == nil {
			if _, ok := severityRank[sev]; !ok {
				sev = ""
			}
			policy[key] = detectionOverride{Disabled: !enabled, Severity: sev}
		}
	}
	return policy
}

func (d *DetectConfig) policyOrEmpty() detectionPolicy {
	if d == nil || d.Policy == nil {
		return detectionPolicy{}
	}
	return d.Policy
}

func (p detectionPolicy) enabled(key string) bool {
	return !p[key].Disabled
}

// apply 去掉被关闭的检测，并按覆盖级别改写（失败的操作仍降一级）。
func (p detectionPolicy) apply(ds []Detection) []Detection {
	if len(p) == 0 {
		return ds
	}
	out := ds[:0]
	for _, d := range ds {
		o, ok := p[d.Key]
		if ok && o.Disabled {
			continue
		}
		if ok && o.Severity != "" {
			d.Severity = o.Severity
			if d.Failed {
				d.Severity = downgrade(d.Severity)
			}
		}
		out = append(out, d)
	}
	return out
}
