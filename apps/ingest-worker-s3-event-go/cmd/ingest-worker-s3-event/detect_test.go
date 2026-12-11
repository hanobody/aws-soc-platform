package main

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func mustRecord(t *testing.T, raw string) *cloudTrailRecord {
	t.Helper()
	var r cloudTrailRecord
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return &r
}

func testDetectConfig() *DetectConfig {
	return &DetectConfig{
		TrustedNets:        parseCIDRs([]string{"203.0.113.0/24"}),
		Automation:         compilePatterns(append(append([]string{}, defaultAutomationPatterns...), "*:role/terraform-ci")),
		KnownAccounts:      map[string]string{"111111111111": "prod", "222222222222": "dev"},
		AccessDeniedLimit:  3,
		AccessDeniedWindow: 10 * time.Minute,
	}
}

func run(t *testing.T, raw string) (Actor, []Detection) {
	t.Helper()
	cfg := testDetectConfig()
	rec := mustRecord(t, raw)
	actor := classifyActor(rec, cfg)
	in := newDetectInput(rec, actor, cfg)
	ds := append(detectRisks(in), detectSignals(in, newDeniedTracker())...)
	return actor, ds
}

func hasKey(ds []Detection, key string) (Detection, bool) {
	for _, d := range ds {
		if d.Key == key {
			return d, true
		}
	}
	return Detection{}, false
}

const ssoIdentity = `"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_AdministratorAccess_0123456789abcdef/zhangsan@corp.com","accountId":"111111111111","sessionContext":{"sessionIssuer":{"type":"Role","arn":"arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0123456789abcdef","userName":"AWSReservedSSO_AdministratorAccess_0123456789abcdef"}}}`

func TestClassifySSO(t *testing.T) {
	actor, _ := run(t, `{"eventID":"1","eventTime":"2026-12-11T00:00:00Z","eventSource":"ec2.amazonaws.com","eventName":"CreateTags",`+ssoIdentity+`}`)
	if actor.Class != ActorSSO || actor.Principal != "zhangsan@corp.com" || actor.Role != "AdministratorAccess" {
		t.Fatalf("unexpected actor %+v", actor)
	}
}

func TestClassifyAutomationAndMachine(t *testing.T) {
	eks := `{"eventID":"1","eventTime":"2026-12-11T00:00:00Z","eventSource":"ec2.amazonaws.com","eventName":"CreateTags","userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/KarpenterNodeRole-prod/i-0abc","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::111111111111:role/KarpenterNodeRole-prod","userName":"KarpenterNodeRole-prod"}}}}`
	if a, _ := run(t, eks); a.Class != ActorAutomation {
		t.Fatalf("karpenter should be automation, got %s", a.Class)
	}
	app := `{"eventID":"1","eventTime":"2026-12-11T00:00:00Z","eventSource":"ec2.amazonaws.com","eventName":"CreateTags","userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/app-backend/i-0123456789abcdef0","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::111111111111:role/app-backend","userName":"app-backend"}}}}`
	a, _ := run(t, app)
	if a.Class != ActorMachine || !isInstanceSession(a) {
		t.Fatalf("app role should be machine instance session, got %+v", a)
	}
	svc := `{"eventID":"1","eventTime":"2026-12-11T00:00:00Z","eventSource":"kms.amazonaws.com","eventName":"Decrypt","userIdentity":{"type":"AWSService","invokedBy":"ec2.amazonaws.com"}}`
	if a, ds := run(t, svc); a.Class != ActorService || len(ds) != 0 {
		t.Fatalf("aws service should be ignored, got %+v %+v", a, ds)
	}
}

func TestSecurityGroupWorldOpen(t *testing.T) {
	ssh := `{"eventID":"1","eventTime":"2026-12-11T00:00:00Z","eventSource":"ec2.amazonaws.com","eventName":"AuthorizeSecurityGroupIngress","sourceIPAddress":"203.0.113.5",` + ssoIdentity + `,
	"requestParameters":{"groupId":"sg-1","ipPermissions":{"items":[{"ipProtocol":"tcp","fromPort":22,"toPort":22,"ipRanges":{"items":[{"cidrIp":"0.0.0.0/0"}]}}]}}}`
	_, ds := run(t, ssh)
	d, ok := hasKey(ds, "network.sg_world_open")
	if !ok || d.Severity != "critical" || !strings.Contains(d.Detail, "22") {
		t.Fatalf("expected critical sg_world_open, got %+v", ds)
	}

	https := strings.Replace(strings.Replace(ssh, `"fromPort":22`, `"fromPort":443`, 1), `"toPort":22`, `"toPort":443`, 1)
	_, ds = run(t, https)
	if d, ok := hasKey(ds, "network.sg_world_open"); !ok || d.Severity != "high" {
		t.Fatalf("expected high for 443, got %+v", ds)
	}

	modify := `{"eventID":"1","eventTime":"2026-12-11T00:00:00Z","eventSource":"ec2.amazonaws.com","eventName":"ModifySecurityGroupRules",` + ssoIdentity + `,
	"requestParameters":{"ModifySecurityGroupRulesRequest":{"GroupId":"sg-1","SecurityGroupRule":{"SecurityGroupRule":{"IpProtocol":"-1","CidrIpv4":"0.0.0.0/0"},"SecurityGroupRuleId":"sgr-1"}}}}`
	_, ds = run(t, modify)
	if d, ok := hasKey(ds, "network.sg_world_open"); !ok || d.Severity != "critical" {
		t.Fatalf("expected critical for all ports, got %+v", ds)
	}

	internal := strings.Replace(ssh, "0.0.0.0/0", "10.0.0.0/8", 1)
	if _, ds = run(t, internal); len(ds) != 0 {
		t.Fatalf("internal cidr should not alert, got %+v", ds)
	}
}

func TestAutomationOpeningHTTPSIsQuiet(t *testing.T) {
	lb := `{"eventID":"1","eventTime":"2026-12-11T00:00:00Z","eventSource":"ec2.amazonaws.com","eventName":"AuthorizeSecurityGroupIngress","userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/aws-load-balancer-controller-prod/123","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::111111111111:role/aws-load-balancer-controller-prod"}}},
	"requestParameters":{"groupId":"sg-1","ipPermissions":{"items":[{"ipProtocol":"tcp","fromPort":443,"toPort":443,"ipRanges":{"items":[{"cidrIp":"0.0.0.0/0"}]}}]}}}`
	if _, ds := run(t, lb); len(ds) != 0 {
		t.Fatalf("lb controller should not alert, got %+v", ds)
	}
}

func TestCreateAccessKeyFromUntrustedIP(t *testing.T) {
	raw := `{"eventID":"1","eventTime":"2026-12-11T00:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey","sourceIPAddress":"198.51.100.7","userAgent":"Boto3/1.34 (Kali Linux)",
	"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/bob","userName":"bob","accessKeyId":"AKIAEXAMPLE"},"requestParameters":{"userName":"backdoor"}}`
	actor, ds := run(t, raw)
	if actor.Class != ActorIAMUser {
		t.Fatalf("expected iam_user, got %s", actor.Class)
	}
	for _, key := range []string{"iam.create_access_key", "signal.attack_tool_ua"} {
		if _, ok := hasKey(ds, key); !ok {
			t.Fatalf("missing %s in %+v", key, ds)
		}
	}
	sev, _, _, _ := summarize(ds)
	if sev != "critical" {
		t.Fatalf("expected critical, got %s", sev)
	}
}

func TestFailedAttemptDowngraded(t *testing.T) {
	raw := `{"eventID":"1","eventTime":"2026-12-11T00:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateUser","errorCode":"AccessDenied",` + ssoIdentity + `}`
	_, ds := run(t, raw)
	d, ok := hasKey(ds, "iam.create_user")
	if !ok || d.Severity != "high" || !strings.Contains(d.Title, "未成功") {
		t.Fatalf("expected downgraded create_user, got %+v", ds)
	}
}

func TestRootAndMachineIAM(t *testing.T) {
	root := `{"eventID":"1","eventTime":"2026-12-11T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"PutBucketTagging","userIdentity":{"type":"Root","arn":"arn:aws:iam::111111111111:root"}}`
	if _, ds := run(t, root); len(ds) == 0 || ds[0].Severity != "critical" {
		t.Fatalf("root should be critical, got %+v", ds)
	}
	leaked := `{"eventID":"1","eventTime":"2026-12-11T00:00:00Z","eventSource":"iam.amazonaws.com","eventName":"AttachRolePolicy","sourceIPAddress":"198.51.100.7","userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/app-backend/i-0123456789abcdef0","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::111111111111:role/app-backend"}}},
	"requestParameters":{"roleName":"app-backend","policyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}}`
	ec2Ranges.set(parseCIDRs([]string{"52.221.0.0/16"}))
	defer ec2Ranges.set(nil)
	instanceCredOnce = newOnceTracker()
	_, ds := run(t, leaked)
	for _, key := range []string{"machine.iam_write", "iam.admin_grant", "signal.instance_cred_outside"} {
		if _, ok := hasKey(ds, key); !ok {
			t.Fatalf("missing %s in %+v", key, ds)
		}
	}
	terraform := strings.Replace(strings.Replace(leaked, "app-backend/i-0123456789abcdef0", "terraform-ci/gh-run", 1), "role/app-backend\"", "role/terraform-ci\"", 1)
	if _, ds := run(t, terraform); len(ds) != 0 {
		t.Fatalf("registered terraform role should be quiet, got %+v", ds)
	}
}

func TestBucketPolicyPublic(t *testing.T) {
	raw := `{"eventID":"1","eventTime":"2026-12-11T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"PutBucketPolicy",` + ssoIdentity + `,
	"requestParameters":{"bucketName":"b","bucketPolicy":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}}}`
	_, ds := run(t, raw)
	if d, ok := hasKey(ds, "s3.public_policy"); !ok || d.Severity != "critical" {
		t.Fatalf("expected public policy critical, got %+v", ds)
	}
	cond := strings.Replace(raw, `"Resource":"arn:aws:s3:::b/*"`, `"Resource":"arn:aws:s3:::b/*","Condition":{"StringEquals":{"aws:SourceVpce":"vpce-1"}}`, 1)
	_, ds = run(t, cond)
	if d, ok := hasKey(ds, "s3.public_policy"); !ok || d.Severity != "high" {
		t.Fatalf("expected conditional high, got %+v", ds)
	}
}

func TestRoleExternalTrust(t *testing.T) {
	raw := `{"eventID":"1","eventTime":"2026-12-11T00:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateRole","recipientAccountId":"111111111111",` + ssoIdentity + `,
	"requestParameters":{"roleName":"x","assumeRolePolicyDocument":"{\n \"Statement\": [{\"Effect\": \"Allow\", \"Principal\": {\"AWS\": \"arn:aws:iam::999999999999:root\"}, \"Action\": \"sts:AssumeRole\"}]}"}}`
	_, ds := run(t, raw)
	if d, ok := hasKey(ds, "iam.role_trust_external"); !ok || !strings.Contains(d.Detail, "999999999999") {
		t.Fatalf("expected external trust, got %+v", ds)
	}
	internal := strings.Replace(raw, "999999999999", "222222222222", 1)
	if _, ds := run(t, internal); len(ds) != 0 {
		t.Fatalf("org-internal trust should be quiet, got %+v", ds)
	}
}

func TestAccessDeniedBurst(t *testing.T) {
	cfg := testDetectConfig()
	tracker := newDeniedTracker()
	raw := `{"eventID":"1","eventTime":"2026-12-11T00:01:00Z","eventSource":"ec2.amazonaws.com","eventName":"RunInstances","errorCode":"Client.UnauthorizedOperation",` + ssoIdentity + `}`
	rec := mustRecord(t, raw)
	actor := classifyActor(rec, cfg)
	fired := 0
	for i := 0; i < 5; i++ {
		ds := detectSignals(newDetectInput(rec, actor, cfg), tracker)
		if _, ok := hasKey(ds, "signal.access_denied_burst"); ok {
			fired++
		}
	}
	if fired != 1 {
		t.Fatalf("burst should fire exactly once, fired %d", fired)
	}
}

func TestStreamRecords(t *testing.T) {
	doc := `{"Records":[{"eventID":"a"},{"eventID":"b"}],"extra":1}`
	ids := []string{}
	err := streamRecords(strings.NewReader(doc), func(raw json.RawMessage) bool {
		var r cloudTrailRecord
		_ = json.Unmarshal(raw, &r)
		ids = append(ids, r.EventID)
		return true
	})
	if err != nil || strings.Join(ids, ",") != "a,b" {
		t.Fatalf("stream failed: %v %v", err, ids)
	}
}

func TestIPTrusted(t *testing.T) {
	cfg := testDetectConfig()
	cases := map[string]bool{"203.0.113.9": true, "10.1.2.3": true, "ec2.amazonaws.com": true, "AWS Internal": true, "198.51.100.1": false}
	for ip, want := range cases {
		if got := cfg.ipTrusted(ip); got != want {
			t.Fatalf("ipTrusted(%s)=%v want %v", ip, got, want)
		}
	}
}

func TestBuildAIConfig(t *testing.T) {
	direct := buildAIConfig(true, "acct", "", "tok", "workers-ai/@cf/qwen/qwen3-30b-a3b-fp8", "", 15000)
	if direct.URL != "https://api.cloudflare.com/client/v4/accounts/acct/ai/v1/chat/completions" || direct.Model != "@cf/qwen/qwen3-30b-a3b-fp8" {
		t.Fatalf("direct: %+v", direct)
	}
	gw := buildAIConfig(true, "acct", "ai", "tok", "@cf/qwen/qwen3-30b-a3b-fp8", "", 15000)
	if gw.URL != "https://gateway.ai.cloudflare.com/v1/acct/ai/compat/chat/completions" || gw.Model != "workers-ai/@cf/qwen/qwen3-30b-a3b-fp8" {
		t.Fatalf("gateway: %+v", gw)
	}
	if off := buildAIConfig(false, "acct", "", "tok", "m", "", 0); off.URL != "" {
		t.Fatalf("disabled should be empty: %+v", off)
	}
	if got := cleanAIText("<think>x</think>\n 摘要"); got != "摘要" {
		t.Fatalf("clean: %q", got)
	}
}

func TestFederatedEmailSessionIsHuman(t *testing.T) {
	actor, ds := run(t, `{"eventVersion":"1.08","userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/AdminSAML/alice@example.com","sessionContext":{"sessionIssuer":{"type":"Role","arn":"arn:aws:iam::111111111111:role/AdminSAML","userName":"AdminSAML"}}},"eventTime":"2026-12-11T05:56:46Z","eventSource":"ec2.amazonaws.com","eventName":"AuthorizeSecurityGroupIngress","awsRegion":"ap-southeast-1","sourceIPAddress":"198.51.100.30","readOnly":false,"requestParameters":{"groupId":"sg-1","ipPermissions":{"items":[{"ipProtocol":"tcp","fromPort":22,"toPort":22,"ipRanges":{"items":[{"cidrIp":"0.0.0.0/0"}]}}]}},"eventID":"fed-1","recipientAccountId":"111111111111"}`)
	if actor.Class != ActorSSO || actor.Principal != "alice@example.com" || actor.Role != "AdminSAML" {
		t.Fatalf("federated actor = %+v", actor)
	}
	if _, ok := hasKey(ds, "network.sg_world_open"); !ok {
		t.Fatalf("expected sg_world_open, got %+v", ds)
	}
}

func TestDetectionCatalogCoversAllKeys(t *testing.T) {
	cat := map[string]bool{}
	for _, e := range detectionCatalog() {
		if cat[e.Key] {
			t.Fatalf("duplicate catalog key %s", e.Key)
		}
		if _, ok := severityRank[e.Severity]; !ok {
			t.Fatalf("bad severity for %s", e.Key)
		}
		cat[e.Key] = true
	}
	src, err := os.ReadFile("detect.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`Key: "([a-z_]+\.[a-z_]+)"`).FindAllStringSubmatch(string(src), -1) {
		if !cat[m[1]] {
			t.Errorf("detection %s missing from catalog", m[1])
		}
	}
}

func TestDetectionPolicyApply(t *testing.T) {
	p := detectionPolicy{"a.off": {Disabled: true}, "b.sev": {Severity: "critical"}}
	out := p.apply([]Detection{{Key: "a.off", Severity: "high"}, {Key: "b.sev", Severity: "low"}, {Key: "b.sev", Severity: "low", Failed: true}, {Key: "c.keep", Severity: "medium"}})
	if len(out) != 3 || out[0].Severity != "critical" || out[1].Severity != "high" || out[2].Key != "c.keep" {
		t.Fatalf("policy apply = %+v", out)
	}
}

type memBaselineStore struct {
	ips     map[string]map[string]time.Time
	regions map[string]map[string]time.Time
}

func (m *memBaselineStore) loadIPs(context.Context) (map[string]map[string]time.Time, error) {
	return m.ips, nil
}
func (m *memBaselineStore) loadRegions(context.Context) (map[string]map[string]time.Time, error) {
	return m.regions, nil
}
func (m *memBaselineStore) insertIP(_ context.Context, p, ip string, at time.Time, _ string) (bool, error) {
	if m.ips[p] == nil {
		m.ips[p] = map[string]time.Time{}
	}
	if _, ok := m.ips[p][ip]; ok {
		return false, nil
	}
	m.ips[p][ip] = at
	return true, nil
}
func (m *memBaselineStore) insertRegion(_ context.Context, a, r string, at time.Time, _ string) (bool, error) {
	if m.regions[a] == nil {
		m.regions[a] = map[string]time.Time{}
	}
	if _, ok := m.regions[a][r]; ok {
		return false, nil
	}
	m.regions[a][r] = at
	return true, nil
}

func akRecord(t *testing.T, ip, region, event string) *cloudTrailRecord {
	return mustRecord(t, `{"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/s3-global-ops","userName":"s3-global-ops","accessKeyId":"AKIAEXAMPLE"},
"eventTime":"`+time.Now().UTC().Format(time.RFC3339)+`","eventSource":"translate.amazonaws.com","eventName":"`+event+`","awsRegion":"`+region+`",
"sourceIPAddress":"`+ip+`","readOnly":false,"eventID":"e-`+ip+region+`","recipientAccountId":"111111111111"}`)
}

func TestBaselineNewIPAndRegion(t *testing.T) {
	old := time.Now().Add(-30 * 24 * time.Hour)
	store := &memBaselineStore{
		ips:     map[string]map[string]time.Time{"111111111111:s3-global-ops": {"198.51.100.20": old}},
		regions: map[string]map[string]time.Time{"111111111111": {"ap-southeast-1": old}},
	}
	b := newBaselineTracker(store)
	cfg := testDetectConfig()
	cfg.BaselineLearning = 72 * time.Hour
	ctx := context.Background()

	rec := akRecord(t, "198.51.100.20", "ap-southeast-1", "TranslateText")
	if ds, _ := b.check(ctx, rec, classifyActor(rec, cfg), cfg); len(ds) != 0 {
		t.Fatalf("known ip/region should be quiet: %+v", ds)
	}
	rec = akRecord(t, "192.0.2.9", "sa-east-1", "TranslateText")
	ds, _ := b.check(ctx, rec, classifyActor(rec, cfg), cfg)
	if _, ok := hasKey(ds, "signal.iam_user_new_ip"); !ok {
		t.Fatalf("expected new ip alert: %+v", ds)
	}
	if d, ok := hasKey(ds, "region.first_use"); !ok || d.Severity != "high" {
		t.Fatalf("expected region alert: %+v", ds)
	}
	if ds, _ := b.check(ctx, rec, classifyActor(rec, cfg), cfg); len(ds) != 0 {
		t.Fatalf("second time should be quiet: %+v", ds)
	}
	// 可信 IP、AWS 服务来源不告警
	rec = akRecord(t, "203.0.113.7", "ap-southeast-1", "TranslateText")
	if ds, _ := b.check(ctx, rec, classifyActor(rec, cfg), cfg); len(ds) != 0 {
		t.Fatalf("trusted ip should be quiet: %+v", ds)
	}
	rec = akRecord(t, "ecr.amazonaws.com", "ap-southeast-1", "PutImage")
	if ds, _ := b.check(ctx, rec, classifyActor(rec, cfg), cfg); len(ds) != 0 {
		t.Fatalf("service source should be quiet: %+v", ds)
	}
}

func TestBaselineLearningPeriod(t *testing.T) {
	store := &memBaselineStore{ips: map[string]map[string]time.Time{}, regions: map[string]map[string]time.Time{}}
	b := newBaselineTracker(store)
	cfg := testDetectConfig()
	cfg.BaselineLearning = 72 * time.Hour
	for _, ip := range []string{"1.1.1.1", "8.8.8.8"} {
		rec := akRecord(t, ip, "us-west-2", "TranslateText")
		if ds, _ := b.check(context.Background(), rec, classifyActor(rec, cfg), cfg); len(ds) != 0 {
			t.Fatalf("learning period should be quiet: %+v", ds)
		}
	}
	if len(store.ips["111111111111:s3-global-ops"]) != 2 {
		t.Fatalf("should learn ips: %+v", store.ips)
	}
}

func TestComputeAbuse(t *testing.T) {
	_, ds := run(t, `{"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/leaked","userName":"leaked"},"eventTime":"2026-12-11T05:00:00Z","eventSource":"ec2.amazonaws.com","eventName":"RunInstances","awsRegion":"sa-east-1","sourceIPAddress":"203.0.113.5","readOnly":false,"requestParameters":{"instancesSet":{"items":[{"imageId":"ami-1","minCount":20,"maxCount":20}]},"instanceType":"p4d.24xlarge"},"eventID":"m1","recipientAccountId":"111111111111"}`)
	if d, ok := hasKey(ds, "compute.launch_by_key"); !ok || d.Severity != "critical" {
		t.Fatalf("expected critical mining alert: %+v", ds)
	}
	_, ds = run(t, `{"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_Admin_1/dev@corp.com","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::111111111111:role/AWSReservedSSO_Admin_1","userName":"AWSReservedSSO_Admin_1"}}},"eventTime":"2026-12-11T05:00:00Z","eventSource":"ec2.amazonaws.com","eventName":"RunInstances","awsRegion":"ap-southeast-1","sourceIPAddress":"203.0.113.5","readOnly":false,"requestParameters":{"instancesSet":{"items":[{"imageId":"ami-1","minCount":1,"maxCount":1}]},"instanceType":"t3.micro"},"eventID":"m2","recipientAccountId":"111111111111"}`)
	if len(ds) != 0 {
		t.Fatalf("normal human launch should be quiet: %+v", ds)
	}
	if large, n := launchProfile(`"instanceType":"g5.xlarge","maxCount":1`); large != "g5.xlarge" || n != 1 {
		t.Fatalf("launchProfile = %s %d", large, n)
	}
	if large, _ := launchProfile(`"instanceType":"m5.4xlarge"`); large != "" {
		t.Fatalf("m5.4xlarge is not large: %s", large)
	}
}

func TestInstanceCredOutsideAWS(t *testing.T) {
	ec2Ranges.set(parseCIDRs([]string{"52.221.0.0/16", "13.250.0.0/15"}))
	defer ec2Ranges.set(nil)
	instanceCredOnce = newOnceTracker()
	mk := func(ip string) string {
		return `{"eventID":"1","eventTime":"2026-12-11T00:00:00Z","eventSource":"ssm.amazonaws.com","eventName":"UpdateInstanceInformation","sourceIPAddress":"` + ip + `",
	"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/AWSEC2SSM/i-01b9302f3989bf4f0","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::111111111111:role/AWSEC2SSM"}}}}`
	}
	// 实例公网 IP 在 EC2 段内：不报
	if _, ds := run(t, mk("52.221.155.206")); func() bool { _, ok := hasKey(ds, "signal.instance_cred_outside"); return ok }() {
		t.Fatalf("instance inside AWS should not alert: %+v", ds)
	}
	// AWS 之外：critical，且同一实例同一 IP 只报一次
	_, ds := run(t, mk("192.0.2.9"))
	d, ok := hasKey(ds, "signal.instance_cred_outside")
	if !ok || d.Severity != "critical" {
		t.Fatalf("expected critical outside-AWS alert, got %+v", ds)
	}
	if _, ds := run(t, mk("192.0.2.9")); func() bool { _, ok := hasKey(ds, "signal.instance_cred_outside"); return ok }() {
		t.Fatalf("repeat should be suppressed: %+v", ds)
	}
	// 地址段没加载：不报
	ec2Ranges.set(nil)
	instanceCredOnce = newOnceTracker()
	if _, ds := run(t, mk("192.0.2.9")); func() bool { _, ok := hasKey(ds, "signal.instance_cred_outside"); return ok }() {
		t.Fatalf("no ranges loaded should not alert: %+v", ds)
	}
}

func TestParseEC2Ranges(t *testing.T) {
	nets, err := parseEC2Ranges([]byte(`{"prefixes":[{"ip_prefix":"3.0.0.0/15","service":"EC2"},{"ip_prefix":"1.2.3.0/24","service":"S3"}],"ipv6_prefixes":[{"ipv6_prefix":"2406:da18::/32","service":"EC2"}]}`))
	if err != nil || len(nets) != 2 {
		t.Fatalf("expected 2 EC2 prefixes, got %d %v", len(nets), err)
	}
}
