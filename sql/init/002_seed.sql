-- 基础数据：默认通知渠道（需在控制台补 bot token / chat id）、账号、区域、资源与事件目录
-- 原来的「默认规则」已删除：风险检测由 worker 内置规则完成，alert_rules 只放自定义补充规则。

INSERT INTO notification_channels (channel_name, channel_type, enabled)
VALUES ('default-telegram', 'telegram', TRUE)
ON CONFLICT DO NOTHING;

INSERT INTO account_notification_routes (account_id, project_name, environment, channel_id, enabled)
SELECT '*', 'default', 'default', nc.id, TRUE
FROM notification_channels nc
WHERE nc.channel_name = 'default-telegram'
ON CONFLICT (account_id, channel_id) DO NOTHING;

INSERT INTO aws_accounts (account_id, account_name, note)
VALUES
  ('111111111111', 'example-prod', '示例账号，部署后在「基础配置 → AWS 账号」里换成自己的'),
  ('222222222222', 'example-dev', '示例账号')
ON CONFLICT (account_id) DO UPDATE SET
  account_name = EXCLUDED.account_name,
  note = COALESCE(NULLIF(aws_accounts.note, ''), EXCLUDED.note);

INSERT INTO aws_regions (region_code, display_name, region_group)
VALUES
  ('af-south-1', 'Africa (Cape Town)', 'Africa'),
  ('ap-east-1', 'Asia Pacific (Hong Kong)', 'Asia Pacific'),
  ('ap-east-2', 'Asia Pacific (Taipei)', 'Asia Pacific'),
  ('ap-northeast-1', 'Asia Pacific (Tokyo)', 'Asia Pacific'),
  ('ap-northeast-2', 'Asia Pacific (Seoul)', 'Asia Pacific'),
  ('ap-northeast-3', 'Asia Pacific (Osaka)', 'Asia Pacific'),
  ('ap-south-1', 'Asia Pacific (Mumbai)', 'Asia Pacific'),
  ('ap-south-2', 'Asia Pacific (Hyderabad)', 'Asia Pacific'),
  ('ap-southeast-1', 'Asia Pacific (Singapore)', 'Asia Pacific'),
  ('ap-southeast-2', 'Asia Pacific (Sydney)', 'Asia Pacific'),
  ('ap-southeast-3', 'Asia Pacific (Jakarta)', 'Asia Pacific'),
  ('ap-southeast-4', 'Asia Pacific (Melbourne)', 'Asia Pacific'),
  ('ap-southeast-5', 'Asia Pacific (Malaysia)', 'Asia Pacific'),
  ('ap-southeast-6', 'Asia Pacific (New Zealand)', 'Asia Pacific'),
  ('ap-southeast-7', 'Asia Pacific (Thailand)', 'Asia Pacific'),
  ('ca-central-1', 'Canada (Central)', 'Canada'),
  ('ca-west-1', 'Canada (Calgary)', 'Canada'),
  ('eu-central-1', 'Europe (Frankfurt)', 'Europe'),
  ('eu-central-2', 'Europe (Zurich)', 'Europe'),
  ('eu-north-1', 'Europe (Stockholm)', 'Europe'),
  ('eu-south-1', 'Europe (Milan)', 'Europe'),
  ('eu-south-2', 'Europe (Spain)', 'Europe'),
  ('eu-west-1', 'Europe (Ireland)', 'Europe'),
  ('eu-west-2', 'Europe (London)', 'Europe'),
  ('eu-west-3', 'Europe (Paris)', 'Europe'),
  ('il-central-1', 'Israel (Tel Aviv)', 'Israel'),
  ('me-central-1', 'Middle East (UAE)', 'Middle East'),
  ('me-south-1', 'Middle East (Bahrain)', 'Middle East'),
  ('mx-central-1', 'Mexico (Central)', 'Mexico'),
  ('sa-east-1', 'South America (São Paulo)', 'South America'),
  ('us-east-1', 'United States (N. Virginia)', 'United States'),
  ('us-east-2', 'United States (Ohio)', 'United States'),
  ('us-west-1', 'United States (N. California)', 'United States'),
  ('us-west-2', 'United States (Oregon)', 'United States')
ON CONFLICT (region_code) DO NOTHING;

INSERT INTO resource_types (code, display_name, aws_service, event_source, description)
VALUES
  ('ec2-instance', 'EC2 实例', 'EC2', 'ec2.amazonaws.com', 'EC2 instance lifecycle and configuration resources'),
  ('security-group', '安全组', 'EC2', 'ec2.amazonaws.com', 'Security Group rule and membership changes'),
  ('iam-entity', 'IAM 对象', 'IAM', 'iam.amazonaws.com', 'Generic IAM entities when the specific subtype is not identified'),
  ('iam-user', 'IAM 用户', 'IAM', 'iam.amazonaws.com', 'IAM user changes'),
  ('iam-role', 'IAM 角色', 'IAM', 'iam.amazonaws.com', 'IAM role and permission changes'),
  ('iam-group', 'IAM 用户组', 'IAM', 'iam.amazonaws.com', 'IAM group changes'),
  ('iam-policy', 'IAM 策略', 'IAM', 'iam.amazonaws.com', 'IAM managed or inline policy changes'),
  ('iam-instance-profile', 'IAM Instance Profile', 'IAM', 'iam.amazonaws.com', 'IAM instance profile changes'),
  ('iam-access-key', 'IAM Access Key', 'IAM', 'iam.amazonaws.com', 'IAM access key lifecycle changes')
ON CONFLICT (code) DO NOTHING;

INSERT INTO event_types (resource_type_code, event_source, event_name, display_name, severity, description)
VALUES
  ('iam-access-key', 'iam.amazonaws.com', 'CreateAccessKey', '创建 IAM Access Key', 'high', 'IAM access key created'),
  ('ec2-instance', 'ec2.amazonaws.com', 'RunInstances', '创建 EC2 实例', 'high', 'EC2 instance created'),
  ('ec2-instance', 'ec2.amazonaws.com', 'StartInstances', '启动 EC2 实例', 'medium', 'EC2 instance started'),
  ('ec2-instance', 'ec2.amazonaws.com', 'StopInstances', '停止 EC2 实例', 'medium', 'EC2 instance stopped'),
  ('ec2-instance', 'ec2.amazonaws.com', 'RebootInstances', '重启 EC2 实例', 'medium', 'EC2 instance rebooted'),
  ('ec2-instance', 'ec2.amazonaws.com', 'TerminateInstances', '删除 EC2 实例', 'high', 'EC2 instance terminated'),
  ('ec2-instance', 'ec2.amazonaws.com', 'ModifyInstanceAttribute', '修改 EC2 实例属性', 'high', 'EC2 instance attribute changed'),
  ('security-group', 'ec2.amazonaws.com', 'CreateSecurityGroup', '创建安全组', 'medium', 'Security group created'),
  ('security-group', 'ec2.amazonaws.com', 'DeleteSecurityGroup', '删除安全组', 'high', 'Security group deleted'),
  ('security-group', 'ec2.amazonaws.com', 'AuthorizeSecurityGroupIngress', '开放安全组入站规则', 'high', 'Security group ingress allowed'),
  ('security-group', 'ec2.amazonaws.com', 'RevokeSecurityGroupIngress', '撤销安全组入站规则', 'medium', 'Security group ingress revoked'),
  ('security-group', 'ec2.amazonaws.com', 'AuthorizeSecurityGroupEgress', '开放安全组出站规则', 'high', 'Security group egress allowed'),
  ('security-group', 'ec2.amazonaws.com', 'RevokeSecurityGroupEgress', '撤销安全组出站规则', 'medium', 'Security group egress revoked'),
  ('security-group', 'ec2.amazonaws.com', 'ModifySecurityGroupRules', '修改安全组规则', 'high', 'Security group rules changed'),
  ('security-group', 'ec2.amazonaws.com', 'UpdateSecurityGroupRuleDescriptionsIngress', '更新安全组入站规则描述', 'medium', 'Security group ingress rule description updated'),
  ('security-group', 'ec2.amazonaws.com', 'UpdateSecurityGroupRuleDescriptionsEgress', '更新安全组出站规则描述', 'medium', 'Security group egress rule description updated'),
  ('iam-role', 'sts.amazonaws.com', 'AssumeRole', '切换 IAM 角色', 'medium', 'STS AssumeRole executed')
ON CONFLICT (event_source, event_name) DO NOTHING;

INSERT INTO rule_config_state (scope, version)
VALUES ('alert_rules', 1)
ON CONFLICT (scope) DO NOTHING;
