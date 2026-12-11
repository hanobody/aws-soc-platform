import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import axios from "axios";
import { Button, Card, Checkbox, DatePicker, Descriptions, Drawer, Form, Input, Select, Space, Table, Tag, Typography } from "antd";
import { ACTOR_CLASS_LABELS, severityColor } from "./DashboardPage";

const API_URL = import.meta.env.VITE_API_URL || "/api";

function formatDateTime(value) {
  return value ? new Date(value).toLocaleString() : "-";
}

export function HumanActivityPage() {
  const [searchParams] = useSearchParams();
  const [form] = Form.useForm();
  const [rows, setRows] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [page, setPage] = useState({ current: 1, pageSize: 50 });
  const [filters, setFilters] = useState(() => (searchParams.get("actor") ? { actor: searchParams.get("actor") } : {}));
  const [accounts, setAccounts] = useState([]);
  const [detail, setDetail] = useState(null);

  useEffect(() => {
    form.setFieldsValue({ actor: searchParams.get("actor") || undefined });
    axios.get(`${API_URL}/aws-accounts`, { params: { current: 1, pageSize: 500 } }).then(({ data }) => setAccounts(data.data || []));
  }, []);

  useEffect(() => {
    setLoading(true);
    axios
      .get(`${API_URL}/human-activity`, { params: { ...filters, ...page } })
      .then(({ data }) => {
        setRows(data.data || []);
        setTotal(data.total || 0);
      })
      .finally(() => setLoading(false));
  }, [filters, page]);

  const onSearch = (values) => {
    const next = {};
    if (values.actor) next.actor = values.actor.trim();
    if (values.account_id) next.account_id = values.account_id;
    if (values.event_name) next.event_name = values.event_name.trim();
    if (values.actor_class) next.actor_class = values.actor_class;
    if (values.source_ip) next.source_ip = values.source_ip.trim();
    if (values.range?.[0]) next.start = values.range[0].startOf("minute").toISOString();
    if (values.range?.[1]) next.end = values.range[1].endOf("minute").toISOString();
    if (values.flags?.includes("risky")) next.risky = "true";
    if (values.flags?.includes("failed")) next.failed = "true";
    setPage((p) => ({ ...p, current: 1 }));
    setFilters(next);
  };

  const openDetail = async (id) => {
    const { data } = await axios.get(`${API_URL}/human-activity/${id}`);
    setDetail(data.data);
  };

  return (
    <Card title="操作审计（人为写操作）">
      <Typography.Paragraph type="secondary">
        记录员工（SSO / SAML 联合登录，会话名是邮箱）、Root、IAM 用户的每一次写操作，不管有没有命中规则。自动化角色和 AWS 服务的操作不在这里，要查请用「查询中心」。
      </Typography.Paragraph>
      <Form form={form} layout="inline" onFinish={onSearch} style={{ rowGap: 12, marginBottom: 16 }}>
        <Form.Item name="actor"><Input placeholder="操作人（邮箱 / 用户名 / ARN）" allowClear style={{ width: 240 }} /></Form.Item>
        <Form.Item name="account_id">
          <Select
            placeholder="账号"
            allowClear
            showSearch
            optionFilterProp="label"
            style={{ width: 240 }}
            options={accounts.map((a) => ({ value: a.account_id, label: `${a.account_name || "-"} (${a.account_id})` }))}
          />
        </Form.Item>
        <Form.Item name="event_name"><Input placeholder="动作，如 CreateUser" allowClear style={{ width: 200 }} /></Form.Item>
        <Form.Item name="actor_class">
          <Select placeholder="身份类型" allowClear style={{ width: 170 }} options={["sso", "root", "iam_user"].map((v) => ({ value: v, label: ACTOR_CLASS_LABELS[v] }))} />
        </Form.Item>
        <Form.Item name="source_ip"><Input placeholder="来源 IP 前缀" allowClear style={{ width: 160 }} /></Form.Item>
        <Form.Item name="range"><DatePicker.RangePicker showTime /></Form.Item>
        <Form.Item name="flags">
          <Checkbox.Group options={[{ value: "risky", label: "只看命中风险" }, { value: "failed", label: "只看失败" }]} />
        </Form.Item>
        <Form.Item>
          <Space>
            <Button type="primary" htmlType="submit">查询</Button>
            <Button onClick={() => { form.resetFields(); onSearch({}); }}>重置</Button>
          </Space>
        </Form.Item>
      </Form>
      <Table
        rowKey="id"
        size="small"
        loading={loading}
        dataSource={rows}
        scroll={{ x: 1300 }}
        pagination={{
          current: page.current,
          pageSize: page.pageSize,
          total,
          showSizeChanger: true,
          showTotal: (t) => `共 ${t} 条`,
          onChange: (current, pageSize) => setPage({ current, pageSize })
        }}
        columns={[
          { title: "时间", dataIndex: "event_time", width: 170, render: formatDateTime },
          {
            title: "操作人",
            dataIndex: "actor_principal",
            width: 240,
            render: (v, r) => (
              <Space direction="vertical" size={0}>
                <Typography.Text>{v || "-"}</Typography.Text>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>{ACTOR_CLASS_LABELS[r.actor_class] || r.actor_class}{r.actor_role ? ` · ${r.actor_role}` : ""}</Typography.Text>
              </Space>
            )
          },
          {
            title: "账号 / 区域",
            key: "account",
            width: 200,
            render: (_, r) => (
              <Space direction="vertical" size={0}>
                <Typography.Text>{r.account_name || r.account_id}</Typography.Text>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>{r.account_id} · {r.region_code || "-"}</Typography.Text>
              </Space>
            )
          },
          {
            title: "动作",
            dataIndex: "event_name",
            width: 260,
            render: (v, r) => (
              <Space direction="vertical" size={0}>
                <a onClick={() => openDetail(r.id)}>{v}</a>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>{r.event_source}</Typography.Text>
              </Space>
            )
          },
          { title: "资源", dataIndex: "resource_id", width: 200, render: (v, r) => v ? <Typography.Text style={{ fontSize: 12 }}>{r.resource_type ? `${r.resource_type}: ` : ""}{v}</Typography.Text> : "-" },
          { title: "来源 IP", dataIndex: "source_ip", width: 140 },
          { title: "结果", dataIndex: "error_code", width: 120, render: (v) => (v ? <Tag color="orange">{v}</Tag> : <Tag color="green">成功</Tag>) },
          {
            title: "风险",
            dataIndex: "risk_severity",
            width: 200,
            render: (v, r) =>
              v ? (
                <Space size={4} wrap>
                  <Tag color={severityColor(v)}>{v}</Tag>
                  {(r.risk_keys || []).map((k) => <Tag key={k} style={{ fontSize: 11 }}>{k}</Tag>)}
                </Space>
              ) : "-"
          }
        ]}
      />
      <Drawer width={760} open={!!detail} onClose={() => setDetail(null)} title={detail ? `${detail.event_name} · ${formatDateTime(detail.event_time)}` : ""}>
        {detail && (
          <Space direction="vertical" size={16} style={{ width: "100%" }}>
            <Descriptions bordered size="small" column={1}>
              <Descriptions.Item label="操作人 ARN">{detail.actor_arn || "-"}</Descriptions.Item>
              <Descriptions.Item label="AccessKey">{detail.access_key_id || "-"}</Descriptions.Item>
              <Descriptions.Item label="来源 IP">{detail.source_ip || "-"}</Descriptions.Item>
              <Descriptions.Item label="客户端">{detail.user_agent || "-"}</Descriptions.Item>
              <Descriptions.Item label="事件 ID">{detail.event_id}</Descriptions.Item>
            </Descriptions>
            <Typography.Text strong>请求参数</Typography.Text>
            <pre style={{ margin: 0, whiteSpace: "pre-wrap", wordBreak: "break-word", background: "#fafafa", padding: 12 }}>
              {JSON.stringify(detail.request_parameters, null, 2)}
            </pre>
          </Space>
        )}
      </Drawer>
    </Card>
  );
}
