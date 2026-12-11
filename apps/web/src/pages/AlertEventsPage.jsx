import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import axios from "axios";
import { Button, Card, DatePicker, Form, Input, Select, Space, Table, Tag, Tooltip, Typography } from "antd";
import { ACTOR_CLASS_LABELS, severityColor } from "./DashboardPage";

const API_URL = import.meta.env.VITE_API_URL || "/api";

const STATUS_META = {
  queued: { color: "processing", label: "待推送" },
  sending: { color: "processing", label: "推送中" },
  digest: { color: "default", label: "待汇总" },
  sent: { color: "green", label: "已推送" },
  digest_sent: { color: "green", label: "已汇总推送" },
  pending: { color: "orange", label: "无通知渠道" },
  notify_failed: { color: "red", label: "推送失败" }
};

function formatDateTime(value) {
  return value ? new Date(value).toLocaleString() : "-";
}

export function AlertEventsPage() {
  const [form] = Form.useForm();
  const [rows, setRows] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [page, setPage] = useState({ current: 1, pageSize: 20 });
  const [filters, setFilters] = useState({});
  const [accounts, setAccounts] = useState([]);

  useEffect(() => {
    axios.get(`${API_URL}/aws-accounts`, { params: { current: 1, pageSize: 500 } }).then(({ data }) => setAccounts(data.data || []));
  }, []);

  useEffect(() => {
    setLoading(true);
    axios
      .get(`${API_URL}/alert-events`, { params: { ...filters, ...page } })
      .then(({ data }) => {
        setRows(data.data || []);
        setTotal(data.total || 0);
      })
      .finally(() => setLoading(false));
  }, [filters, page]);

  const onSearch = (values) => {
    const next = {};
    for (const key of ["actor", "eventName", "resourceId", "sourceIp", "ruleName"]) {
      if (values[key]?.trim()) next[key] = values[key].trim();
    }
    if (values.awsAccountId) next.awsAccountId = values.awsAccountId;
    if (values.alertStatus) next.alertStatus = values.alertStatus;
    if (values.actorClass) next.actorClass = values.actorClass;
    if (values.severity?.length) next.severity = values.severity.join(",");
    if (values.range?.[0]) next.start = values.range[0].toISOString();
    if (values.range?.[1]) next.end = values.range[1].toISOString();
    setPage((p) => ({ ...p, current: 1 }));
    setFilters(next);
  };

  return (
    <Card title="告警事件">
      <Form form={form} layout="inline" onFinish={onSearch} style={{ rowGap: 12, marginBottom: 16 }}>
        <Form.Item name="severity">
          <Select
            mode="multiple"
            allowClear
            placeholder="风险等级"
            style={{ width: 220 }}
            options={["critical", "high", "medium", "low"].map((v) => ({ value: v, label: <Tag color={severityColor(v)}>{v}</Tag> }))}
          />
        </Form.Item>
        <Form.Item name="ruleName"><Input allowClear placeholder="检测项，如 安全组 / AccessKey" style={{ width: 200 }} /></Form.Item>
        <Form.Item name="actor"><Input allowClear placeholder="操作人（邮箱 / 用户名 / ARN）" style={{ width: 220 }} /></Form.Item>
        <Form.Item name="actorClass">
          <Select allowClear placeholder="身份类型" style={{ width: 170 }} options={Object.entries(ACTOR_CLASS_LABELS).filter(([k]) => k !== "service").map(([value, label]) => ({ value, label }))} />
        </Form.Item>
        <Form.Item name="awsAccountId">
          <Select
            allowClear
            showSearch
            optionFilterProp="label"
            placeholder="账号"
            style={{ width: 240 }}
            options={accounts.map((a) => ({ value: a.account_id, label: `${a.account_name || "-"} (${a.account_id})` }))}
          />
        </Form.Item>
        <Form.Item name="eventName"><Input allowClear placeholder="动作，如 CreateUser" style={{ width: 180 }} /></Form.Item>
        <Form.Item name="resourceId"><Input allowClear placeholder="资源 ID" style={{ width: 160 }} /></Form.Item>
        <Form.Item name="sourceIp"><Input allowClear placeholder="来源 IP" style={{ width: 140 }} /></Form.Item>
        <Form.Item name="alertStatus">
          <Select allowClear placeholder="通知状态" style={{ width: 140 }} options={Object.entries(STATUS_META).map(([value, m]) => ({ value, label: m.label }))} />
        </Form.Item>
        <Form.Item name="range"><DatePicker.RangePicker showTime /></Form.Item>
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
        scroll={{ x: 1400 }}
        pagination={{
          current: page.current,
          pageSize: page.pageSize,
          total,
          showSizeChanger: true,
          showTotal: (t) => `共 ${t} 条`,
          onChange: (current, pageSize) => setPage({ current, pageSize })
        }}
        columns={[
          { title: "发生时间", dataIndex: "event_time", width: 170, render: formatDateTime },
          { title: "等级", dataIndex: "severity", width: 90, render: (v) => <Tag color={severityColor(v)}>{v}</Tag> },
          {
            title: "检测项",
            dataIndex: "matched_rule_name",
            width: 300,
            render: (v, r) => (
              <Space direction="vertical" size={2}>
                <Link to={`/alert-events/${r.id}`}>
                  {String(v || r.event_name)
                    .split(" / ")
                    .map((t, i) => <div key={i}>{t}</div>)}
                </Link>
                {r.detection_detail ? (
                  <Typography.Text type="secondary" style={{ fontSize: 12 }} ellipsis={{ tooltip: r.detection_detail }}>
                    {r.detection_detail.split("\n")[0]}
                  </Typography.Text>
                ) : null}
              </Space>
            )
          },
          {
            title: "操作人",
            dataIndex: "actor_principal",
            width: 230,
            render: (v, r) => (
              <Space direction="vertical" size={0}>
                <Tooltip title={r.user_arn}><Typography.Text>{v || "-"}</Typography.Text></Tooltip>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>{ACTOR_CLASS_LABELS[r.actor_class] || r.actor_class || "-"}</Typography.Text>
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
            title: "动作 / 资源",
            key: "action",
            width: 260,
            render: (_, r) => (
              <Space direction="vertical" size={0}>
                <Typography.Text>{r.event_name}</Typography.Text>
                <Typography.Text type="secondary" style={{ fontSize: 12 }} ellipsis={{ tooltip: r.resource_id }}>
                  {r.resource_id ? `${r.resource_type ? `${r.resource_type}: ` : ""}${r.resource_id}` : r.event_source}
                </Typography.Text>
              </Space>
            )
          },
          { title: "来源 IP", dataIndex: "source_ip", width: 140 },
          {
            title: "通知",
            dataIndex: "alert_status",
            width: 120,
            render: (v, r) => {
              const m = STATUS_META[v] || { color: "default", label: v };
              const tag = <Tag color={m.color}>{m.label}</Tag>;
              return r.notification_error ? <Tooltip title={r.notification_error}>{tag}</Tooltip> : tag;
            }
          }
        ]}
      />
    </Card>
  );
}
