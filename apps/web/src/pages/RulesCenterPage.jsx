import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import axios from "axios";
import { Alert, Card, Input, Select, Space, Switch, Table, Tabs, Tag, Typography, message } from "antd";
import { ResourceListPage } from "./ResourceListPage";
import { severityColor } from "./DashboardPage";

const API_URL = import.meta.env.VITE_API_URL || "/api";
const SEVERITIES = ["low", "medium", "high", "critical"];

function BuiltinDetections() {
  const [rows, setRows] = useState([]);
  const [loading, setLoading] = useState(true);
  const [keyword, setKeyword] = useState("");
  const [category, setCategory] = useState();
  const [saving, setSaving] = useState("");
  const [api, holder] = message.useMessage();

  const load = async () => {
    setLoading(true);
    try {
      const { data } = await axios.get(`${API_URL}/detections`);
      setRows(data.data || []);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const patch = async (key, body) => {
    setSaving(key);
    try {
      const { data } = await axios.patch(`${API_URL}/detections/${encodeURIComponent(key)}`, body);
      setRows((prev) => prev.map((r) => (r.detection_key === key ? { ...r, ...data.data } : r)));
      api.success("已保存，约 30 秒内生效");
    } catch (error) {
      api.error(error?.response?.data?.message || "保存失败");
    } finally {
      setSaving("");
    }
  };

  const categories = useMemo(() => [...new Set(rows.map((r) => r.category))], [rows]);
  const filtered = rows.filter((r) => {
    if (category && r.category !== category) return false;
    if (!keyword) return true;
    const k = keyword.toLowerCase();
    return [r.detection_key, r.title, r.description, r.scope].some((v) => String(v || "").toLowerCase().includes(k));
  });

  return (
    <Space direction="vertical" size={16} style={{ width: "100%" }}>
      {holder}
      <Alert
        type="info"
        showIcon
        message="内置检测写在 worker 代码里，覆盖私建身份、关闭审计、对公网开放、路由变更、凭证泄露信号等场景，开箱即用。"
        description="这里可以单条关闭，或改成别的风险等级（high / critical 会实时推送，medium / low 进每小时汇总）。改动约 30 秒内生效，只影响之后处理的事件。适用范围里的「自动化」由「设置 → 检测配置 → 自动化角色白名单」决定。"
      />
      <Space wrap>
        <Input.Search placeholder="搜索名称 / 事件名 / 说明" allowClear onChange={(e) => setKeyword(e.target.value)} style={{ width: 280 }} />
        <Select placeholder="分类" allowClear options={categories.map((c) => ({ value: c, label: c }))} onChange={setCategory} style={{ width: 220 }} />
        <Typography.Text type="secondary">共 {filtered.length} 条，已启用 {filtered.filter((r) => r.enabled).length} 条</Typography.Text>
      </Space>
      <Table
        rowKey="detection_key"
        dataSource={filtered}
        loading={loading}
        size="small"
        pagination={false}
        scroll={{ x: 1100 }}
        columns={[
          {
            title: "检测",
            dataIndex: "title",
            width: 280,
            render: (v, r) => (
              <Space direction="vertical" size={0}>
                <Typography.Text strong>{v}</Typography.Text>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>{r.category} · {r.detection_key}</Typography.Text>
              </Space>
            )
          },
          {
            title: "触发条件",
            dataIndex: "description",
            render: (v) => <Typography.Paragraph style={{ margin: 0, fontSize: 12 }} ellipsis={{ rows: 2, expandable: true, symbol: "展开" }}>{v}</Typography.Paragraph>
          },
          { title: "适用身份", dataIndex: "scope", width: 190, render: (v) => <Typography.Text style={{ fontSize: 12 }}>{v}</Typography.Text> },
          {
            title: "风险等级",
            key: "severity",
            width: 170,
            render: (_, r) => (
              <Select
                size="small"
                style={{ width: 150 }}
                value={r.severity_override || ""}
                disabled={saving === r.detection_key}
                onChange={(value) => patch(r.detection_key, { severity_override: value || null })}
                options={[
                  { value: "", label: <span>默认 <Tag color={severityColor(r.default_severity)}>{r.default_severity}</Tag></span> },
                  ...SEVERITIES.map((s) => ({ value: s, label: <Tag color={severityColor(s)}>{s}</Tag> }))
                ]}
              />
            )
          },
          { title: "近 7 天命中", dataIndex: "hits_7d", width: 100, sorter: (a, b) => a.hits_7d - b.hits_7d },
          {
            title: "启用",
            dataIndex: "enabled",
            width: 80,
            fixed: "right",
            render: (v, r) => <Switch size="small" checked={v} loading={saving === r.detection_key} onChange={(checked) => patch(r.detection_key, { enabled: checked })} />
          }
        ]}
      />
    </Space>
  );
}

export function RulesCenterPage() {
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") || "builtin";
  return (
    <Card title="规则中心">
      <Tabs
        activeKey={tab}
        onChange={(key) => setParams({ tab: key })}
        items={[
          { key: "builtin", label: "内置检测", children: <BuiltinDetections /> },
          {
            key: "custom",
            label: "自定义规则",
            children: (
              <Space direction="vertical" size={16} style={{ width: "100%" }}>
                <Alert
                  type="info"
                  showIcon
                  message="自定义规则用来补充内置检测没覆盖的场景：按 事件源 + 事件名 精确匹配，可再限定账号、区域、资源 ID / 操作人 ARN / 来源 IP（支持 * 通配）。"
                  description="命中后按规则里的风险等级告警，并可指定单独的通知渠道。适用于所有身份（含自动化），AWS 服务自身的调用除外。"
                />
                <ResourceListPage resource="alert-rules" />
              </Space>
            )
          }
        ]}
      />
    </Card>
  );
}
