import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import axios from "axios";
import { Row, Col, Card, Statistic, Typography, Space, Tag, Table, Button } from "antd";
import { ReloadOutlined } from "@ant-design/icons";

function formatDateTime(value) {
  return value ? new Date(value).toLocaleString() : "-";
}

export function severityColor(value) {
  if (value === "critical") return "red";
  if (value === "high") return "orange";
  if (value === "medium") return "gold";
  if (value === "low") return "blue";
  return "default";
}

export const ACTOR_CLASS_LABELS = {
  sso: "员工（SSO/联合登录）",
  root: "Root",
  iam_user: "IAM 用户",
  machine: "未登记角色",
  automation: "自动化",
  service: "AWS 服务"
};

export function DashboardPage({ apiUrl }) {
  const [stats, setStats] = useState({});
  const [recentAlerts, setRecentAlerts] = useState([]);
  const [people, setPeople] = useState([]);
  const [workers, setWorkers] = useState([]);
  const [queue, setQueue] = useState({});
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const [s, recent, summary, w, q] = await Promise.all([
        axios.get(`${apiUrl}/dashboard/stats`),
        axios.get(`${apiUrl}/dashboard/recent-alerts`),
        axios.get(`${apiUrl}/human-activity-summary`, { params: { hours: 24 } }),
        axios.get(`${apiUrl}/dashboard/workers`),
        axios.get(`${apiUrl}/dashboard/queue`)
      ]);
      setStats(s.data.data || {});
      setRecentAlerts(recent.data.data || []);
      setPeople(summary.data.data || []);
      setWorkers(w.data.data || []);
      setQueue(q.data.data || {});
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const workerTagColor = (health) => (health === "healthy" ? "green" : health === "stale" ? "orange" : "red");

  return (
    <Space direction="vertical" size="large" style={{ width: "100%" }}>
      <Space style={{ justifyContent: "space-between", width: "100%" }}>
        <Typography.Title level={4} style={{ margin: 0 }}>总览（近 24 小时）</Typography.Title>
        <Button icon={<ReloadOutlined />} onClick={load} loading={loading}>刷新</Button>
      </Space>
      <Row gutter={[16, 16]}>
        <Col xs={12} xl={6}><Card loading={loading}><Statistic title="人为写操作" value={stats.humanOps24h ?? 0} /></Card></Col>
        <Col xs={12} xl={6}><Card loading={loading}><Statistic title="操作人数" value={stats.humanActors24h ?? 0} /></Card></Col>
        <Col xs={12} xl={6}><Card loading={loading}><Statistic title="告警" value={stats.alerts24h ?? 0} /></Card></Col>
        <Col xs={12} xl={6}><Card loading={loading}><Statistic title="高危 / 严重告警" value={stats.highAlerts24h ?? 0} valueStyle={{ color: stats.highAlerts24h ? "#cf1322" : undefined }} /></Card></Col>
        <Col xs={12} xl={6}><Card loading={loading}><Statistic title="内置检测（启用 / 总数）" value={stats.builtinEnabled ?? 0} suffix={`/ ${stats.builtinTotal ?? 0}`} /></Card></Col>
        <Col xs={12} xl={6}><Card loading={loading}><Statistic title="自定义规则（启用）" value={stats.customRules ?? 0} /></Card></Col>
        <Col xs={12} xl={6}><Card loading={loading}><Statistic title="AWS 账号" value={stats.awsAccounts ?? 0} /></Card></Col>
        <Col xs={12} xl={6}><Card loading={loading}><Statistic title="SQS 积压（可见 / 处理中）" value={queue.visible ?? "-"} suffix={`/ ${queue.inFlight ?? "-"}`} /></Card></Col>
      </Row>

      <Row gutter={[16, 16]}>
        <Col xs={24} xl={12}>
          <Card title="最近告警" loading={loading} extra={<Link to="/alert-events">全部</Link>}>
            <Table
              dataSource={recentAlerts}
              rowKey="id"
              size="small"
              pagination={false}
              locale={{ emptyText: "暂无告警" }}
              columns={[
                { title: "时间", dataIndex: "event_time", render: formatDateTime, width: 170 },
                { title: "等级", dataIndex: "severity", width: 80, render: (v) => <Tag color={severityColor(v)}>{v}</Tag> },
                { title: "账号", dataIndex: "account_id", width: 130 },
                { title: "动作", dataIndex: "event_name", render: (v, r) => <Link to={`/alert-events/${r.id}`}>{v}</Link> }
              ]}
            />
          </Card>
        </Col>
        <Col xs={24} xl={12}>
          <Card title="操作人排行（风险操作优先）" loading={loading} extra={<Link to="/human-activity">操作审计</Link>}>
            <Table
              dataSource={people}
              rowKey={(r) => `${r.actor_class}:${r.actor_principal}`}
              size="small"
              pagination={{ pageSize: 10, hideOnSinglePage: true }}
              locale={{ emptyText: "近 24 小时没有人为写操作" }}
              columns={[
                {
                  title: "操作人",
                  dataIndex: "actor_principal",
                  render: (v, r) => (
                    <Space direction="vertical" size={0}>
                      <Link to={`/human-activity?actor=${encodeURIComponent(v || "")}`}>{v || "-"}</Link>
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>{ACTOR_CLASS_LABELS[r.actor_class] || r.actor_class}{r.actor_role ? ` · ${r.actor_role}` : ""}</Typography.Text>
                    </Space>
                  )
                },
                { title: "写操作", dataIndex: "ops", width: 80 },
                { title: "风险", dataIndex: "risky_ops", width: 70, render: (v) => (v ? <Tag color="red">{v}</Tag> : 0) },
                { title: "账号数", dataIndex: "accounts", width: 70 },
                { title: "最近", dataIndex: "last_at", width: 170, render: formatDateTime }
              ]}
            />
          </Card>
        </Col>
      </Row>

      <Card title="Worker 状态" loading={loading}>
        <Table
          dataSource={workers}
          rowKey="worker_name"
          size="small"
          pagination={false}
          locale={{ emptyText: "暂无 Worker 状态" }}
          columns={[
            {
              title: "Worker",
              key: "worker_name",
              render: (_, item) => (
                <Space wrap>
                  <Typography.Text strong>{item.worker_name}</Typography.Text>
                  <Tag color={workerTagColor(item.health)}>{item.health}</Tag>
                  <Tag>{item.status}</Tag>
                </Space>
              )
            },
            { title: "最后心跳", dataIndex: "last_heartbeat_at", width: 200, render: (v, item) => `${formatDateTime(v)}（${item.stale_seconds ?? "-"} 秒前）` },
            { title: "最近统计", dataIndex: "last_message", render: (v) => <Typography.Text type="secondary">{v || "-"}</Typography.Text> }
          ]}
        />
      </Card>
    </Space>
  );
}
