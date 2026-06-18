import React, { useEffect, useRef, useState } from 'react';
import { Table, Tag, Badge, Button, Drawer, Typography, Space, message } from 'antd';
import { SafetyCertificateOutlined, ReloadOutlined, BugOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { getScans, getScan, getScanDelta, type ScanJob, type Finding } from '../services/api';
import { PageHeader } from '../components/PageHeader';
import { palette, cardStyle, severityMeta } from '../theme';

const { Text } = Typography;

type JobStatus = ScanJob['status'];
type BadgeStatus = 'processing' | 'success' | 'error' | 'default';

// 作业自有状态（与分诊 statusMeta 不同，故本地定义）
const jobStatusMeta: Record<JobStatus, { text: string; status: BadgeStatus }> = {
  running: { text: '扫描中', status: 'processing' },
  completed: { text: '已完成', status: 'success' },
  failed: { text: '失败', status: 'error' },
  pending: { text: '排队中', status: 'default' },
};

const jobBadge = (s: JobStatus) => {
  const m = jobStatusMeta[s] || jobStatusMeta.pending;
  return <Badge status={m.status} text={m.text} />;
};

// 小号严重程度标签（复用 Findings.tsx 的样式：theme severityMeta 取色）
const sevTag = (s: string) => {
  const m = severityMeta[s] || severityMeta.unknown;
  return (
    <Tag style={{ borderRadius: 4, fontWeight: 600, border: 'none', color: '#fff', background: m.color, margin: 0, fontSize: 11, lineHeight: '18px', padding: '0 6px' }}>
      {m.label}
    </Tag>
  );
};

// 紧凑严重程度计数行：仅展示 >0 的项，颜色取自 theme severityMeta
const sevCounts = (j: ScanJob) => {
  const rows = ([['critical', j.critical], ['high', j.high], ['medium', j.medium], ['low', j.low]] as const)
    .filter(([, v]) => v > 0);
  if (rows.length === 0) {
    return j.total === 0 && j.status === 'completed'
      ? <Text type="secondary" style={{ fontSize: 12 }}>无发现</Text>
      : <Text type="secondary" style={{ fontSize: 12 }}>—</Text>;
  }
  return (
    <Space size={8}>
      {rows.map(([k, v]) => (
        <span key={k} style={{ fontSize: 12, fontWeight: 700, color: severityMeta[k].color }}>
          {severityMeta[k].label}{v}
        </span>
      ))}
    </Space>
  );
};

// 类别计数：漏洞/配置/密钥，仅展示 >0 的部分
const classText = (j: ScanJob) => {
  const parts: string[] = [];
  if (j.vuln_count > 0) parts.push(`漏洞${j.vuln_count}`);
  if (j.misconfig_count > 0) parts.push(`配置${j.misconfig_count}`);
  if (j.secret_count > 0) parts.push(`密钥${j.secret_count}`);
  if (parts.length === 0) return <Text type="secondary" style={{ fontSize: 12 }}>—</Text>;
  return <Text type="secondary" style={{ fontSize: 12 }}>{parts.join(' ')}</Text>;
};

interface ScanConfig {
  scanners?: string[];
  severities?: string[];
  ignore_unfixed?: boolean;
}

const parseConfig = (raw: string): ScanConfig | null => {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as ScanConfig;
  } catch {
    return null;
  }
};

interface DeltaState {
  new: Finding[];
  resolved: Finding[];
}

// 变更列表项：小号严重标签 + 标识 + 受影响包
const deltaItem = (f: Finding) => (
  <div key={f.id} style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '4px 0', fontSize: 12, minWidth: 0 }}>
    {sevTag(f.severity)}
    <span style={{ fontFamily: 'monospace', fontWeight: 600, color: palette.text, whiteSpace: 'nowrap' }}>{f.identifier || '—'}</span>
    <span style={{ fontFamily: 'monospace', color: palette.textMute, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{f.package || '—'}</span>
  </div>
);

export const Scans: React.FC = () => {
  const navigate = useNavigate();
  const [scans, setScans] = useState<ScanJob[]>([]);
  const [loading, setLoading] = useState(false);
  const [detail, setDetail] = useState<ScanJob | null>(null);
  const [open, setOpen] = useState(false);
  const [delta, setDelta] = useState<DeltaState | null>(null);
  const scansRef = useRef<ScanJob[]>([]);
  scansRef.current = scans;

  const load = async (showLoading = false) => {
    try {
      if (showLoading) setLoading(true);
      setScans(await getScans());
    } catch {
      if (showLoading) message.error('获取扫描作业失败');
    } finally {
      if (showLoading) setLoading(false);
    }
  };

  useEffect(() => {
    load(true);
    const t = window.setInterval(() => {
      const active = scansRef.current.some((j) => j.status === 'running' || j.status === 'pending');
      if (active) load(false);
    }, 3000);
    return () => window.clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const openDetail = async (j: ScanJob) => {
    setDetail(j);
    setDelta(null);
    setOpen(true);
    try {
      setDetail(await getScan(j.id));
    } catch {
      message.error('获取扫描详情失败');
    }
    try {
      const d = await getScanDelta(j.id);
      setDelta({ new: d.new || [], resolved: d.resolved || [] });
    } catch {
      // 变更数据获取失败不阻塞详情展示
    }
  };

  const closeDetail = () => {
    setOpen(false);
    setDelta(null);
  };

  const columns = [
    {
      title: '目标', dataIndex: 'target_name', key: 'target_name',
      render: (t: string, r: ScanJob) => (
        <Space direction="vertical" size={1}>
          <span style={{ fontWeight: 600, color: palette.text }}>{t}</span>
          <span style={{ fontSize: 11, color: palette.textMute, fontFamily: 'monospace' }}>{r.address}</span>
        </Space>
      ),
    },
    {
      title: '档案', dataIndex: 'profile_name', key: 'profile_name', width: 130,
      render: (p: string) => (p ? <Tag style={{ borderRadius: 4 }}>{p}</Tag> : <Text type="secondary">—</Text>),
    },
    {
      title: '引擎', dataIndex: 'engine', key: 'engine', width: 100,
      render: (e: string) => <Tag color="cyan" style={{ borderRadius: 4 }}>{e}</Tag>,
    },
    {
      title: '状态', dataIndex: 'status', key: 'status', width: 110,
      render: (s: JobStatus) => jobBadge(s),
    },
    { title: '发现', key: 'sev', width: 180, render: (_: unknown, j: ScanJob) => sevCounts(j) },
    { title: '类别', key: 'class', width: 150, render: (_: unknown, j: ScanJob) => classText(j) },
    {
      title: '增量', key: 'delta', width: 96,
      render: (_: unknown, j: ScanJob) => (
        <Space size={8}>
          {j.new_count > 0 && <span style={{ fontSize: 12, fontWeight: 700, color: palette.success }}>+{j.new_count}</span>}
          {j.resolved_count > 0 && <Text type="secondary" style={{ fontSize: 12 }}>-{j.resolved_count}</Text>}
        </Space>
      ),
    },
    {
      title: '操作', key: 'action', width: 72,
      render: (_: unknown, j: ScanJob) => (
        <a onClick={() => openDetail(j)} style={{ color: palette.primary }}>查看</a>
      ),
    },
  ];

  const cfg = detail ? parseConfig(detail.config_json) : null;
  const newList = delta?.new ?? [];
  const resolvedList = delta?.resolved ?? [];
  const newCount = detail?.new_count ?? newList.length;
  const resolvedCount = detail?.resolved_count ?? resolvedList.length;

  return (
    <div style={{ background: palette.bg, minHeight: '100vh' }}>
      <PageHeader
        title="扫描作业"
        subtitle="编排执行的扫描作业——实时跟踪运行状态、归一化发现统计与执行日志"
        icon={<SafetyCertificateOutlined />}
        extra={<Button icon={<ReloadOutlined />} onClick={() => load(true)}>刷新</Button>}
      />
      <div style={{ padding: '24px 32px 32px' }} className="arg-fade-up">
        <div style={{ ...cardStyle, padding: 4 }}>
          <Table
            rowKey="id"
            columns={columns}
            dataSource={scans}
            loading={loading}
            pagination={{ pageSize: 10, showSizeChanger: false }}
            locale={{ emptyText: '暂无扫描作业，去「扫描目标」发起一次' }}
          />
        </div>
      </div>

      <Drawer
        title={detail ? <Space>{jobBadge(detail.status)}<span>{detail.target_name}</span></Space> : ''}
        placement="right"
        width={680}
        open={open}
        onClose={closeDetail}
        destroyOnHidden
        styles={{ body: { padding: 24 } }}
      >
        {detail && (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <div style={{ background: '#f8fafc', border: `1px solid ${palette.border}`, borderRadius: 8, padding: '12px 14px' }}>
              <div style={{ marginBottom: 8 }}>{jobBadge(detail.status)}</div>
              <Text style={{ color: '#334155', fontSize: 13, whiteSpace: 'pre-wrap' }}>{detail.summary || '（无摘要）'}</Text>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 10 }}>
              <Stat label="漏洞" value={detail.vuln_count} />
              <Stat label="配置" value={detail.misconfig_count} />
              <Stat label="密钥" value={detail.secret_count} />
              <Stat label="可修复" value={detail.fixable_count} color={palette.success} />
              <Stat label="新增" value={detail.new_count} color={palette.success} />
              <Stat label="已解决" value={detail.resolved_count} />
            </div>

            <div>
              <div style={{ fontWeight: 600, color: palette.text, marginBottom: 8 }}>扫描配置</div>
              <div style={{ display: 'grid', gridTemplateColumns: '88px 1fr', rowGap: 8, fontSize: 13 }}>
                <Text type="secondary">扫描器</Text>
                <Text>{cfg?.scanners?.length ? cfg.scanners.join(', ') : '—'}</Text>
                <Text type="secondary">严重度</Text>
                <Text>{cfg?.severities?.length ? cfg.severities.join(', ') : '全部'}</Text>
                <Text type="secondary">仅可修复</Text>
                <Text>{cfg?.ignore_unfixed ? '是' : '否'}</Text>
              </div>
            </div>

            <Button icon={<BugOutlined />} onClick={() => navigate('/findings')}>查看该目标漏洞</Button>

            <div>
              <div style={{ fontWeight: 600, color: palette.text, marginBottom: 8 }}>本次变更（相对上次扫描）</div>
              {newList.length === 0 && resolvedList.length === 0 ? (
                <Text type="secondary" style={{ fontSize: 13 }}>与上次扫描相比无变化</Text>
              ) : (
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
                  <div style={{ border: `1px solid ${palette.border}`, borderLeft: `3px solid ${palette.danger}`, borderRadius: 8, padding: '10px 12px' }}>
                    <div style={{ fontWeight: 600, color: palette.danger, marginBottom: 6, fontSize: 13 }}>新增 ({newCount})</div>
                    <div style={{ maxHeight: 180, overflow: 'auto' }}>
                      {newList.length ? newList.map(deltaItem) : <Text type="secondary" style={{ fontSize: 12 }}>无</Text>}
                    </div>
                  </div>
                  <div style={{ border: `1px solid ${palette.border}`, borderLeft: `3px solid ${palette.success}`, borderRadius: 8, padding: '10px 12px' }}>
                    <div style={{ fontWeight: 600, color: palette.success, marginBottom: 6, fontSize: 13 }}>已修复 ({resolvedCount})</div>
                    <div style={{ maxHeight: 180, overflow: 'auto' }}>
                      {resolvedList.length ? resolvedList.map(deltaItem) : <Text type="secondary" style={{ fontSize: 12 }}>无</Text>}
                    </div>
                  </div>
                </div>
              )}
            </div>

            <div>
              <div style={{ fontWeight: 600, color: palette.text, marginBottom: 8 }}>执行日志</div>
              <pre
                style={{
                  background: '#0c1622',
                  color: '#7dd3fc',
                  padding: '14px 16px',
                  borderRadius: 8,
                  margin: 0,
                  fontSize: 12,
                  lineHeight: 1.6,
                  maxHeight: 320,
                  overflow: 'auto',
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-all',
                }}
              >
                {detail.log || '（无日志输出）'}
              </pre>
            </div>
          </Space>
        )}
      </Drawer>
    </div>
  );
};

const Stat: React.FC<{ label: string; value: number; color?: string }> = ({ label, value, color }) => (
  <div style={{ ...cardStyle, padding: '10px 12px', boxShadow: 'none' }}>
    <div style={{ fontSize: 12, color: palette.textMute }}>{label}</div>
    <div style={{ fontSize: 20, fontWeight: 700, color: color || palette.text }}>{value}</div>
  </div>
);
