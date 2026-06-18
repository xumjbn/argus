import React, { useEffect, useRef, useState } from 'react';
import { Table, Tag, Badge, Button, Drawer, message, Space, Spin } from 'antd';
import { SafetyCertificateOutlined, ReloadOutlined } from '@ant-design/icons';
import {
  getScans, getScan, getScanFindings,
  type ScanJob, type Finding,
} from '../services/api';
import { PageHeader } from '../components/PageHeader';
import { palette, cardStyle, severityMeta } from '../theme';

const statusMeta: Record<string, { text: string; status: 'processing' | 'success' | 'error' | 'default' }> = {
  running: { text: '扫描中', status: 'processing' },
  completed: { text: '已完成', status: 'success' },
  failed: { text: '失败', status: 'error' },
  pending: { text: '排队中', status: 'default' },
};

const sevCounts = (j: ScanJob) => (
  <Space size={6}>
    {([['critical', j.critical], ['high', j.high], ['medium', j.medium], ['low', j.low], ['info', j.info]] as const).map(([k, v]) =>
      v > 0 ? (
        <span key={k} style={{ fontSize: 12, fontWeight: 700, color: severityMeta[k].color }}>{severityMeta[k].label.slice(0, 1)}{v}</span>
      ) : null
    )}
    {j.total === 0 && j.status === 'completed' ? <span style={{ fontSize: 12, color: palette.success }}>无发现</span> : null}
  </Space>
);

const sevTag = (sev: string) => {
  const m = severityMeta[sev] || severityMeta.unknown;
  return <Tag color={m.color} style={{ borderRadius: 4, fontWeight: 600, border: 'none', color: '#fff' }}>{m.label}</Tag>;
};

export const Scans: React.FC = () => {
  const [scans, setScans] = useState<ScanJob[]>([]);
  const [loading, setLoading] = useState(false);
  const scansRef = useRef<ScanJob[]>([]);
  scansRef.current = scans;

  const [detail, setDetail] = useState<ScanJob | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [findingsLoading, setFindingsLoading] = useState(false);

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
    const t = setInterval(() => {
      const hasRunning = scansRef.current.some((j) => j.status === 'running' || j.status === 'pending');
      if (hasRunning) load(false);
    }, 3000);
    return () => clearInterval(t);
  }, []);

  const openDetail = async (j: ScanJob) => {
    setDetail(j);
    setFindings([]);
    try {
      setFindingsLoading(true);
      const [fresh, fs] = await Promise.all([getScan(j.id), getScanFindings(j.id)]);
      setDetail(fresh);
      setFindings(fs);
    } catch {
      // ignore
    } finally {
      setFindingsLoading(false);
    }
  };

  const columns = [
    { title: '目标', dataIndex: 'target_name', key: 'target_name', render: (t: string, r: ScanJob) => (
      <Space direction="vertical" size={2}>
        <span style={{ fontWeight: 600, color: palette.text }}>{t}</span>
        <span style={{ fontSize: 11, color: palette.textMute, fontFamily: 'monospace' }}>{r.address}</span>
      </Space>
    ) },
    { title: '引擎', dataIndex: 'engines', key: 'engines', render: (s: string) => (
      <Space size={[0, 4]} wrap>{s.split(',').filter(Boolean).map((e) => <Tag key={e} style={{ borderRadius: 4, margin: 0 }}>{e}</Tag>)}</Space>
    ) },
    { title: '状态', dataIndex: 'status', key: 'status', width: 110, render: (s: string) => {
      const m = statusMeta[s] || statusMeta.pending;
      return <Badge status={m.status} text={m.text} />;
    } },
    { title: '发现', key: 'sev', width: 180, render: (_: unknown, j: ScanJob) => sevCounts(j) },
    { title: '总数', dataIndex: 'total', key: 'total', width: 70 },
    { title: '操作', key: 'action', width: 90, render: (_: unknown, j: ScanJob) => (
      <Button type="link" size="small" style={{ padding: 0 }} onClick={() => openDetail(j)}>查看</Button>
    ) },
  ];

  const findingCols = [
    { title: '严重', dataIndex: 'severity', key: 'severity', width: 80, render: (s: string) => sevTag(s) },
    { title: '标题', dataIndex: 'title', key: 'title', render: (t: string, r: Finding) => t || r.identifier || '—' },
    { title: '引擎', dataIndex: 'engine', key: 'engine', width: 100, render: (t: string) => <Tag style={{ borderRadius: 4 }}>{t}</Tag> },
  ];

  return (
    <div style={{ background: palette.bg, minHeight: '100vh' }}>
      <PageHeader
        title="扫描作业"
        subtitle="发起的扫描作业及其状态、归一化发现统计"
        icon={<SafetyCertificateOutlined />}
        extra={<Button icon={<ReloadOutlined />} onClick={() => load(true)}>刷新</Button>}
      />
      <div style={{ padding: '24px 32px 32px' }} className="arg-fade-up">
        <div style={{ ...cardStyle, padding: 4 }}>
          <Table rowKey="id" columns={columns} dataSource={scans} loading={loading} pagination={{ pageSize: 10, showSizeChanger: false }} locale={{ emptyText: '暂无扫描作业，去「扫描目标」发起一次' }} />
        </div>
      </div>

      <Drawer
        title={detail ? `扫描作业 #${detail.id} — ${detail.target_name}` : ''}
        placement="right"
        width={680}
        open={!!detail}
        onClose={() => setDetail(null)}
        styles={{ body: { padding: 24 } }}
      >
        {detail && (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <Badge status={(statusMeta[detail.status] || statusMeta.pending).status} text={(statusMeta[detail.status] || statusMeta.pending).text} />
              <span style={{ color: palette.textSub, fontSize: 13 }}>{sevCounts(detail)}</span>
            </div>
            <div style={{ background: '#f8fafc', border: `1px solid ${palette.border}`, borderRadius: 8, padding: '12px 14px', fontSize: 13, color: '#334155' }}>
              {detail.summary || '（无摘要）'}
            </div>

            <div>
              <div style={{ fontWeight: 600, color: palette.text, marginBottom: 8 }}>发现明细</div>
              {findingsLoading ? (
                <div style={{ textAlign: 'center', padding: 24 }}><Spin /></div>
              ) : (
                <Table rowKey="id" size="small" columns={findingCols} dataSource={findings} pagination={{ pageSize: 8, showSizeChanger: false }} locale={{ emptyText: '无发现' }} />
              )}
            </div>

            {detail.log && (
              <div>
                <div style={{ fontWeight: 600, color: palette.text, marginBottom: 8 }}>执行日志</div>
                <pre style={{ background: '#0c1622', color: '#7dd3fc', padding: 14, borderRadius: 8, fontSize: 12, lineHeight: 1.6, maxHeight: 320, overflow: 'auto', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                  {detail.log}
                </pre>
              </div>
            )}
          </Space>
        )}
      </Drawer>
    </div>
  );
};
