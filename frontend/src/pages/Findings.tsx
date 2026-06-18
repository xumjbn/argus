import React, { useEffect, useState } from 'react';
import { Table, Tag, Select, Button, Drawer, Typography, message, Space, Input, Segmented, Tooltip, DatePicker } from 'antd';
import { BugOutlined, ReloadOutlined, DownloadOutlined, CheckCircleOutlined, StopOutlined, SafetyOutlined, RedoOutlined, FireOutlined, ThunderboltFilled } from '@ant-design/icons';
import {
  getFindings, triageFinding, getTargets, trivyignoreUrl, refreshIntel,
  type Finding, type FindingStatus, type Target,
} from '../services/api';
import { PageHeader } from '../components/PageHeader';
import { palette, cardStyle, severityMeta, SEVERITY_ORDER, statusMeta, classMeta } from '../theme';

const kevTag = () => (
  <Tag icon={<FireOutlined />} color="red" style={{ borderRadius: 4, fontWeight: 700, margin: 0 }}>在野利用</Tag>
);
const priColor = (p: number) => (p >= 700 ? '#b91c1c' : p >= 450 ? '#ea580c' : p >= 250 ? '#d97706' : '#64748b');

const { Text, Paragraph } = Typography;

const sevTag = (s: string) => {
  const m = severityMeta[s] || severityMeta.unknown;
  return <Tag style={{ borderRadius: 4, fontWeight: 600, border: 'none', color: '#fff', background: m.color }}>{m.label}</Tag>;
};
const statusTag = (s: string) => {
  const m = statusMeta[s] || statusMeta.open;
  return <Tag style={{ borderRadius: 4, border: 'none', color: '#fff', background: m.color }}>{m.label}</Tag>;
};

export const Findings: React.FC = () => {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [loading, setLoading] = useState(false);
  const [targetId, setTargetId] = useState<number | undefined>();
  const [status, setStatus] = useState<string>('open');
  const [severity, setSeverity] = useState<string | undefined>();
  const [cls, setCls] = useState<string | undefined>();
  const [fixable, setFixable] = useState<string>('all');
  const [kev, setKev] = useState(false);
  const [sortMode, setSortMode] = useState<'priority' | 'severity'>('priority');
  const [q, setQ] = useState('');
  const [selected, setSelected] = useState<Finding | null>(null);
  const [note, setNote] = useState('');
  const [acceptUntil, setAcceptUntil] = useState<string>('');
  const [refreshing, setRefreshing] = useState(false);

  const load = async () => {
    try {
      setLoading(true);
      const params: Record<string, unknown> = { q: q || undefined };
      if (targetId) params.target_id = targetId;
      if (status !== 'all') params.status = status;
      if (severity) params.severity = severity;
      if (cls) params.class = cls;
      if (fixable !== 'all') params.fixable = fixable === 'yes';
      if (kev) params.kev = true;
      params.sort = sortMode;
      setFindings(await getFindings(params));
    } catch {
      message.error('获取漏洞失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    getTargets().then(setTargets).catch(() => undefined);
  }, []);
  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targetId, status, severity, cls, fixable, kev, sortMode, q]);

  const onRefreshIntel = async () => {
    try {
      setRefreshing(true);
      const r = await refreshIntel();
      message.success(r.message);
      load();
    } catch {
      message.error('刷新威胁情报失败');
    } finally {
      setRefreshing(false);
    }
  };

  const triage = async (f: Finding, s: FindingStatus, until?: string) => {
    try {
      await triageFinding(f.id, s, s === f.status ? f.note : note || f.note, until);
      message.success(`已标记为「${statusMeta[s].label}」`);
      setSelected(null);
      setNote('');
      load();
    } catch (e) {
      const err = e as { message?: string };
      message.error(err?.message || '操作失败');
    }
  };

  const openDrawer = (f: Finding) => {
    setSelected(f);
    setNote(f.note || '');
    setAcceptUntil('');
  };

  const columns = [
    {
      title: '优先级',
      dataIndex: 'priority',
      key: 'priority',
      width: 90,
      render: (p: number, r: Finding) => (
        <Tooltip title="合成优先级 0-1000：CVSS + EPSS + 在野利用(KEV) + 可修复 + 老化；KEV 恒居 700+">
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontWeight: 800, fontSize: 15, color: priColor(p), fontFamily: 'monospace' }}>
            {r.is_kev && <ThunderboltFilled style={{ color: '#dc2626', fontSize: 12 }} />}
            {Math.round(p)}
          </span>
        </Tooltip>
      ),
    },
    { title: '严重', dataIndex: 'severity', key: 'severity', width: 72, render: (s: string) => sevTag(s) },
    {
      title: 'EPSS',
      dataIndex: 'epss_percentile',
      key: 'epss',
      width: 70,
      render: (v: number) =>
        v > 0 ? (
          <Tooltip title="EPSS 利用概率百分位（越高越可能被利用）">
            <span style={{ fontFamily: 'monospace', color: v >= 0.7 ? severityMeta.high.color : palette.textSub }}>{(v * 100).toFixed(0)}%</span>
          </Tooltip>
        ) : (
          <span style={{ color: palette.textMute }}>—</span>
        ),
    },
    {
      title: 'CVSS',
      dataIndex: 'cvss_score',
      key: 'cvss',
      width: 72,
      render: (v: number) =>
        v > 0 ? (
          <span style={{ fontWeight: 700, fontFamily: 'monospace', color: v >= 9 ? severityMeta.critical.color : v >= 7 ? severityMeta.high.color : v >= 4 ? severityMeta.medium.color : palette.textSub }}>
            {v.toFixed(1)}
          </span>
        ) : (
          <span style={{ color: palette.textMute }}>—</span>
        ),
    },
    {
      title: '漏洞 / 标题',
      dataIndex: 'title',
      key: 'title',
      render: (t: string, r: Finding) => (
        <Space direction="vertical" size={1}>
          <Space size={6} align="center" style={{ flexWrap: 'wrap' }}>
            {r.is_kev && kevTag()}
            <a onClick={() => openDrawer(r)} style={{ color: palette.text, fontWeight: 500 }}>{t || r.identifier || '—'}</a>
          </Space>
          <Text type="secondary" style={{ fontSize: 11, fontFamily: 'monospace' }}>{r.identifier}</Text>
        </Space>
      ),
    },
    {
      title: '受影响 / 修复',
      key: 'pkg',
      render: (_: unknown, r: Finding) => (
        <span style={{ fontFamily: 'monospace', fontSize: 12 }}>
          {r.package || '—'}
          {r.fixable && <span style={{ color: palette.success }}> → {r.fixed_version}</span>}
        </span>
      ),
    },
    {
      title: '可修复',
      dataIndex: 'fixable',
      key: 'fixable',
      width: 84,
      render: (v: boolean) =>
        v ? <Tag color="green" style={{ borderRadius: 4 }}>有修复</Tag> : <Tag style={{ borderRadius: 4, color: palette.textMute }}>暂无</Tag>,
    },
    { title: '类别', dataIndex: 'class', key: 'class', width: 72, render: (c: string) => {
      const m = classMeta[c] || { label: c, color: 'default' };
      return <Tag color={m.color} style={{ borderRadius: 4 }}>{m.label}</Tag>;
    } },
    { title: '状态', dataIndex: 'status', key: 'status', width: 90, render: (s: string) => statusTag(s) },
  ];

  return (
    <div style={{ background: palette.bg, minHeight: '100vh' }}>
      <PageHeader
        title="漏洞分诊"
        subtitle="跨扫描跟踪的漏洞实体——分诊误报 / 已接受 / 待修复，状态在多次扫描间保留"
        icon={<BugOutlined />}
        extra={
          <Space>
            <Button icon={<FireOutlined />} loading={refreshing} onClick={onRefreshIntel}>刷新威胁情报</Button>
            <Button icon={<DownloadOutlined />} href={trivyignoreUrl(targetId)} target="_blank">导出 .trivyignore</Button>
            <Button icon={<ReloadOutlined />} onClick={load}>刷新</Button>
          </Space>
        }
      />
      <div style={{ padding: '24px 32px 32px' }} className="arg-fade-up">
        <div style={{ ...cardStyle, padding: '14px 18px', marginBottom: 18, display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center' }}>
          <Select placeholder="全部目标" style={{ width: 180 }} allowClear value={targetId} onChange={(v) => setTargetId(v)}
            options={targets.map((t) => ({ label: t.name, value: t.id }))} />
          <Segmented
            value={status}
            onChange={(v) => setStatus(v as string)}
            options={[
              { label: '待处理', value: 'open' },
              { label: '误报', value: 'false_positive' },
              { label: '已接受', value: 'accepted' },
              { label: '已修复', value: 'fixed' },
              { label: '全部', value: 'all' },
            ]}
          />
          <Select placeholder="严重度" style={{ width: 120 }} allowClear value={severity} onChange={(v) => setSeverity(v)}
            options={SEVERITY_ORDER.map((s) => ({ label: severityMeta[s].label, value: s }))} />
          <Select placeholder="类别" style={{ width: 110 }} allowClear value={cls} onChange={(v) => setCls(v)}
            options={Object.keys(classMeta).map((k) => ({ label: classMeta[k].label, value: k }))} />
          <Select style={{ width: 130 }} value={fixable} onChange={(v) => setFixable(v)}
            options={[{ label: '可修复:全部', value: 'all' }, { label: '仅可修复', value: 'yes' }, { label: '仅无修复', value: 'no' }]} />
          <Button type={kev ? 'primary' : 'default'} danger={kev} icon={<FireOutlined />} onClick={() => setKev((v) => !v)}>仅在野利用</Button>
          <Segmented value={sortMode} onChange={(v) => setSortMode(v as 'priority' | 'severity')}
            options={[{ label: '按优先级', value: 'priority' }, { label: '按严重度', value: 'severity' }]} />
          <Input.Search placeholder="搜索 CVE/包/标题" allowClear style={{ width: 190 }} onSearch={(v) => setQ(v)} onChange={(e) => { if (!e.target.value) setQ(''); }} />
          <Text type="secondary" style={{ fontSize: 13, marginLeft: 'auto' }}>共 {findings.length} 项</Text>
        </div>

        <div style={{ ...cardStyle, padding: 4 }}>
          <Table rowKey="id" columns={columns} dataSource={findings} loading={loading}
            pagination={{ pageSize: 12, showSizeChanger: false }}
            locale={{ emptyText: '无匹配漏洞——去「扫描目标」发起扫描，或调整筛选' }} />
        </div>
      </div>

      <Drawer
        title={selected ? <Space>{sevTag(selected.severity)}{statusTag(selected.status)}<span>{selected.title || selected.identifier}</span></Space> : ''}
        placement="right" width={620} open={!!selected} onClose={() => setSelected(null)} styles={{ body: { padding: 24 } }}
      >
        {selected && (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <div style={{ display: 'grid', gridTemplateColumns: '90px 1fr', rowGap: 8, fontSize: 13 }}>
              <Text type="secondary">优先级</Text>
              <Text style={{ fontWeight: 800, fontFamily: 'monospace', color: priColor(selected.priority) }}>{Math.round(selected.priority)} / 1000</Text>
              <Text type="secondary">威胁情报</Text>
              <span>
                {selected.is_kev ? kevTag() : <Text type="secondary">非 KEV（未列入在野利用目录）</Text>}
                {selected.epss_percentile > 0 && <Text style={{ marginLeft: 8 }}>EPSS {(selected.epss_percentile * 100).toFixed(0)}% 百分位（概率 {(selected.epss_score * 100).toFixed(1)}%）</Text>}
              </span>
              {selected.identifier && <><Text type="secondary">标识</Text><Text style={{ fontFamily: 'monospace' }}>{selected.identifier}</Text></>}
              <Text type="secondary">受影响</Text><Text style={{ fontFamily: 'monospace' }}>{selected.package || '—'}</Text>
              <Text type="secondary">修复</Text>
              <Text style={{ fontFamily: 'monospace', color: selected.fixable ? palette.success : palette.textMute }}>
                {selected.fixable ? `升级至 ${selected.fixed_version}` : '暂无修复版本'}
              </Text>
              {selected.location && <><Text type="secondary">位置</Text><Text style={{ fontFamily: 'monospace', wordBreak: 'break-all' }}>{selected.location}</Text></>}
              {selected.accepted_until && <><Text type="secondary">接受至</Text><Text>{new Date(selected.accepted_until).toLocaleDateString()}</Text></>}
              <Text type="secondary">出现次数</Text><Text>{selected.times_seen} 次扫描</Text>
            </div>

            {selected.description && (
              <div>
                <div style={{ fontWeight: 600, color: palette.text, marginBottom: 6 }}>描述</div>
                <Paragraph style={{ color: palette.textSub, whiteSpace: 'pre-wrap', margin: 0 }}>{selected.description}</Paragraph>
              </div>
            )}
            {selected.reference && (
              <div style={{ wordBreak: 'break-all' }}>
                <div style={{ fontWeight: 600, color: palette.text, marginBottom: 6 }}>参考</div>
                {selected.reference.split(' ').filter(Boolean).map((u) => <div key={u}><a href={u} target="_blank" rel="noreferrer">{u}</a></div>)}
              </div>
            )}

            {/* 分诊 */}
            <div style={{ borderTop: `1px solid ${palette.border}`, paddingTop: 16 }}>
              <div style={{ fontWeight: 600, color: palette.text, marginBottom: 10 }}>分诊处置</div>
              <Input.TextArea rows={2} placeholder="处置说明（可选，会随状态保存）" value={note} onChange={(e) => setNote(e.target.value)} style={{ marginBottom: 12 }} />
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
                <Text type="secondary" style={{ fontSize: 13 }}>接受至（可选，到期自动回到待处理）：</Text>
                <DatePicker format="YYYY-MM-DD" placeholder="到期日，不填=永久" onChange={(_, ds) => setAcceptUntil(Array.isArray(ds) ? '' : ds)} />
              </div>
              <Space wrap>
                <Button danger icon={<StopOutlined />} onClick={() => triage(selected, 'false_positive')}>标记误报</Button>
                <Button icon={<SafetyOutlined />} onClick={() => triage(selected, 'accepted', acceptUntil || undefined)}>接受风险</Button>
                <Button icon={<CheckCircleOutlined />} style={{ color: palette.success, borderColor: palette.success }} onClick={() => triage(selected, 'fixed')}>标记已修复</Button>
                {selected.status !== 'open' && <Button icon={<RedoOutlined />} onClick={() => triage(selected, 'open')}>重新打开</Button>}
              </Space>
            </div>
          </Space>
        )}
      </Drawer>
    </div>
  );
};
