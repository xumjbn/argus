import React, { useCallback, useEffect, useState } from 'react';
import { Spin, Tag, Badge, Button, Empty, Space, Typography, Progress, Table } from 'antd';
import { DashboardOutlined, ReloadOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import {
  getStats, getScans, getEngines,
  type Stats, type ScanJob, type EngineInfo, type TopTarget, type TrendPoint,
} from '../services/api';
import { PageHeader } from '../components/PageHeader';
import {
  palette, cardStyle, severityMeta, SEVERITY_ORDER, statusMeta, STATUS_ORDER, classMeta,
} from '../theme';

const { Text } = Typography;

const CLASS_ORDER = ['vuln', 'misconfig', 'secret'] as const;

const badgeStatus = (s: ScanJob['status']): 'processing' | 'success' | 'error' | 'default' => {
  if (s === 'running') return 'processing';
  if (s === 'completed') return 'success';
  if (s === 'failed') return 'error';
  return 'default';
};
const STATUS_TEXT: Record<ScanJob['status'], string> = {
  running: '运行中',
  completed: '已完成',
  failed: '失败',
  pending: '等待中',
};

const postureColor = (p: number): string => {
  if (p >= 80) return '#16a34a';
  if (p >= 60) return '#d97706';
  return '#dc2626';
};

const StatCard: React.FC<{ label: string; value: React.ReactNode; accent?: string }> = ({ label, value, accent }) => (
  <div className="arg-hover-card" style={{ ...cardStyle, padding: '20px 24px' }}>
    <div style={{ fontSize: 13, color: palette.textSub, marginBottom: 8 }}>{label}</div>
    <div style={{ fontSize: 30, fontWeight: 700, lineHeight: 1.1, color: accent || palette.text }}>{value}</div>
  </div>
);

const SectionTitle: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <div style={{ fontWeight: 600, fontSize: 14, color: palette.text, marginBottom: 16 }}>{children}</div>
);

// 趋势迷你图：纯内联 SVG，无图表库依赖
const TrendSparkline: React.FC<{ trend: TrendPoint[] }> = ({ trend }) => {
  if (trend.length < 2) {
    return (
      <div style={{ height: 70, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
        <Text style={{ fontSize: 13, color: palette.textMute }}>数据不足</Text>
      </div>
    );
  }
  const W = 600;
  const H = 70;
  const pad = 4;
  const maxTotal = Math.max(1, ...trend.map((t) => t.total));
  const n = trend.length;
  const x = (i: number) => pad + (i * (W - pad * 2)) / (n - 1);
  const y = (v: number) => H - pad - (v / maxTotal) * (H - pad * 2);
  const line = (key: 'total' | 'critical') =>
    trend.map((t, i) => `${x(i).toFixed(1)},${y(t[key]).toFixed(1)}`).join(' ');
  return (
    <svg viewBox={`0 0 ${W} ${H}`} width="100%" height={H} preserveAspectRatio="none" role="img" aria-label="趋势">
      <polyline points={line('total')} fill="none" stroke={palette.primary} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
      <polyline points={line('critical')} fill="none" stroke={severityMeta.critical.color} strokeWidth={1.5} strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  );
};

export const Dashboard: React.FC = () => {
  const navigate = useNavigate();
  const [stats, setStats] = useState<Stats | null>(null);
  const [scans, setScans] = useState<ScanJob[]>([]);
  const [engines, setEngines] = useState<EngineInfo[]>([]);

  const fetchAll = useCallback(async () => {
    try {
      const [s, sc, en] = await Promise.all([getStats(), getScans(), getEngines()]);
      setStats(s);
      setScans(sc);
      setEngines(en);
    } catch {
      // 静默：保留上一次数据，下一轮轮询自动重试
    }
  }, []);

  useEffect(() => {
    fetchAll();
    const timer = window.setInterval(() => {
      if (!document.hidden) fetchAll();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [fetchAll]);

  if (!stats) {
    return (
      <div style={{ background: palette.bg, minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
        <Spin size="large" />
      </div>
    );
  }

  const sevTotal = SEVERITY_ORDER.reduce((acc, s) => acc + (stats.severity[s] || 0), 0);
  const recent = scans.slice(0, 6);
  const availableEngines = engines.filter((e) => e.available).length;

  const sevCell = (v: number, color?: string) => (
    <span style={{ color: v > 0 ? color || palette.text : palette.textMute, fontWeight: v > 0 ? 600 : 400 }}>{v}</span>
  );

  const topColumns = [
    {
      title: '目标',
      dataIndex: 'name',
      key: 'name',
      ellipsis: true,
      render: (v: string) => <span style={{ fontWeight: 500, color: palette.text }}>{v}</span>,
    },
    { title: '严重', dataIndex: 'critical', key: 'critical', width: 64, align: 'right' as const, render: (v: number) => sevCell(v, severityMeta.critical.color) },
    { title: '高', dataIndex: 'high', key: 'high', width: 56, align: 'right' as const, render: (v: number) => sevCell(v, severityMeta.high.color) },
    { title: '中', dataIndex: 'medium', key: 'medium', width: 56, align: 'right' as const, render: (v: number) => sevCell(v) },
    { title: '低', dataIndex: 'low', key: 'low', width: 56, align: 'right' as const, render: (v: number) => sevCell(v) },
    {
      title: '最高CVSS',
      dataIndex: 'max_cvss',
      key: 'max_cvss',
      width: 92,
      align: 'right' as const,
      render: (v: number) => (
        <span style={{ fontWeight: 700, fontFamily: 'monospace', color: v >= 9 ? severityMeta.critical.color : v >= 7 ? severityMeta.high.color : v >= 4 ? severityMeta.medium.color : palette.textSub }}>
          {v > 0 ? v.toFixed(1) : '—'}
        </span>
      ),
    },
    { title: '风险分', dataIndex: 'risk', key: 'risk', width: 80, align: 'right' as const, render: (v: number) => <span style={{ color: palette.textSub }}>{v}</span> },
  ];

  return (
    <div style={{ background: palette.bg, minHeight: '100vh' }}>
      <PageHeader
        title="概览"
        subtitle="扫描态势一览——安全评分、目标、待处理漏洞、分诊状态与最近扫描作业"
        icon={<DashboardOutlined />}
        extra={<Button icon={<ReloadOutlined />} onClick={fetchAll}>刷新</Button>}
      />

      <div style={{ padding: '24px 32px 32px' }} className="arg-fade-up">
        {/* 第一行：安全态势评分 + 顶部统计卡 */}
        <div style={{ display: 'grid', gridTemplateColumns: 'minmax(220px, 280px) 1fr', gap: 18, marginBottom: 18, alignItems: 'stretch' }}>
          {/* 安全态势评分 */}
          <div className="arg-hover-card" style={{ ...cardStyle, padding: '20px 24px', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', textAlign: 'center', gap: 6 }}>
            <Progress type="circle" percent={stats.posture} size={132} strokeColor={postureColor(stats.posture)} format={(p) => <span style={{ fontWeight: 700, color: postureColor(stats.posture) }}>{p}</span>} />
            <div style={{ fontSize: 14, fontWeight: 600, color: palette.text, marginTop: 8 }}>安全态势</div>
            <Text style={{ fontSize: 12, color: palette.textMute }}>无漏洞=100，随风险下降</Text>
          </div>

          {/* 顶部统计卡 */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 18 }}>
            <StatCard label="🔥 在野利用 (KEV)" value={stats.kev_open ?? 0} accent={stats.kev_open ? '#b91c1c' : undefined} />
            <StatCard label="⏰ 逾期 (SLA)" value={stats.overdue_open ?? 0} accent={stats.overdue_open ? '#b91c1c' : undefined} />
            <StatCard label="待修复" value={stats.fixable_open} accent="#dc2626" />
            <StatCard label="待处理漏洞" value={stats.open_total} />
            <StatCard label="可用引擎" value={`${availableEngines}/${engines.length}`} />
          </div>
        </div>

        {/* 高风险资产 Top + 趋势 */}
        <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1.6fr) minmax(0, 1fr)', gap: 18, marginBottom: 18 }}>
          {/* 高风险资产 Top */}
          <div style={{ ...cardStyle, padding: '20px 24px' }}>
            <SectionTitle>高风险资产 Top</SectionTitle>
            <Table<TopTarget>
              rowKey="target_id"
              size="small"
              pagination={false}
              columns={topColumns}
              dataSource={stats.top_targets}
              locale={{ emptyText: '暂无' }}
              onRow={() => ({
                onClick: () => navigate('/findings'),
                style: { cursor: 'pointer' },
              })}
            />
          </div>

          {/* 趋势 */}
          <div style={{ ...cardStyle, padding: '20px 24px' }}>
            <SectionTitle>趋势</SectionTitle>
            <TrendSparkline trend={stats.trend} />
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px 18px', marginTop: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <span style={{ width: 14, height: 2, background: palette.primary, display: 'inline-block' }} />
                <Text style={{ fontSize: 12, color: palette.textSub }}>漏洞总数</Text>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <span style={{ width: 14, height: 2, background: severityMeta.critical.color, display: 'inline-block' }} />
                <Text style={{ fontSize: 12, color: palette.textSub }}>严重</Text>
              </div>
            </div>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 18, marginBottom: 18 }}>
          {/* 严重程度分布 */}
          <div style={{ ...cardStyle, padding: '20px 24px' }}>
            <SectionTitle>漏洞严重程度分布（待处理）</SectionTitle>
            <div style={{ display: 'flex', height: 14, borderRadius: 7, overflow: 'hidden', background: palette.border, marginBottom: 16 }}>
              {sevTotal > 0
                ? SEVERITY_ORDER.map((s) => {
                    const n = stats.severity[s] || 0;
                    if (!n) return null;
                    return (
                      <div
                        key={s}
                        title={`${severityMeta[s].label} ${n}`}
                        style={{ width: `${(n / sevTotal) * 100}%`, background: severityMeta[s].color }}
                      />
                    );
                  })
                : null}
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px 18px' }}>
              {SEVERITY_ORDER.map((s) => (
                <div key={s} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <span style={{ width: 9, height: 9, borderRadius: 2, background: severityMeta[s].color, display: 'inline-block' }} />
                  <Text style={{ fontSize: 13, color: palette.textSub }}>{severityMeta[s].label}</Text>
                  <Text style={{ fontSize: 13, fontWeight: 600, color: palette.text }}>{stats.severity[s] || 0}</Text>
                </div>
              ))}
            </div>
          </div>

          {/* 分诊状态 */}
          <div style={{ ...cardStyle, padding: '20px 24px' }}>
            <SectionTitle>分诊状态</SectionTitle>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '16px 28px' }}>
              {STATUS_ORDER.map((s) => (
                <div key={s} style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                  <span style={{ fontSize: 24, fontWeight: 700, color: statusMeta[s].color, lineHeight: 1.1 }}>
                    {stats.status[s] || 0}
                  </span>
                  <Text style={{ fontSize: 12, color: palette.textSub }}>{statusMeta[s].label}</Text>
                </div>
              ))}
            </div>
          </div>

          {/* 类别分布 */}
          <div style={{ ...cardStyle, padding: '20px 24px' }}>
            <SectionTitle>类别分布</SectionTitle>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
              {CLASS_ORDER.map((c) => (
                <Tag key={c} color={classMeta[c].color} style={{ borderRadius: 4, fontSize: 13, padding: '4px 10px', margin: 0 }}>
                  {classMeta[c].label} {stats.class[c] || 0}
                </Tag>
              ))}
            </div>
          </div>
        </div>

        {/* 最近扫描作业 */}
        <div style={{ ...cardStyle, padding: '20px 24px' }}>
          <SectionTitle>最近扫描作业</SectionTitle>
          {recent.length === 0 ? (
            <Empty description="暂无扫描作业——去「扫描目标」发起扫描" image={Empty.PRESENTED_IMAGE_SIMPLE} />
          ) : (
            <Space direction="vertical" size={0} style={{ width: '100%' }}>
              {recent.map((j) => (
                <div
                  key={j.id}
                  onClick={() => navigate('/scans')}
                  className="arg-hover-row"
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: 14,
                    padding: '12px 8px',
                    borderTop: `1px solid ${palette.border}`,
                    cursor: 'pointer',
                  }}
                >
                  <Badge
                    status={badgeStatus(j.status)}
                    text={<Text style={{ fontSize: 12, color: palette.textSub }}>{STATUS_TEXT[j.status]}</Text>}
                  />
                  <div style={{ minWidth: 0, flex: '1 1 auto' }}>
                    <div style={{ fontWeight: 500, color: palette.text, fontSize: 14, lineHeight: 1.3 }}>{j.target_name}</div>
                    <Text style={{ fontSize: 11, fontFamily: 'monospace', color: palette.textMute }}>{j.address}</Text>
                  </div>
                  <Tag style={{ borderRadius: 4, margin: 0 }}>{j.profile_name}</Tag>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexShrink: 0 }}>
                    {j.critical > 0 && (
                      <Text style={{ fontSize: 13, fontWeight: 600, color: severityMeta.critical.color }}>严重 {j.critical}</Text>
                    )}
                    {j.high > 0 && (
                      <Text style={{ fontSize: 13, fontWeight: 600, color: severityMeta.high.color }}>高危 {j.high}</Text>
                    )}
                    {j.new_count > 0 && (
                      <Text style={{ fontSize: 13, fontWeight: 600, color: palette.success }}>+{j.new_count}新增</Text>
                    )}
                    {j.resolved_count > 0 && (
                      <Text style={{ fontSize: 13, color: palette.textMute }}>-{j.resolved_count}已修复</Text>
                    )}
                  </div>
                </div>
              ))}
            </Space>
          )}
        </div>
      </div>
    </div>
  );
};
