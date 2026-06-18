import React, { useEffect, useState, useCallback } from 'react';
import { Row, Col, Spin, Button, Badge, Empty } from 'antd';
import { useNavigate } from 'react-router-dom';
import {
  DashboardOutlined,
  AimOutlined,
  SafetyCertificateOutlined,
  BugOutlined,
  ApiOutlined,
  ReloadOutlined,
} from '@ant-design/icons';
import { getStats, getScans, getEngines, type Stats, type ScanJob, type EngineInfo } from '../services/api';
import { PageHeader } from '../components/PageHeader';
import { palette, cardStyle, severityMeta, SEVERITY_ORDER } from '../theme';

const statusMeta: Record<string, { text: string; status: 'processing' | 'success' | 'error' | 'default' }> = {
  running: { text: '扫描中', status: 'processing' },
  completed: { text: '已完成', status: 'success' },
  failed: { text: '失败', status: 'error' },
  pending: { text: '排队中', status: 'default' },
};

export const Dashboard: React.FC = () => {
  const navigate = useNavigate();
  const [stats, setStats] = useState<Stats | null>(null);
  const [scans, setScans] = useState<ScanJob[]>([]);
  const [engines, setEngines] = useState<EngineInfo[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchAll = useCallback(async (showLoading = false) => {
    try {
      if (showLoading) setLoading(true);
      const [s, j, e] = await Promise.all([getStats(), getScans(), getEngines()]);
      setStats(s);
      setScans(j);
      setEngines(e);
    } catch {
      // 忽略，后台轮询失败不打扰
    } finally {
      if (showLoading) setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAll(true);
    const t = setInterval(() => {
      if (!document.hidden) fetchAll(false);
    }, 5000);
    return () => clearInterval(t);
  }, [fetchAll]);

  if (loading && !stats) {
    return (
      <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '100vh' }}>
        <Spin size="large" />
      </div>
    );
  }

  const sevTotal = SEVERITY_ORDER.reduce((a, s) => a + (stats?.severity?.[s] ?? 0), 0) || 1;

  const cards = [
    { label: '扫描目标', value: stats?.targets, icon: <AimOutlined />, color: '#0891b2', bg: 'rgba(8,145,178,0.1)' },
    { label: '扫描作业', value: stats?.jobs, icon: <SafetyCertificateOutlined />, color: '#0d9488', bg: 'rgba(13,148,136,0.1)' },
    { label: '漏洞发现', value: stats?.findings, icon: <BugOutlined />, color: '#dc2626', bg: 'rgba(220,38,38,0.1)' },
    { label: '可用引擎', value: `${stats?.engines_available ?? 0}/${stats?.engines_total ?? 0}`, icon: <ApiOutlined />, color: '#7c3aed', bg: 'rgba(124,58,237,0.1)' },
  ];

  return (
    <div style={{ background: palette.bg, minHeight: '100vh' }}>
      <PageHeader
        title="控制台"
        subtitle="漏洞扫描态势总览：目标、作业、发现与引擎可用性"
        icon={<DashboardOutlined />}
        extra={<Button icon={<ReloadOutlined />} onClick={() => fetchAll(true)}>刷新</Button>}
      />

      <div style={{ padding: 32 }} className="arg-fade-up">
        <Row gutter={[20, 20]}>
          {cards.map((c) => (
            <Col xs={24} sm={12} xl={6} key={c.label}>
              <div className="arg-hover-card" style={{ ...cardStyle, padding: 20, position: 'relative', overflow: 'hidden' }}>
                <div style={{ position: 'absolute', right: -18, top: -18, width: 70, height: 70, borderRadius: '50%', background: c.bg }} />
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', position: 'relative' }}>
                  <span style={{ fontSize: 13, fontWeight: 500, color: palette.textSub }}>{c.label}</span>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', width: 36, height: 36, borderRadius: 10, fontSize: 17, background: c.bg, color: c.color }}>
                    {c.icon}
                  </div>
                </div>
                <div style={{ marginTop: 14, fontSize: 30, fontWeight: 800, color: palette.text, letterSpacing: '-1px' }}>
                  {c.value ?? 0}
                </div>
              </div>
            </Col>
          ))}
        </Row>

        <Row gutter={[20, 20]} style={{ marginTop: 20 }}>
          {/* 严重程度分布 */}
          <Col xs={24} lg={12}>
            <div style={{ ...cardStyle, padding: 24, height: '100%' }}>
              <h3 style={{ margin: '0 0 18px', fontSize: 15, fontWeight: 700, color: palette.text }}>漏洞严重程度分布</h3>
              <div style={{ display: 'flex', height: 14, borderRadius: 7, overflow: 'hidden', background: '#eef2f5' }}>
                {SEVERITY_ORDER.map((s) => {
                  const v = stats?.severity?.[s] ?? 0;
                  return v > 0 ? <div key={s} style={{ width: `${(v / sevTotal) * 100}%`, background: severityMeta[s].color }} title={`${severityMeta[s].label}: ${v}`} /> : null;
                })}
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 18, marginTop: 18 }}>
                {SEVERITY_ORDER.map((s) => (
                  <div key={s} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span style={{ width: 10, height: 10, borderRadius: 3, background: severityMeta[s].color, display: 'inline-block' }} />
                    <span style={{ fontSize: 14, fontWeight: 700, color: palette.text }}>{stats?.severity?.[s] ?? 0}</span>
                    <span style={{ fontSize: 12, color: palette.textSub }}>{severityMeta[s].label}</span>
                  </div>
                ))}
              </div>
            </div>
          </Col>

          {/* 引擎可用性 */}
          <Col xs={24} lg={12}>
            <div style={{ ...cardStyle, padding: 24, height: '100%' }}>
              <h3 style={{ margin: '0 0 18px', fontSize: 15, fontWeight: 700, color: palette.text }}>引擎可用性</h3>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {engines.map((e) => (
                  <div key={e.key} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <span style={{ fontSize: 13.5, color: palette.text, fontWeight: 500 }}>{e.name}</span>
                    <Badge status={e.available ? 'success' : 'default'} text={<span style={{ fontSize: 12, color: e.available ? palette.success : palette.textMute }}>{e.available ? '可用' : '不可用'}</span>} />
                  </div>
                ))}
              </div>
            </div>
          </Col>
        </Row>

        {/* 最近扫描作业 */}
        <Row gutter={[20, 20]} style={{ marginTop: 20 }}>
          <Col xs={24}>
            <div style={{ ...cardStyle, padding: 24 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
                <h3 style={{ margin: 0, fontSize: 15, fontWeight: 700, color: palette.text }}>最近扫描作业</h3>
                <Button type="link" onClick={() => navigate('/scans')}>查看全部</Button>
              </div>
              {scans.length === 0 ? (
                <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无扫描作业" />
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {scans.slice(0, 6).map((j) => {
                    const st = statusMeta[j.status] || statusMeta.pending;
                    return (
                      <div key={j.id} onClick={() => navigate('/scans')} className="arg-hover-card" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '12px 14px', borderRadius: 10, border: `1px solid ${palette.border}`, background: '#fbfdfe', cursor: 'pointer' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 12, minWidth: 0 }}>
                          <Badge status={st.status} />
                          <span style={{ fontWeight: 600, color: palette.text }}>{j.target_name}</span>
                          <span style={{ fontSize: 12, color: palette.textMute, fontFamily: 'monospace' }}>{j.address}</span>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                          {j.critical > 0 && <span style={{ color: severityMeta.critical.color, fontWeight: 700, fontSize: 13 }}>严重 {j.critical}</span>}
                          {j.high > 0 && <span style={{ color: severityMeta.high.color, fontWeight: 700, fontSize: 13 }}>高 {j.high}</span>}
                          <span style={{ fontSize: 12, color: palette.textSub }}>{st.text}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </Col>
        </Row>
      </div>
    </div>
  );
};
