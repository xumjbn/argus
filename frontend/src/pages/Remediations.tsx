import React, { useEffect, useState } from 'react';
import { Table, Tag, Select, Button, Space, Typography, message } from 'antd';
import { ToolOutlined, ReloadOutlined, FireOutlined } from '@ant-design/icons';
import { getRemediations, getTargets, type Remediation, type Target } from '../services/api';
import { PageHeader } from '../components/PageHeader';
import { palette, cardStyle, severityMeta } from '../theme';

const { Text } = Typography;

const priColor = (p: number) => (p >= 700 ? '#b91c1c' : p >= 450 ? '#ea580c' : palette.textMute);

const sevTag = (s: string) => {
  const m = severityMeta[s] || severityMeta.unknown;
  return <Tag style={{ borderRadius: 4, fontWeight: 600, border: 'none', color: '#fff', background: m.color }}>{m.label}</Tag>;
};

export const Remediations: React.FC = () => {
  const [rows, setRows] = useState<Remediation[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [loading, setLoading] = useState(false);
  const [targetId, setTargetId] = useState<number | undefined>();

  const load = async (tid?: number) => {
    try {
      setLoading(true);
      setRows(await getRemediations(tid));
    } catch {
      message.error('获取修复建议失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    getTargets().then(setTargets).catch(() => undefined);
  }, []);
  useEffect(() => {
    load(targetId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targetId]);

  const totalCves = rows.reduce((acc, r) => acc + r.cves.length, 0);

  const columns = [
    {
      title: '升级动作',
      key: 'action',
      render: (_: unknown, r: Remediation) => (
        <Space size={6} align="center" style={{ flexWrap: 'wrap' }}>
          {r.has_kev && (
            <Tag icon={<FireOutlined />} color="red" style={{ borderRadius: 4, fontWeight: 700, margin: 0 }}>在野利用</Tag>
          )}
          <span style={{ fontFamily: 'monospace', fontSize: 13 }}>
            升级 {r.package} → <b style={{ color: palette.success }}>{r.recommended_version}</b>
          </span>
        </Space>
      ),
    },
    {
      title: '可修复',
      dataIndex: 'fixes',
      key: 'fixes',
      width: 120,
      render: (n: number) => (
        <span>
          <span style={{ fontWeight: 800, fontSize: 16, fontFamily: 'monospace', color: palette.text }}>{n}</span>
          <Text type="secondary" style={{ fontSize: 12, marginLeft: 4 }}>个 CVE</Text>
        </span>
      ),
    },
    {
      title: '最高严重度',
      dataIndex: 'max_severity',
      key: 'max_severity',
      width: 110,
      render: (s: string) => sevTag(s),
    },
    {
      title: '风险分',
      dataIndex: 'max_priority',
      key: 'max_priority',
      width: 90,
      render: (p: number) => (
        <span style={{ fontWeight: 700, fontFamily: 'monospace', color: priColor(p) }}>{Math.round(p)}</span>
      ),
    },
    {
      title: '影响目标',
      key: 'targets',
      render: (_: unknown, r: Remediation) => (
        <Space size={4} align="center" style={{ minWidth: 0 }}>
          <Text style={{ fontWeight: 600 }}>{r.targets.length}</Text>
          <Text type="secondary" ellipsis style={{ fontSize: 12, maxWidth: 320 }}>{r.targets.join('、')}</Text>
        </Space>
      ),
    },
  ];

  return (
    <div style={{ background: palette.bg, minHeight: '100vh' }}>
      <PageHeader
        title="修复建议"
        subtitle="按包聚合的升级清单——升级一次修复多个 CVE，按“在野利用→修复数→风险”排序"
        icon={<ToolOutlined />}
        extra={
          <Space>
            <Button icon={<ReloadOutlined />} onClick={() => load(targetId)}>刷新</Button>
          </Space>
        }
      />
      <div style={{ padding: '24px 32px 32px' }} className="arg-fade-up">
        <div style={{ ...cardStyle, padding: '14px 18px', marginBottom: 18, display: 'flex', flexWrap: 'wrap', gap: 16, alignItems: 'center' }}>
          <Select placeholder="全部目标" style={{ width: 180 }} allowClear value={targetId} onChange={(v) => setTargetId(v)}
            options={targets.map((t) => ({ label: t.name, value: t.id }))} />
          <div style={{ display: 'flex', gap: 24, alignItems: 'center', marginLeft: 'auto' }}>
            <div style={{ textAlign: 'right' }}>
              <div style={{ fontWeight: 800, fontSize: 20, fontFamily: 'monospace', color: palette.text }}>{rows.length}</div>
              <Text type="secondary" style={{ fontSize: 12 }}>修复动作</Text>
            </div>
            <div style={{ textAlign: 'right' }}>
              <div style={{ fontWeight: 800, fontSize: 20, fontFamily: 'monospace', color: palette.success }}>{totalCves}</div>
              <Text type="secondary" style={{ fontSize: 12 }}>可修复 CVE</Text>
            </div>
          </div>
        </div>

        <div style={{ ...cardStyle, padding: 4 }}>
          <Table<Remediation>
            rowKey="package"
            columns={columns}
            dataSource={rows}
            loading={loading}
            pagination={{ pageSize: 12, showSizeChanger: false }}
            expandable={{
              expandedRowRender: (r) => (
                <Space size={[6, 6]} wrap style={{ padding: '4px 0' }}>
                  {r.cves.map((c) => (
                    <Tag key={c} style={{ borderRadius: 4, fontFamily: 'monospace', fontSize: 12, margin: 0 }}>{c}</Tag>
                  ))}
                </Space>
              ),
            }}
            locale={{ emptyText: '暂无可修复项（open 且有修复版本的漏洞会在此聚合，去「漏洞分诊」扫描后查看）' }}
          />
        </div>
      </div>
    </div>
  );
};
