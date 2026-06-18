import React, { useEffect, useMemo, useState } from 'react';
import { Table, Tag, Select, Button, Drawer, Typography, message, Space } from 'antd';
import { BugOutlined, ReloadOutlined } from '@ant-design/icons';
import { getFindings, type Finding } from '../services/api';
import { PageHeader } from '../components/PageHeader';
import { palette, cardStyle, severityMeta, SEVERITY_ORDER } from '../theme';

const { Text, Paragraph } = Typography;

const sevTag = (sev: string) => {
  const m = severityMeta[sev] || severityMeta.unknown;
  return <Tag color={m.color} style={{ borderRadius: 4, fontWeight: 600, border: 'none', color: '#fff' }}>{m.label}</Tag>;
};

export const Findings: React.FC = () => {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(false);
  const [severity, setSeverity] = useState<string | undefined>();
  const [engine, setEngine] = useState<string | undefined>();
  const [selected, setSelected] = useState<Finding | null>(null);

  const load = async () => {
    try {
      setLoading(true);
      setFindings(await getFindings({ severity, engine }));
    } catch {
      message.error('获取漏洞发现失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [severity, engine]);

  const engineOptions = useMemo(() => {
    const set = new Set(findings.map((f) => f.engine));
    return Array.from(set).map((e) => ({ label: e, value: e }));
  }, [findings]);

  const columns = [
    { title: '严重程度', dataIndex: 'severity', key: 'severity', width: 110, render: (s: string) => sevTag(s) },
    {
      title: '标题',
      dataIndex: 'title',
      key: 'title',
      render: (t: string, r: Finding) => (
        <a onClick={() => setSelected(r)} style={{ color: palette.text, fontWeight: 500 }}>{t || r.identifier || '—'}</a>
      ),
    },
    { title: '标识', dataIndex: 'identifier', key: 'identifier', width: 170, render: (t: string) => <span style={{ fontFamily: 'monospace', fontSize: 12, color: palette.textSub }}>{t || '—'}</span> },
    { title: '受影响', dataIndex: 'package', key: 'package', render: (t: string) => <span style={{ fontFamily: 'monospace', fontSize: 12 }}>{t || '—'}</span> },
    { title: '引擎', dataIndex: 'engine', key: 'engine', width: 110, render: (t: string) => <Tag style={{ borderRadius: 4 }}>{t}</Tag> },
  ];

  return (
    <div style={{ background: palette.bg, minHeight: '100vh' }}>
      <PageHeader
        title="漏洞发现"
        subtitle="各引擎归一化后的漏洞与配置发现，按严重程度统一着色"
        icon={<BugOutlined />}
        extra={<Button icon={<ReloadOutlined />} onClick={load}>刷新</Button>}
      />
      <div style={{ padding: '24px 32px 32px' }} className="arg-fade-up">
        <div style={{ ...cardStyle, padding: '14px 18px', marginBottom: 18 }}>
          <Space wrap size="middle">
            <Select
              placeholder="按严重程度过滤"
              style={{ width: 170 }}
              allowClear
              value={severity}
              onChange={(v) => setSeverity(v)}
              options={SEVERITY_ORDER.map((s) => ({ label: severityMeta[s].label, value: s }))}
            />
            <Select
              placeholder="按引擎过滤"
              style={{ width: 170 }}
              allowClear
              value={engine}
              onChange={(v) => setEngine(v)}
              options={engineOptions}
            />
            <Text type="secondary" style={{ fontSize: 13 }}>共 {findings.length} 项</Text>
          </Space>
        </div>

        <div style={{ ...cardStyle, padding: 4 }}>
          <Table
            rowKey="id"
            columns={columns}
            dataSource={findings}
            loading={loading}
            pagination={{ pageSize: 12, showSizeChanger: false }}
            locale={{ emptyText: '暂无漏洞发现，去「扫描目标」发起一次扫描' }}
          />
        </div>
      </div>

      <Drawer
        title={selected ? <span>{sevTag(selected.severity)} <span style={{ marginLeft: 8 }}>{selected.title || selected.identifier}</span></span> : ''}
        placement="right"
        width={560}
        open={!!selected}
        onClose={() => setSelected(null)}
        styles={{ body: { padding: 24 } }}
      >
        {selected && (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            {selected.identifier && <div><Text type="secondary">标识：</Text><Text style={{ fontFamily: 'monospace' }}>{selected.identifier}</Text></div>}
            {selected.package && <div><Text type="secondary">受影响：</Text><Text style={{ fontFamily: 'monospace' }}>{selected.package}</Text></div>}
            {selected.location && <div><Text type="secondary">位置：</Text><Text style={{ fontFamily: 'monospace', wordBreak: 'break-all' }}>{selected.location}</Text></div>}
            <div><Text type="secondary">引擎：</Text><Tag style={{ borderRadius: 4 }}>{selected.engine}</Tag></div>
            {selected.description && (
              <div>
                <div style={{ fontWeight: 600, color: palette.text, marginBottom: 6 }}>描述</div>
                <Paragraph style={{ color: palette.textSub, whiteSpace: 'pre-wrap', margin: 0 }}>{selected.description}</Paragraph>
              </div>
            )}
            {selected.fix && (
              <div>
                <div style={{ fontWeight: 600, color: palette.text, marginBottom: 6 }}>修复建议</div>
                <Paragraph style={{ color: palette.success, whiteSpace: 'pre-wrap', margin: 0 }}>{selected.fix}</Paragraph>
              </div>
            )}
            {selected.reference && (
              <div>
                <div style={{ fontWeight: 600, color: palette.text, marginBottom: 6 }}>参考</div>
                <div style={{ wordBreak: 'break-all' }}>
                  {selected.reference.split(' ').filter(Boolean).map((u) => (
                    <div key={u}><a href={u} target="_blank" rel="noreferrer">{u}</a></div>
                  ))}
                </div>
              </div>
            )}
          </Space>
        )}
      </Drawer>
    </div>
  );
};
