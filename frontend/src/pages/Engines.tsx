import React, { useEffect, useState } from 'react';
import { Row, Col, Tag, Button, Spin, message, Badge } from 'antd';
import { ApiOutlined, ReloadOutlined, CheckCircleFilled, CloseCircleFilled } from '@ant-design/icons';
import { getEngines, type EngineInfo } from '../services/api';
import { PageHeader } from '../components/PageHeader';
import { palette, cardStyle } from '../theme';

const categoryMeta: Record<string, { label: string; color: string }> = {
  host: { label: '主机', color: 'cyan' },
  k8s: { label: 'Kubernetes', color: 'geekblue' },
  network: { label: '网络', color: 'purple' },
};

const kindLabel: Record<string, string> = {
  host: '主机', image: '镜像', filesystem: '文件系统', k8s: 'K8s', url: 'URL',
};

export const Engines: React.FC = () => {
  const [engines, setEngines] = useState<EngineInfo[]>([]);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    try {
      setLoading(true);
      setEngines(await getEngines());
    } catch {
      message.error('获取引擎列表失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  return (
    <div style={{ background: palette.bg, minHeight: '100vh' }}>
      <PageHeader
        title="扫描引擎"
        subtitle="编排的成熟开源扫描器及其可用性（缺二进制/依赖时优雅降级）"
        icon={<ApiOutlined />}
        extra={<Button icon={<ReloadOutlined />} onClick={load}>刷新</Button>}
      />
      <div style={{ padding: 32 }} className="arg-fade-up">
        {loading && engines.length === 0 ? (
          <div style={{ textAlign: 'center', padding: 80 }}><Spin size="large" /></div>
        ) : (
          <Row gutter={[20, 20]}>
            {engines.map((e) => {
              const cat = categoryMeta[e.category] || { label: e.category, color: 'default' };
              return (
                <Col xs={24} sm={12} xl={8} key={e.key}>
                  <div className="arg-hover-card" style={{ ...cardStyle, padding: 20, height: '100%' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                        <span style={{ fontSize: 16, fontWeight: 700, color: palette.text }}>{e.name}</span>
                        <Tag color={cat.color} style={{ borderRadius: 4 }}>{cat.label}</Tag>
                      </div>
                      {e.available ? (
                        <span style={{ color: palette.success, fontSize: 13, fontWeight: 600, whiteSpace: 'nowrap' }}>
                          <CheckCircleFilled /> 可用
                        </span>
                      ) : (
                        <span style={{ color: palette.textMute, fontSize: 13, fontWeight: 600, whiteSpace: 'nowrap' }}>
                          <CloseCircleFilled /> 不可用
                        </span>
                      )}
                    </div>

                    <div style={{ marginTop: 12, fontSize: 12.5, color: palette.textSub, minHeight: 36, lineHeight: 1.5 }}>
                      {e.detail || '—'}
                    </div>

                    <div style={{ marginTop: 12, display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
                      <span style={{ fontSize: 11, color: palette.textMute }}>支持目标</span>
                      {e.supports.map((k) => (
                        <Tag key={k} style={{ borderRadius: 4, margin: 0 }}>{kindLabel[k] || k}</Tag>
                      ))}
                      {e.requires && (
                        <Badge color="#f59e0b" text={<span style={{ fontSize: 11, color: palette.textSub }}>需 {e.requires}</span>} />
                      )}
                    </div>
                  </div>
                </Col>
              );
            })}
          </Row>
        )}
      </div>
    </div>
  );
};
