import React, { useEffect, useState } from 'react';
import {
  Row, Col, Tag, Button, Spin, message, Tooltip, Modal, Form, Input,
  Checkbox, Switch, Space, Empty,
} from 'antd';
import {
  ProfileOutlined, PlusOutlined, EditOutlined, DeleteOutlined, ReloadOutlined,
} from '@ant-design/icons';
import {
  getProfiles, createProfile, updateProfile, deleteProfile,
  type ScanProfile,
} from '../services/api';
import { PageHeader } from '../components/PageHeader';
import { palette, cardStyle, classMeta, severityMeta } from '../theme';

const SCANNER_OPTIONS = [
  { label: '漏洞', value: 'vuln' },
  { label: '配置', value: 'misconfig' },
  { label: '密钥', value: 'secret' },
  { label: '许可', value: 'license' },
];

const SEVERITY_OPTIONS = [
  { label: '严重', value: 'CRITICAL' },
  { label: '高危', value: 'HIGH' },
  { label: '中危', value: 'MEDIUM' },
  { label: '低危', value: 'LOW' },
  { label: '未知', value: 'UNKNOWN' },
];

const SEVERITY_LABEL: Record<string, string> = {
  CRITICAL: '严重', HIGH: '高危', MEDIUM: '中危', LOW: '低危', UNKNOWN: '未知',
};
const SEVERITY_COLOR: Record<string, string> = {
  CRITICAL: severityMeta.critical.color,
  HIGH: severityMeta.high.color,
  MEDIUM: severityMeta.medium.color,
  LOW: severityMeta.low.color,
  UNKNOWN: severityMeta.unknown.color,
};

const csvToArr = (s: string): string[] =>
  (s || '').split(',').map((x) => x.trim()).filter(Boolean);

interface ProfileForm {
  name: string;
  description?: string;
  scanners: string[];
  severities: string[];
  ignore_unfixed: boolean;
}

export const Profiles: React.FC = () => {
  const [profiles, setProfiles] = useState<ScanProfile[]>([]);
  const [loading, setLoading] = useState(true);
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState<ScanProfile | null>(null);
  const [saving, setSaving] = useState(false);
  const [form] = Form.useForm<ProfileForm>();

  const load = async () => {
    try {
      setLoading(true);
      setProfiles(await getProfiles());
    } catch {
      message.error('获取扫描档案失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const openCreate = () => {
    setEditing(null);
    form.setFieldsValue({
      name: '',
      description: '',
      scanners: ['vuln'],
      severities: [],
      ignore_unfixed: false,
    });
    setOpen(true);
  };

  const openEdit = (p: ScanProfile) => {
    setEditing(p);
    form.setFieldsValue({
      name: p.name,
      description: p.description || '',
      scanners: csvToArr(p.scanners),
      severities: csvToArr(p.severities),
      ignore_unfixed: p.ignore_unfixed,
    });
    setOpen(true);
  };

  const submit = async () => {
    try {
      const values = await form.validateFields();
      setSaving(true);
      const payload: ScanProfile = {
        name: values.name.trim(),
        description: (values.description || '').trim(),
        scanners: (values.scanners || []).join(','),
        severities: (values.severities || []).join(','),
        ignore_unfixed: !!values.ignore_unfixed,
      };
      if (editing && editing.id != null) {
        await updateProfile(editing.id, payload);
        message.success('档案已更新');
      } else {
        await createProfile(payload);
        message.success('档案已创建');
      }
      setOpen(false);
      load();
    } catch (e) {
      const err = e as { message?: string; errorFields?: unknown };
      if (err?.errorFields) return; // 表单校验失败，已在界面提示
      message.error(err?.message || '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const remove = (p: ScanProfile) => {
    if (p.id == null) return;
    Modal.confirm({
      title: '删除扫描档案',
      content: `确定删除档案「${p.name}」？此操作不可撤销。`,
      okText: '删除',
      okButtonProps: { danger: true },
      cancelText: '取消',
      onOk: async () => {
        try {
          await deleteProfile(p.id as number);
          message.success('档案已删除');
          load();
        } catch (e) {
          const err = e as { message?: string };
          message.error(err?.message || '删除失败');
        }
      },
    });
  };

  return (
    <div style={{ background: palette.bg, minHeight: '100vh' }}>
      <PageHeader
        title="扫描档案"
        subtitle="预设「扫什么」——Trivy 扫描器组合 + 严重程度过滤 + 仅可修复，供目标与扫描复用"
        icon={<ProfileOutlined />}
        extra={
          <Space>
            <Button icon={<ReloadOutlined />} onClick={load}>刷新</Button>
            <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>新建档案</Button>
          </Space>
        }
      />

      <div style={{ padding: 32 }} className="arg-fade-up">
        {loading && profiles.length === 0 ? (
          <div style={{ textAlign: 'center', padding: 80 }}><Spin size="large" /></div>
        ) : profiles.length === 0 ? (
          <div style={{ ...cardStyle, padding: 60 }}>
            <Empty description="还没有扫描档案——新建一个以复用扫描器与严重度组合">
              <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>新建档案</Button>
            </Empty>
          </div>
        ) : (
          <Row gutter={[20, 20]}>
            {profiles.map((p) => {
              const scanners = csvToArr(p.scanners);
              const severities = csvToArr(p.severities);
              const lockTip = '内置档案不可修改';
              return (
                <Col xs={24} sm={12} xl={8} key={p.id ?? p.name}>
                  <div
                    className="arg-hover-card"
                    style={{ ...cardStyle, padding: 20, height: '100%', display: 'flex', flexDirection: 'column' }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span style={{ fontSize: 16, fontWeight: 700, color: palette.text }}>{p.name}</span>
                      {p.builtin && <Tag color="cyan" style={{ borderRadius: 4 }}>内置</Tag>}
                    </div>

                    <div style={{ marginTop: 8, fontSize: 12.5, color: palette.textSub, minHeight: 36, lineHeight: 1.5 }}>
                      {p.description || '—'}
                    </div>

                    <div style={{ marginTop: 14, display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
                      <span style={{ fontSize: 11, color: palette.textMute, width: 44 }}>扫描器</span>
                      {scanners.length === 0
                        ? <span style={{ fontSize: 12, color: palette.textMute }}>无</span>
                        : scanners.map((s) => {
                          const m = classMeta[s] || { label: s, color: 'default' };
                          return <Tag key={s} color={m.color} style={{ borderRadius: 4, margin: 0 }}>{m.label}</Tag>;
                        })}
                    </div>

                    <div style={{ marginTop: 10, display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
                      <span style={{ fontSize: 11, color: palette.textMute, width: 44 }}>严重度</span>
                      {severities.length === 0
                        ? <span style={{ fontSize: 12, color: palette.textMute }}>全部</span>
                        : severities.map((s) => (
                          <Tag
                            key={s}
                            style={{ borderRadius: 4, margin: 0, border: 'none', color: '#fff', fontWeight: 600, background: SEVERITY_COLOR[s] || severityMeta.unknown.color }}
                          >
                            {SEVERITY_LABEL[s] || s}
                          </Tag>
                        ))}
                    </div>

                    {p.ignore_unfixed && (
                      <div style={{ marginTop: 10 }}>
                        <Tag color="green" style={{ borderRadius: 4 }}>仅可修复</Tag>
                      </div>
                    )}

                    <div style={{ marginTop: 'auto', paddingTop: 16, display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
                      <Tooltip title={p.builtin ? lockTip : ''}>
                        <Button size="small" icon={<EditOutlined />} disabled={p.builtin} onClick={() => openEdit(p)}>编辑</Button>
                      </Tooltip>
                      <Tooltip title={p.builtin ? lockTip : ''}>
                        <Button size="small" danger icon={<DeleteOutlined />} disabled={p.builtin} onClick={() => remove(p)}>删除</Button>
                      </Tooltip>
                    </div>
                  </div>
                </Col>
              );
            })}
          </Row>
        )}
      </div>

      <Modal
        title={editing ? '编辑扫描档案' : '新建扫描档案'}
        open={open}
        onCancel={() => setOpen(false)}
        onOk={submit}
        confirmLoading={saving}
        okText="保存"
        cancelText="取消"
        destroyOnHidden
        styles={{ body: { paddingTop: 20 } }}
      >
        <Form form={form} layout="vertical" requiredMark={false}>
          <Form.Item
            name="name"
            label="名称"
            rules={[{ required: true, message: '请输入档案名称' }]}
          >
            <Input placeholder="例如：严重 + 高危（仅可修复）" />
          </Form.Item>

          <Form.Item name="description" label="描述">
            <Input.TextArea rows={2} placeholder="这个档案适用于什么场景（可选）" />
          </Form.Item>

          <Form.Item
            name="scanners"
            label="扫描器"
            rules={[{ required: true, message: '至少选择一个扫描器' }]}
          >
            <Checkbox.Group options={SCANNER_OPTIONS} />
          </Form.Item>

          <Form.Item name="severities" label="严重程度" help="不勾=全部">
            <Checkbox.Group options={SEVERITY_OPTIONS} />
          </Form.Item>

          <Form.Item name="ignore_unfixed" label="仅可修复" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};
