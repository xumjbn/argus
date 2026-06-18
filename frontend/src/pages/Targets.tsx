import React, { useEffect, useState } from 'react';
import { Table, Button, Space, Modal, Form, Input, Select, Tag, Popconfirm, message, Checkbox } from 'antd';
import { useNavigate } from 'react-router-dom';
import { AimOutlined, PlusOutlined, EditOutlined, DeleteOutlined, ThunderboltOutlined } from '@ant-design/icons';
import {
  getTargets, createTarget, updateTarget, deleteTarget, getEngines, createScan,
  type Target, type TargetKind, type EngineInfo,
} from '../services/api';
import { PageHeader } from '../components/PageHeader';
import { palette, cardStyle } from '../theme';

const kindMeta: Record<string, { label: string; color: string; hint: string }> = {
  host: { label: '主机', color: 'cyan', hint: 'IP 或主机名，如 192.168.1.10' },
  image: { label: '镜像', color: 'geekblue', hint: '容器镜像引用，如 nginx:1.25' },
  filesystem: { label: '文件系统', color: 'blue', hint: '本地路径或代码仓库目录' },
  k8s: { label: 'Kubernetes', color: 'purple', hint: '命名空间（留空=整集群），用下方 context 指定上下文' },
  url: { label: 'URL', color: 'magenta', hint: 'http(s):// 服务地址' },
};

export const Targets: React.FC = () => {
  const navigate = useNavigate();
  const [targets, setTargets] = useState<Target[]>([]);
  const [engines, setEngines] = useState<EngineInfo[]>([]);
  const [loading, setLoading] = useState(false);
  const [form] = Form.useForm();
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<Target | null>(null);
  const [kind, setKind] = useState<TargetKind>('host');

  // 扫描发起
  const [scanTarget, setScanTarget] = useState<Target | null>(null);
  const [scanKeys, setScanKeys] = useState<string[]>([]);

  const load = async () => {
    try {
      setLoading(true);
      setTargets(await getTargets());
    } catch {
      message.error('获取目标失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
    getEngines().then(setEngines).catch(() => undefined);
  }, []);

  const openAdd = () => {
    setEditing(null);
    setKind('host');
    form.resetFields();
    form.setFieldsValue({ kind: 'host' });
    setModalOpen(true);
  };

  const openEdit = (t: Target) => {
    setEditing(t);
    setKind(t.kind);
    let tags: string[] = [];
    try { tags = t.tags ? JSON.parse(t.tags) : []; } catch { tags = []; }
    form.setFieldsValue({ ...t, tags });
    setModalOpen(true);
  };

  const submit = async () => {
    try {
      const v = await form.validateFields();
      const payload: Target = { ...v, tags: JSON.stringify(Array.isArray(v.tags) ? v.tags : []) };
      if (editing && editing.id) await updateTarget(editing.id, payload);
      else await createTarget(payload);
      message.success(editing ? '目标已更新' : '目标已创建');
      setModalOpen(false);
      load();
    } catch (e) {
      const err = e as { message?: string };
      if (err && err.message) message.error(err.message);
    }
  };

  const remove = async (id: number) => {
    try {
      await deleteTarget(id);
      message.success('已删除');
      load();
    } catch {
      message.error('删除失败');
    }
  };

  // 打开扫描发起弹窗：默认勾选「可用且支持该类型」的引擎
  const openScan = (t: Target) => {
    setScanTarget(t);
    const usable = engines.filter((e) => e.available && e.supports.includes(t.kind)).map((e) => e.key);
    setScanKeys(usable);
  };

  const launchScan = async () => {
    if (!scanTarget?.id) return;
    if (scanKeys.length === 0) {
      message.warning('请至少选择一个引擎');
      return;
    }
    try {
      await createScan(scanTarget.id, scanKeys);
      message.success('扫描已发起');
      setScanTarget(null);
      navigate('/scans');
    } catch (e) {
      const err = e as { message?: string };
      message.error(err?.message || '发起扫描失败');
    }
  };

  const columns = [
    {
      title: '名称',
      dataIndex: 'name',
      key: 'name',
      render: (t: string, r: Target) => (
        <Space direction="vertical" size={2}>
          <span style={{ fontWeight: 600, color: palette.text }}>{t}</span>
          {r.description && <span style={{ fontSize: 11, color: palette.textMute }}>{r.description}</span>}
        </Space>
      ),
    },
    { title: '类型', dataIndex: 'kind', key: 'kind', width: 130, render: (k: string) => {
      const m = kindMeta[k] || { label: k, color: 'default' };
      return <Tag color={m.color} style={{ borderRadius: 4 }}>{m.label}</Tag>;
    } },
    { title: '地址', dataIndex: 'address', key: 'address', render: (t: string, r: Target) => (
      <span style={{ fontFamily: 'monospace', color: '#334155' }}>{t}{r.kube_context ? <span style={{ color: palette.textMute }}> @{r.kube_context}</span> : null}</span>
    ) },
    {
      title: '操作',
      key: 'action',
      width: 220,
      render: (_: unknown, r: Target) => (
        <Space size="middle">
          <Button type="link" size="small" icon={<ThunderboltOutlined />} style={{ padding: 0, color: palette.primary, fontWeight: 600 }} onClick={() => openScan(r)}>扫描</Button>
          <Button type="text" size="small" icon={<EditOutlined style={{ color: '#475569' }} />} style={{ padding: 0 }} onClick={() => openEdit(r)} />
          <Popconfirm title="确认删除该目标？" onConfirm={() => r.id && remove(r.id)} okText="是" cancelText="否" okButtonProps={{ danger: true }}>
            <Button type="text" danger size="small" icon={<DeleteOutlined />} style={{ padding: 0 }} />
          </Popconfirm>
        </Space>
      ),
    },
  ];

  const scanEngineOptions = scanTarget
    ? engines
        .filter((e) => e.supports.includes(scanTarget.kind))
        .map((e) => ({ label: `${e.name}${e.available ? '' : '（不可用）'}`, value: e.key, disabled: !e.available }))
    : [];

  return (
    <div style={{ background: palette.bg, minHeight: '100vh' }}>
      <PageHeader
        title="扫描目标"
        subtitle="登记待扫描的主机 / 镜像 / 文件系统 / Kubernetes 集群 / URL"
        icon={<AimOutlined />}
        extra={<Button type="primary" icon={<PlusOutlined />} onClick={openAdd}>新建目标</Button>}
      />
      <div style={{ padding: '24px 32px 32px' }} className="arg-fade-up">
        <div style={{ ...cardStyle, padding: 4 }}>
          <Table rowKey="id" columns={columns} dataSource={targets} loading={loading} pagination={{ pageSize: 10, showSizeChanger: false }} locale={{ emptyText: '暂无目标，点击右上角「新建目标」' }} />
        </div>
      </div>

      {/* 新建/编辑目标 */}
      <Modal title={editing ? '编辑目标' : '新建目标'} open={modalOpen} onCancel={() => setModalOpen(false)} onOk={submit} okText="保存" destroyOnHidden>
        <Form form={form} layout="vertical" style={{ marginTop: 12 }} initialValues={{ kind: 'host' }}>
          <Form.Item label="名称" name="name" rules={[{ required: true, message: '请输入名称' }]}>
            <Input placeholder="例如 生产 Web 镜像 / 测试集群" />
          </Form.Item>
          <Form.Item label="类型" name="kind" rules={[{ required: true }]}>
            <Select onChange={(v) => setKind(v)} options={Object.keys(kindMeta).map((k) => ({ label: kindMeta[k].label, value: k }))} />
          </Form.Item>
          <Form.Item label="地址" name="address" rules={[{ required: kind !== 'k8s', message: '请输入地址' }]} help={kindMeta[kind]?.hint}>
            <Input placeholder={kind === 'k8s' ? '命名空间（留空=整集群）' : kindMeta[kind]?.hint} />
          </Form.Item>
          {kind === 'k8s' && (
            <Form.Item label="kube context" name="kube_context" help="留空使用当前上下文">
              <Input placeholder="kubeconfig 上下文名称（可选）" />
            </Form.Item>
          )}
          <Form.Item label="标签" name="tags">
            <Select mode="tags" style={{ width: '100%' }} placeholder="输入后回车新增" tokenSeparators={[',', ' ']} />
          </Form.Item>
          <Form.Item label="描述" name="description">
            <Input.TextArea rows={2} placeholder="备注用途、负责人等" />
          </Form.Item>
        </Form>
      </Modal>

      {/* 发起扫描 */}
      <Modal
        title={`发起扫描 — ${scanTarget?.name ?? ''}`}
        open={!!scanTarget}
        onCancel={() => setScanTarget(null)}
        onOk={launchScan}
        okText="开始扫描"
        destroyOnHidden
      >
        <p style={{ color: palette.textSub, fontSize: 13 }}>
          目标类型：<Tag color={kindMeta[scanTarget?.kind ?? 'host']?.color} style={{ borderRadius: 4 }}>{kindMeta[scanTarget?.kind ?? 'host']?.label}</Tag>
          选择参与本次扫描的引擎（仅列出支持该类型的）：
        </p>
        <Checkbox.Group
          value={scanKeys}
          onChange={(v) => setScanKeys(v as string[])}
          options={scanEngineOptions}
          style={{ display: 'flex', flexDirection: 'column', gap: 10, marginTop: 8 }}
        />
        {scanEngineOptions.length === 0 && <span style={{ color: palette.textMute }}>没有支持该目标类型的引擎</span>}
      </Modal>
    </div>
  );
};
