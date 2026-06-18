import React, { useEffect, useState } from 'react';
import { Table, Button, Space, Modal, Form, Input, Select, Tag, Popconfirm, message, Switch, Checkbox } from 'antd';
import { useNavigate } from 'react-router-dom';
import { AimOutlined, PlusOutlined, EditOutlined, DeleteOutlined, ThunderboltOutlined } from '@ant-design/icons';
import {
  getTargets, createTarget, updateTarget, deleteTarget, getProfiles, createScan,
  type Target, type TargetKind, type ScanProfile, type CreateScanReq,
} from '../services/api';
import { PageHeader } from '../components/PageHeader';
import { palette, cardStyle } from '../theme';

const kindMeta: Record<TargetKind, { label: string; color: string; hint: string }> = {
  host: { label: '主机', color: 'cyan', hint: 'IP 或主机名，如 192.168.1.10' },
  image: { label: '镜像', color: 'geekblue', hint: '容器镜像引用，如 nginx:1.25' },
  filesystem: { label: '文件系统', color: 'blue', hint: '本地路径或代码仓库目录' },
  k8s: { label: 'Kubernetes', color: 'purple', hint: '命名空间（留空=整集群）' },
  url: { label: 'URL', color: 'magenta', hint: 'http(s):// 服务地址' },
};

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

// ── 定时计划 ──────────────────────────────────────────────
type ScheduleMode = 'none' | 'interval' | 'daily';

const SCHEDULE_MODE_OPTIONS = [
  { label: '不启用', value: 'none' },
  { label: '固定间隔', value: 'interval' },
  { label: '每日定时', value: 'daily' },
];
const INTERVAL_OPTIONS = [
  { label: '每6小时', value: '@every 6h' },
  { label: '每12小时', value: '@every 12h' },
  { label: '每24小时', value: '@every 24h' },
];
const INTERVAL_LABELS: Record<string, string> = {
  '@every 6h': '每6小时',
  '@every 12h': '每12小时',
  '@every 24h': '每24小时',
};

// 将本地状态合成为 schedule 字符串（none 时为空）
const composeSchedule = (mode: ScheduleMode, interval: string, time: string): string => {
  if (mode === 'interval') return interval;
  if (mode === 'daily') return time ? `daily:${time}` : '';
  return '';
};

// 将已有 schedule 解析回 mode/interval/time
const parseSchedule = (schedule?: string): { mode: ScheduleMode; interval: string; time: string } => {
  const s = (schedule || '').trim();
  if (s.startsWith('@every ')) return { mode: 'interval', interval: s, time: '09:00' };
  if (s.startsWith('daily:')) return { mode: 'daily', interval: '@every 24h', time: s.slice('daily:'.length) };
  return { mode: 'none', interval: '@every 24h', time: '09:00' };
};

// 表格内展示 schedule
const scheduleCell = (r: Target) => {
  const s = (r.schedule || '').trim();
  let body: React.ReactNode;
  if (!s) {
    body = <span style={{ color: palette.textMute }}>仅手动</span>;
  } else if (s.startsWith('@every ')) {
    body = <Tag color="cyan" style={{ borderRadius: 4 }}>⏱ {INTERVAL_LABELS[s] || s}</Tag>;
  } else if (s.startsWith('daily:')) {
    body = <Tag color="cyan" style={{ borderRadius: 4 }}>⏱ 每日 {s.slice('daily:'.length)}</Tag>;
  } else {
    body = <Tag color="cyan" style={{ borderRadius: 4 }}>⏱ {s}</Tag>;
  }
  return (
    <Space direction="vertical" size={2}>
      {body}
      {s && r.next_run_at && (
        <span style={{ fontSize: 11, color: palette.textMute }}>
          下次 {new Date(r.next_run_at).toLocaleString()}
        </span>
      )}
    </Space>
  );
};

const kindTag = (k: string) => {
  const m = kindMeta[k as TargetKind] || { label: k, color: 'default' };
  return <Tag color={m.color} style={{ borderRadius: 4 }}>{m.label}</Tag>;
};

export const Targets: React.FC = () => {
  const navigate = useNavigate();
  const [targets, setTargets] = useState<Target[]>([]);
  const [profiles, setProfiles] = useState<ScanProfile[]>([]);
  const [loading, setLoading] = useState(false);

  // 新建/编辑
  const [form] = Form.useForm();
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<Target | null>(null);
  const [kind, setKind] = useState<TargetKind>('host');

  // 定时计划（本地状态管理，类似 kind）
  const [schedMode, setSchedMode] = useState<ScheduleMode>('none');
  const [schedInterval, setSchedInterval] = useState<string>('@every 24h');
  const [schedTime, setSchedTime] = useState<string>('09:00');
  const [schedProfileId, setSchedProfileId] = useState<number | undefined>();

  // 发起扫描
  const [scanTarget, setScanTarget] = useState<Target | null>(null);
  const [scanProfileId, setScanProfileId] = useState<number | undefined>();
  const [custom, setCustom] = useState(false);
  const [scanners, setScanners] = useState<string[]>(['vuln', 'misconfig', 'secret']);
  const [severities, setSeverities] = useState<string[]>([]);
  const [ignoreUnfixed, setIgnoreUnfixed] = useState(false);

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
    getProfiles().then(setProfiles).catch(() => undefined);
  }, []);

  const openAdd = () => {
    setEditing(null);
    setKind('host');
    setSchedMode('none');
    setSchedInterval('@every 24h');
    setSchedTime('09:00');
    setSchedProfileId(undefined);
    form.resetFields();
    form.setFieldsValue({ kind: 'host' });
    setModalOpen(true);
  };

  const openEdit = (t: Target) => {
    setEditing(t);
    setKind(t.kind);
    const parsed = parseSchedule(t.schedule);
    setSchedMode(parsed.mode);
    setSchedInterval(parsed.interval);
    setSchedTime(parsed.time);
    setSchedProfileId(t.schedule_profile_id ?? undefined);
    let tags: string[] = [];
    try { tags = t.tags ? JSON.parse(t.tags) : []; } catch { tags = []; }
    form.setFieldsValue({ ...t, tags });
    setModalOpen(true);
  };

  const submit = async () => {
    try {
      const v = await form.validateFields();
      const payload: Target = {
        ...v,
        tags: JSON.stringify(Array.isArray(v.tags) ? v.tags : []),
        schedule: composeSchedule(schedMode, schedInterval, schedTime),
        schedule_profile_id: schedProfileId ?? null,
      };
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

  // 打开扫描发起弹窗：档案默认取目标默认档案，否则第一个
  const openScan = (t: Target) => {
    setScanTarget(t);
    setScanProfileId(t.default_profile_id ?? profiles[0]?.id);
    setCustom(false);
    setScanners(['vuln', 'misconfig', 'secret']);
    setSeverities([]);
    setIgnoreUnfixed(false);
  };

  const launchScan = async () => {
    if (!scanTarget?.id) return;
    try {
      const req: CreateScanReq = { target_id: scanTarget.id };
      if (scanProfileId != null) req.profile_id = scanProfileId;
      if (custom) {
        req.scanners = scanners;
        req.severities = severities;
        req.ignore_unfixed = ignoreUnfixed;
      }
      await createScan(req);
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
    { title: '类型', dataIndex: 'kind', key: 'kind', width: 130, render: (k: string) => kindTag(k) },
    {
      title: '地址',
      dataIndex: 'address',
      key: 'address',
      render: (t: string, r: Target) => (
        <span style={{ fontFamily: 'monospace', color: '#334155' }}>
          {t}
          {r.kube_context ? <span style={{ color: palette.textMute }}> @{r.kube_context}</span> : null}
        </span>
      ),
    },
    {
      title: '定时',
      key: 'schedule',
      width: 180,
      render: (_: unknown, r: Target) => scheduleCell(r),
    },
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

  const profileOptions = profiles.map((p) => ({ label: p.name, value: p.id as number }));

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
          <Table
            rowKey="id"
            columns={columns}
            dataSource={targets}
            loading={loading}
            pagination={{ pageSize: 10, showSizeChanger: false }}
            locale={{ emptyText: '暂无目标，点击右上角「新建目标」' }}
          />
        </div>
      </div>

      {/* 新建/编辑目标 */}
      <Modal
        title={editing ? '编辑目标' : '新建目标'}
        open={modalOpen}
        onCancel={() => setModalOpen(false)}
        onOk={submit}
        okText="保存"
        destroyOnHidden
      >
        <Form form={form} layout="vertical" style={{ marginTop: 12 }} initialValues={{ kind: 'host' }}>
          <Form.Item label="名称" name="name" rules={[{ required: true, message: '请输入名称' }]}>
            <Input placeholder="例如 生产 Web 镜像 / 测试集群" />
          </Form.Item>
          <Form.Item label="类型" name="kind" rules={[{ required: true }]}>
            <Select onChange={(v: TargetKind) => setKind(v)} options={(Object.keys(kindMeta) as TargetKind[]).map((k) => ({ label: kindMeta[k].label, value: k }))} />
          </Form.Item>
          <Form.Item label="地址" name="address" rules={[{ required: kind !== 'k8s', message: '请输入地址' }]} help={kindMeta[kind]?.hint}>
            <Input placeholder={kindMeta[kind]?.hint} />
          </Form.Item>
          {kind === 'k8s' && (
            <Form.Item label="kube context" name="kube_context" help="留空使用当前上下文">
              <Input placeholder="kubeconfig 上下文名称（可选）" />
            </Form.Item>
          )}
          <Form.Item label="默认扫描档案" name="default_profile_id">
            <Select allowClear placeholder="可选——发起扫描时默认选中" options={profileOptions} />
          </Form.Item>

          {/* 定时计划 — 本地状态管理，非纯表单字段 */}
          <Form.Item label="定时计划" help="到点自动发起扫描；不启用则仅手动触发">
            <Select
              value={schedMode}
              onChange={(v: ScheduleMode) => setSchedMode(v)}
              options={SCHEDULE_MODE_OPTIONS}
            />
            {schedMode === 'interval' && (
              <Select
                style={{ width: '100%', marginTop: 8 }}
                value={schedInterval}
                onChange={(v) => setSchedInterval(v)}
                options={INTERVAL_OPTIONS}
              />
            )}
            {schedMode === 'daily' && (
              <Input
                type="time"
                style={{ marginTop: 8 }}
                value={schedTime}
                onChange={(e) => setSchedTime(e.target.value)}
              />
            )}
          </Form.Item>
          {schedMode !== 'none' && (
            <Form.Item label="定时档案" help="留空则用默认档案">
              <Select
                allowClear
                placeholder="可选——定时扫描使用的档案"
                value={schedProfileId}
                onChange={(v) => setSchedProfileId(v)}
                options={profileOptions}
              />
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
        <p style={{ color: palette.textSub, fontSize: 13, marginTop: 4 }}>
          目标类型：{kindTag(scanTarget?.kind ?? 'host')}
        </p>
        <div style={{ marginBottom: 16 }}>
          <div style={{ fontWeight: 600, color: palette.text, marginBottom: 6 }}>扫描档案</div>
          <Select
            style={{ width: '100%' }}
            value={scanProfileId}
            onChange={(v) => setScanProfileId(v)}
            placeholder="选择扫描档案"
            options={profileOptions}
          />
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: custom ? 16 : 0 }}>
          <Switch checked={custom} onChange={setCustom} />
          <span style={{ color: palette.text }}>自定义本次配置（覆盖档案）</span>
        </div>

        {custom && (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <div>
              <div style={{ fontWeight: 600, color: palette.text, marginBottom: 8 }}>扫描器</div>
              <Checkbox.Group value={scanners} onChange={(v) => setScanners(v as string[])} options={SCANNER_OPTIONS} />
            </div>
            <div>
              <div style={{ fontWeight: 600, color: palette.text, marginBottom: 8 }}>
                严重程度 <span style={{ fontWeight: 400, fontSize: 12, color: palette.textMute }}>（留空=全部）</span>
              </div>
              <Checkbox.Group value={severities} onChange={(v) => setSeverities(v as string[])} options={SEVERITY_OPTIONS} />
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <Switch checked={ignoreUnfixed} onChange={setIgnoreUnfixed} />
              <span style={{ color: palette.text }}>仅可修复</span>
            </div>
          </Space>
        )}
      </Modal>
    </div>
  );
};
