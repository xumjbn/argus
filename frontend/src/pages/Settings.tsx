import React, { useEffect, useState } from 'react';
import { Form, Input, InputNumber, Button, message, Spin } from 'antd';
import { SettingOutlined, SaveOutlined } from '@ant-design/icons';
import { getSettings, updateSettings } from '../services/api';
import { PageHeader } from '../components/PageHeader';
import { palette, cardStyle } from '../theme';

export const Settings: React.FC = () => {
  const [form] = Form.useForm();
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  const load = async () => {
    try {
      setLoading(true);
      const s = await getSettings();
      form.setFieldsValue({
        kubeconfig: s.kubeconfig || '',
        max_concurrent: Number(s.max_concurrent || '2'),
        openvas_url: s.openvas_url || '',
      });
    } catch {
      message.error('获取设置失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const onSave = async () => {
    try {
      const v = await form.validateFields();
      setSaving(true);
      await updateSettings({
        kubeconfig: v.kubeconfig || '',
        max_concurrent: String(v.max_concurrent ?? 2),
        openvas_url: v.openvas_url || '',
      });
      message.success('设置已保存');
    } catch {
      message.error('保存失败');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div style={{ background: palette.bg, minHeight: '100vh' }}>
      <PageHeader title="系统设置" subtitle="kubeconfig、并发与外部引擎端点配置" icon={<SettingOutlined />} />
      <div style={{ padding: 32, maxWidth: 760, margin: '0 auto' }} className="arg-fade-up">
        {loading ? (
          <div style={{ textAlign: 'center', padding: 80 }}><Spin size="large" /></div>
        ) : (
          <div style={{ ...cardStyle, padding: 28 }}>
            <Form form={form} layout="vertical">
              <Form.Item
                label="kubeconfig 路径"
                name="kubeconfig"
                help="留空则使用默认 ~/.kube/config；多集群可在目标上指定 context"
              >
                <Input placeholder="例如 C:\\Users\\you\\.kube\\config" allowClear />
              </Form.Item>
              <Form.Item label="最大并发作业" name="max_concurrent">
                <InputNumber min={1} max={16} style={{ width: 160 }} />
              </Form.Item>
              <Form.Item
                label="Greenbone (GMP) 端点"
                name="openvas_url"
                help="OpenVAS/Greenbone 实例的 GMP 端点；留空表示未配置该引擎"
              >
                <Input placeholder="例如 gmp://127.0.0.1:9390" allowClear />
              </Form.Item>
              <Form.Item style={{ marginBottom: 0, marginTop: 8 }}>
                <Button type="primary" icon={<SaveOutlined />} loading={saving} onClick={onSave}>
                  保存设置
                </Button>
              </Form.Item>
            </Form>
          </div>
        )}
      </div>
    </div>
  );
};
