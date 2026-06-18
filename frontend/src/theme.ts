// ─────────────────────────────────────────────────────────────
// Argus · 百眼 — 设计令牌
// 漏扫编排平台：守望者意象，冷青/钢蓝主色 + 严重程度色板
// ─────────────────────────────────────────────────────────────
import type { CSSProperties } from 'react';

export const brand = {
  name: 'Argus',
  zh: '百眼',
  tagline: '漏洞扫描编排平台',
  version: 'v0.1',
  repo: '',
} as const;

export const palette = {
  primary: '#0891b2',
  primaryHover: '#0e7490',
  primaryDeep: '#155e75',
  accent: '#22d3ee',
  brandGradient: 'linear-gradient(135deg, #0e7490 0%, #06b6d4 52%, #2dd4bf 100%)',
  brandGradientSoft: 'linear-gradient(135deg, rgba(8,145,178,0.12) 0%, rgba(45,212,191,0.12) 100%)',

  bg: 'var(--arg-bg)',
  surface: 'var(--arg-surface)',
  border: 'var(--arg-border)',
  borderStrong: 'var(--arg-border-strong)',
  text: 'var(--arg-text)',
  textSub: 'var(--arg-text-sub)',
  textMute: 'var(--arg-text-mute)',

  siderBg: '#0a1622',
  siderBg2: '#0c1b2a',
  siderBorder: '#16293a',
  siderHover: '#13283a',
  siderActive: '#103043',
  siderText: '#8aa0b2',

  success: '#10b981',
  warning: '#f59e0b',
  danger: '#ef4444',
  info: '#0ea5e9',
} as const;

// 严重程度统一色板与中文标签（前后端一致的取值：critical|high|medium|low|info|unknown）
export const severityMeta: Record<string, { label: string; color: string }> = {
  critical: { label: '严重', color: '#dc2626' },
  high: { label: '高危', color: '#ea580c' },
  medium: { label: '中危', color: '#d97706' },
  low: { label: '低危', color: '#0284c7' },
  info: { label: '信息', color: '#0891b2' },
  unknown: { label: '未知', color: '#64748b' },
};
export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info', 'unknown'] as const;

// 分诊状态色板（与后端一致：open|false_positive|accepted|fixed）
export const statusMeta: Record<string, { label: string; color: string }> = {
  open: { label: '待处理', color: '#dc2626' },
  false_positive: { label: '误报', color: '#64748b' },
  accepted: { label: '已接受', color: '#7c3aed' },
  fixed: { label: '已修复', color: '#16a34a' },
};
export const STATUS_ORDER = ['open', 'false_positive', 'accepted', 'fixed'] as const;

// 发现类别（vuln|misconfig|secret|license）
export const classMeta: Record<string, { label: string; color: string }> = {
  vuln: { label: '漏洞', color: 'volcano' },
  misconfig: { label: '配置', color: 'gold' },
  secret: { label: '密钥', color: 'magenta' },
  license: { label: '许可', color: 'blue' },
};

export const cardStyle: CSSProperties = {
  background: palette.surface,
  border: `1px solid ${palette.border}`,
  borderRadius: 12,
  boxShadow: '0 1px 2px 0 rgba(15,31,46,0.04)',
};

const antdFontFamily =
  '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", "PingFang SC", "Microsoft YaHei", Arial, sans-serif';

export const antdLightToken = {
  colorPrimary: palette.primary,
  colorInfo: palette.primary,
  colorSuccess: palette.success,
  colorWarning: palette.warning,
  colorError: palette.danger,
  colorBgBase: '#f4f7f9',
  colorBgContainer: '#ffffff',
  colorBgLayout: '#f4f7f9',
  colorText: '#0f1f2e',
  colorTextDescription: '#5b6b7b',
  colorBorder: '#dbe3ea',
  colorBorderSecondary: '#e9eef3',
  borderRadius: 8,
  fontFamily: antdFontFamily,
};
