import React from 'react';
import { brand, palette } from '../theme';

// ─────────────────────────────────────────────────────────────
// Argus Logo — 「百眼守望」标识
// 同心扫描环 + 中央瞳孔 + 反光点 + 四向扫描刻度：一只持续扫描的眼睛
// ─────────────────────────────────────────────────────────────

interface LogoMarkProps {
  size?: number;
  variant?: 'badge' | 'glyph';
  style?: React.CSSProperties;
}

let gradSeq = 0;

export const LogoMark: React.FC<LogoMarkProps> = ({ size = 32, variant = 'badge', style }) => {
  const gid = React.useMemo(() => `arg-grad-${gradSeq++}`, []);
  const badge = variant === 'badge';
  const stroke = badge ? '#ffffff' : `url(#${gid})`;
  const fillC = badge ? '#ffffff' : `url(#${gid})`;

  // 四向扫描刻度
  const ticks = [
    { x1: 16, y1: 2.6, x2: 16, y2: 5.2 },
    { x1: 16, y1: 26.8, x2: 16, y2: 29.4 },
    { x1: 2.6, y1: 16, x2: 5.2, y2: 16 },
    { x1: 26.8, y1: 16, x2: 29.4, y2: 16 },
  ];

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      style={style}
      aria-label="Argus"
    >
      <defs>
        <linearGradient id={gid} x1="2" y1="2" x2="30" y2="30" gradientUnits="userSpaceOnUse">
          <stop stopColor="#0e7490" />
          <stop offset="0.5" stopColor="#06b6d4" />
          <stop offset="1" stopColor="#2dd4bf" />
        </linearGradient>
      </defs>

      {badge && <rect x="0" y="0" width="32" height="32" rx="8.5" fill={`url(#${gid})`} />}

      {/* 外层镜片 / 扫描环 */}
      <circle cx="16" cy="16" r="9.6" stroke={stroke} strokeWidth="1.5" opacity={badge ? 0.95 : 0.85} />
      {/* 虹膜环 */}
      <circle cx="16" cy="16" r="5.4" stroke={stroke} strokeWidth="1.4" opacity={badge ? 0.85 : 0.75} />
      {/* 瞳孔 */}
      <circle cx="16" cy="16" r="2.5" fill={fillC} />
      {/* 反光点 */}
      <circle cx="12.6" cy="12.6" r="1.05" fill={fillC} opacity={badge ? 0.95 : 0.8} />
      {/* 四向扫描刻度 */}
      <g stroke={stroke} strokeWidth="1.4" strokeLinecap="round" opacity={badge ? 0.85 : 0.7}>
        {ticks.map((t, i) => (
          <line key={i} x1={t.x1} y1={t.y1} x2={t.x2} y2={t.y2} />
        ))}
      </g>
    </svg>
  );
};

interface LogoProps {
  size?: number;
  collapsed?: boolean;
  tone?: 'light' | 'dark';
}

export const Logo: React.FC<LogoProps> = ({ size = 34, collapsed = false, tone = 'light' }) => {
  const subColor = tone === 'light' ? 'rgba(138,160,178,0.9)' : palette.textSub;
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 12, minWidth: 0 }}>
      <LogoMark size={size} />
      {!collapsed && (
        <div style={{ display: 'flex', flexDirection: 'column', lineHeight: 1.15, minWidth: 0 }}>
          <span
            style={{
              fontSize: 17,
              fontWeight: 700,
              letterSpacing: '0.2px',
              background: palette.brandGradient,
              WebkitBackgroundClip: 'text',
              WebkitTextFillColor: 'transparent',
              backgroundClip: 'text',
            }}
          >
            {brand.name}
          </span>
          <span style={{ fontSize: 10.5, color: subColor, marginTop: 2, whiteSpace: 'nowrap' }}>
            {brand.zh} · 漏扫编排
          </span>
        </div>
      )}
    </div>
  );
};
