import React, { useState, Suspense, lazy } from 'react';
import { Layout, Menu, ConfigProvider, theme, Tooltip, Spin } from 'antd';
import type { MenuProps } from 'antd';
import {
  DashboardOutlined,
  AimOutlined,
  SafetyCertificateOutlined,
  BugOutlined,
  ToolOutlined,
  ApiOutlined,
  SettingOutlined,
  ProfileOutlined,
  MenuFoldOutlined,
  MenuUnfoldOutlined,
} from '@ant-design/icons';
import { BrowserRouter, Routes, Route, Navigate, useNavigate, useLocation } from 'react-router-dom';
import { Logo } from './components/Logo';
import { brand, palette, antdLightToken } from './theme';

const Dashboard = lazy(() => import('./pages/Dashboard').then((m) => ({ default: m.Dashboard })));
const Targets = lazy(() => import('./pages/Targets').then((m) => ({ default: m.Targets })));
const Scans = lazy(() => import('./pages/Scans').then((m) => ({ default: m.Scans })));
const Findings = lazy(() => import('./pages/Findings').then((m) => ({ default: m.Findings })));
const Engines = lazy(() => import('./pages/Engines').then((m) => ({ default: m.Engines })));
const Profiles = lazy(() => import('./pages/Profiles').then((m) => ({ default: m.Profiles })));
const Remediations = lazy(() => import('./pages/Remediations').then((m) => ({ default: m.Remediations })));
const Settings = lazy(() => import('./pages/Settings').then((m) => ({ default: m.Settings })));

const { Sider, Content } = Layout;

const PageFallback: React.FC = () => (
  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '100vh' }}>
    <Spin size="large" />
  </div>
);

const EXPANDED = 222;
const COLLAPSED = 76;

const navItems = [
  { key: '/', icon: <DashboardOutlined style={{ fontSize: 16 }} />, label: '控制台' },
  { key: '/targets', icon: <AimOutlined style={{ fontSize: 16 }} />, label: '扫描目标' },
  { key: '/profiles', icon: <ProfileOutlined style={{ fontSize: 16 }} />, label: '扫描档案' },
  { key: '/scans', icon: <SafetyCertificateOutlined style={{ fontSize: 16 }} />, label: '扫描作业' },
  { key: '/findings', icon: <BugOutlined style={{ fontSize: 16 }} />, label: '漏洞分诊' },
  { key: '/remediations', icon: <ToolOutlined style={{ fontSize: 16 }} />, label: '修复建议' },
  { key: '/engines', icon: <ApiOutlined style={{ fontSize: 16 }} />, label: '扫描引擎' },
  { key: '/settings', icon: <SettingOutlined style={{ fontSize: 16 }} />, label: '系统设置' },
];

const groupedItems: MenuProps['items'] = [
  { type: 'group', label: '概览', children: [navItems[0]] },
  { type: 'group', label: '扫描中心', children: [navItems[1], navItems[2], navItems[3], navItems[4], navItems[5]] },
  { type: 'group', label: '引擎与系统', children: [navItems[6], navItems[7]] },
];

const AppLayout: React.FC = () => {
  const navigate = useNavigate();
  const location = useLocation();
  const [collapsed, setCollapsed] = useState(false);

  const selectedKey = (() => {
    const path = location.pathname;
    if (path === '/' || path === '') return '/';
    const found = navItems.find((i) => i.key !== '/' && path.startsWith(i.key));
    return found ? found.key : '/';
  })();

  const siderWidth = collapsed ? COLLAPSED : EXPANDED;

  return (
    <ConfigProvider
      theme={{
        algorithm: theme.defaultAlgorithm,
        token: antdLightToken,
        components: {
          Button: { controlHeight: 36, borderRadius: 8, fontWeight: 500, primaryShadow: 'none' },
          Table: { headerBg: '#f1f5f8', headerColor: '#475b6b', rowHoverBg: '#f5fafc', borderColor: palette.border, cellPaddingBlock: 13 },
          Card: { borderRadiusLG: 12 },
          Modal: { borderRadiusLG: 14 },
          Segmented: { borderRadius: 8 },
        },
      }}
    >
      <Layout style={{ minHeight: '100vh', background: palette.bg }}>
        <ConfigProvider
          theme={{
            algorithm: theme.darkAlgorithm,
            token: { colorBgContainer: palette.siderBg, colorText: palette.siderText, colorBorder: palette.siderBorder, borderRadius: 8 },
            components: {
              Menu: {
                itemBg: 'transparent',
                itemSelectedBg: palette.siderActive,
                itemSelectedColor: '#ffffff',
                itemColor: palette.siderText,
                itemHoverBg: palette.siderHover,
                itemHoverColor: '#ffffff',
                itemHeight: 42,
                itemBorderRadius: 9,
                itemMarginInline: 0,
                groupTitleColor: '#56708a',
                groupTitleFontSize: 11,
                iconSize: 16,
              },
            },
          }}
        >
          <Sider
            width={siderWidth}
            className="arg-sider"
            style={{
              background: `linear-gradient(180deg, ${palette.siderBg2} 0%, ${palette.siderBg} 100%)`,
              position: 'fixed',
              height: '100vh',
              left: 0,
              top: 0,
              bottom: 0,
              zIndex: 100,
              borderRight: `1px solid ${palette.siderBorder}`,
              transition: 'width 0.2s cubic-bezier(0.4,0,0.2,1)',
            }}
          >
            <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
              <div
                style={{
                  height: 64,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: collapsed ? 'center' : 'flex-start',
                  padding: collapsed ? 0 : '0 18px',
                  borderBottom: `1px solid ${palette.siderBorder}`,
                  position: 'relative',
                  overflow: 'hidden',
                }}
              >
                <div
                  style={{
                    position: 'absolute',
                    top: -40,
                    left: collapsed ? '50%' : 24,
                    width: 120,
                    height: 90,
                    transform: collapsed ? 'translateX(-50%)' : 'none',
                    background: 'radial-gradient(closest-side, rgba(6,182,212,0.35), transparent)',
                    pointerEvents: 'none',
                  }}
                />
                <Logo size={34} collapsed={collapsed} />
              </div>

              <div style={{ flex: 1, overflowY: 'auto', padding: collapsed ? '12px 10px' : '12px 12px' }}>
                <Menu
                  mode="inline"
                  inlineCollapsed={collapsed}
                  selectedKeys={[selectedKey]}
                  items={collapsed ? navItems : groupedItems}
                  onClick={(info) => navigate(info.key)}
                  style={{ background: 'transparent', borderRight: 0 }}
                />
              </div>

              <div style={{ borderTop: `1px solid ${palette.siderBorder}`, padding: collapsed ? '10px' : '12px 14px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, justifyContent: collapsed ? 'center' : 'space-between' }}>
                  {!collapsed && <span style={{ fontSize: 11, color: palette.siderText, fontFamily: 'monospace' }}>{brand.version}</span>}
                  <Tooltip title={collapsed ? '展开' : '收起'} placement="right">
                    <button
                      onClick={() => setCollapsed((c) => !c)}
                      style={{
                        cursor: 'pointer',
                        width: 30,
                        height: 30,
                        borderRadius: 8,
                        border: `1px solid ${palette.siderBorder}`,
                        background: 'rgba(138,160,178,0.08)',
                        color: palette.siderText,
                        display: 'inline-flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                      }}
                    >
                      {collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
                    </button>
                  </Tooltip>
                </div>
              </div>
            </div>
          </Sider>
        </ConfigProvider>

        <Layout style={{ marginLeft: siderWidth, background: palette.bg, transition: 'margin-left 0.2s cubic-bezier(0.4,0,0.2,1)' }}>
          <Content style={{ minHeight: '100vh' }}>
            <Suspense fallback={<PageFallback />}>
              <Routes>
                <Route path="/" element={<Dashboard />} />
                <Route path="/targets" element={<Targets />} />
                <Route path="/profiles" element={<Profiles />} />
                <Route path="/scans" element={<Scans />} />
                <Route path="/findings" element={<Findings />} />
                <Route path="/remediations" element={<Remediations />} />
                <Route path="/engines" element={<Engines />} />
                <Route path="/settings" element={<Settings />} />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
            </Suspense>
          </Content>
        </Layout>
      </Layout>
    </ConfigProvider>
  );
};

export const App: React.FC = () => (
  <BrowserRouter>
    <AppLayout />
  </BrowserRouter>
);

export default App;
