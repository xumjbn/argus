import axios from 'axios';

export const api = axios.create({
  baseURL: '/api',
  headers: { 'Content-Type': 'application/json' },
});

api.interceptors.response.use(
  (response) => {
    const res = response.data;
    if (res.code === 200) return res.data;
    return Promise.reject(new Error(res.message || 'Error'));
  },
  (error) => Promise.reject(error)
);

// ── 类型 ──────────────────────────────────────────────────
export type TargetKind = 'host' | 'image' | 'filesystem' | 'k8s' | 'url';

export interface Target {
  id?: number;
  name: string;
  kind: TargetKind;
  address: string;
  kube_context?: string;
  description?: string;
  tags?: string;
  created_at?: string;
}

export interface ScanJob {
  id: number;
  target_id: number;
  target_name: string;
  target_kind: string;
  address: string;
  engines: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  summary: string;
  log?: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  started_at?: string;
  finished_at?: string;
  created_at: string;
}

export interface Finding {
  id: number;
  job_id: number;
  target_id: number;
  engine: string;
  severity: string;
  title: string;
  identifier: string;
  package: string;
  location: string;
  description: string;
  fix: string;
  reference: string;
  created_at: string;
}

export interface EngineInfo {
  key: string;
  name: string;
  category: string;
  requires: string;
  available: boolean;
  detail: string;
  supports: string[];
}

export interface Stats {
  targets: number;
  jobs: number;
  running: number;
  findings: number;
  severity: Record<string, number>;
  engines_total: number;
  engines_available: number;
}

export type Settings = Record<string, string>;

// ── 接口 ──────────────────────────────────────────────────
export const getStats = (): Promise<Stats> => api.get('/dashboard/stats');
export const getEngines = (): Promise<EngineInfo[]> => api.get('/engines');

export const getTargets = (): Promise<Target[]> => api.get('/targets');
export const createTarget = (data: Target): Promise<Target> => api.post('/targets', data);
export const updateTarget = (id: number, data: Target): Promise<Target> => api.put(`/targets/${id}`, data);
export const deleteTarget = (id: number): Promise<void> => api.delete(`/targets/${id}`);

export const getScans = (): Promise<ScanJob[]> => api.get('/scans');
export const createScan = (target_id: number, engines: string[]): Promise<ScanJob> =>
  api.post('/scans', { target_id, engines });
export const getScan = (id: number): Promise<ScanJob> => api.get(`/scans/${id}`);
export const getScanFindings = (id: number): Promise<Finding[]> => api.get(`/scans/${id}/findings`);

export const getFindings = (params?: { severity?: string; engine?: string; target_id?: number; job_id?: number }): Promise<Finding[]> =>
  api.get('/findings', { params });

export const getSettings = (): Promise<Settings> => api.get('/settings');
export const updateSettings = (data: Settings): Promise<{ updated: number }> => api.put('/settings', data);
