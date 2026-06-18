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

export type TargetKind = 'host' | 'image' | 'filesystem' | 'k8s' | 'url';

export interface Target {
  id?: number;
  name: string;
  kind: TargetKind;
  address: string;
  kube_context?: string;
  default_profile_id?: number | null;
  schedule?: string; // "" | "@every 24h" | "daily:HH:MM"
  schedule_profile_id?: number | null;
  last_run_at?: string;
  next_run_at?: string;
  description?: string;
  tags?: string;
  created_at?: string;
}

export interface ScanProfile {
  id?: number;
  name: string;
  description?: string;
  scanners: string;   // csv: vuln,misconfig,secret,license
  severities: string; // csv: CRITICAL,HIGH,... ("" = all)
  ignore_unfixed: boolean;
  builtin?: boolean;
  created_at?: string;
}

export interface ScanJob {
  id: number;
  target_id: number;
  target_name: string;
  target_kind: string;
  address: string;
  engine: string;
  profile_id?: number | null;
  profile_name: string;
  config_json: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  summary: string;
  log?: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  vuln_count: number;
  misconfig_count: number;
  secret_count: number;
  fixable_count: number;
  new_count: number;
  resolved_count: number;
  started_at?: string;
  finished_at?: string;
  created_at: string;
}

export type FindingStatus = 'open' | 'false_positive' | 'accepted' | 'fixed';

export interface Finding {
  id: number;
  target_id: number;
  engine: string;
  class: string; // vuln | misconfig | secret | license
  severity: string;
  cvss_score: number;
  cvss_vector: string;
  is_kev: boolean;
  epss_score: number;
  epss_percentile: number;
  priority: number;
  title: string;
  identifier: string;
  package: string;
  installed_version: string;
  fixed_version: string;
  fixable: boolean;
  location: string;
  description: string;
  fix: string;
  reference: string;
  status: FindingStatus;
  note: string;
  times_seen: number;
  first_seen: string;
  last_seen: string;
  resolved_at?: string;
  accepted_until?: string;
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

export interface TopTarget {
  target_id: number;
  name: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  risk: number;
  max_cvss: number;
}
export interface TrendPoint {
  at: string;
  total: number;
  critical: number;
  high: number;
  target: string;
}
export interface Stats {
  targets: number;
  jobs: number;
  running: number;
  open_total: number;
  fixable_open: number;
  kev_open: number;
  overdue_open: number;
  posture: number;
  sla: Record<string, number>;
  status: Record<string, number>;
  severity: Record<string, number>;
  class: Record<string, number>;
  top_targets: TopTarget[];
  trend: TrendPoint[];
}
export interface ScanDelta {
  new: Finding[];
  resolved: Finding[];
}

export type Settings = Record<string, string>;

// ── 接口 ──────────────────────────────────────────────────
export const getStats = (): Promise<Stats> => api.get('/dashboard/stats');
export const getEngines = (): Promise<EngineInfo[]> => api.get('/engines');

export const getProfiles = (): Promise<ScanProfile[]> => api.get('/profiles');
export const createProfile = (d: ScanProfile): Promise<ScanProfile> => api.post('/profiles', d);
export const updateProfile = (id: number, d: ScanProfile): Promise<ScanProfile> => api.put(`/profiles/${id}`, d);
export const deleteProfile = (id: number): Promise<void> => api.delete(`/profiles/${id}`);

export const getTargets = (): Promise<Target[]> => api.get('/targets');
export const createTarget = (d: Target): Promise<Target> => api.post('/targets', d);
export const updateTarget = (id: number, d: Target): Promise<Target> => api.put(`/targets/${id}`, d);
export const deleteTarget = (id: number): Promise<void> => api.delete(`/targets/${id}`);

export interface CreateScanReq {
  target_id: number;
  profile_id?: number;
  scanners?: string[];
  severities?: string[];
  ignore_unfixed?: boolean;
}
export const getScans = (targetId?: number): Promise<ScanJob[]> =>
  api.get('/scans', { params: targetId ? { target_id: targetId } : {} });
export const createScan = (req: CreateScanReq): Promise<ScanJob> => api.post('/scans', req);
export const getScan = (id: number): Promise<ScanJob> => api.get(`/scans/${id}`);
export const getScanDelta = (id: number): Promise<ScanDelta> => api.get(`/scans/${id}/delta`);

export interface FindingQuery {
  target_id?: number;
  status?: string;
  severity?: string;
  class?: string;
  fixable?: boolean;
  q?: string;
}
export const getFindings = (params?: FindingQuery): Promise<Finding[]> => api.get('/findings', { params });
export const refreshIntel = (): Promise<{ kev_total: number; findings_updated: number; message: string }> =>
  api.post('/intel/refresh');
export const triageFinding = (id: number, status: FindingStatus, note: string, until?: string): Promise<Finding> =>
  api.post(`/findings/${id}/triage`, { status, note, until });

export interface Remediation {
  package: string;
  recommended_version: string;
  fixes: number;
  max_severity: string;
  max_priority: number;
  has_kev: boolean;
  targets: string[];
  cves: string[];
}
export const getRemediations = (targetId?: number): Promise<Remediation[]> =>
  api.get('/remediations', { params: targetId ? { target_id: targetId } : {} });
export const trivyignoreUrl = (targetId?: number): string =>
  `/api/findings/trivyignore${targetId ? `?target_id=${targetId}` : ''}`;

export const getSettings = (): Promise<Settings> => api.get('/settings');
export const updateSettings = (data: Settings): Promise<{ updated: number }> => api.put('/settings', data);
