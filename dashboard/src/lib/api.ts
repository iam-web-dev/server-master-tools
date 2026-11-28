export const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/$/, "") || "";

const TOKEN_STORAGE_KEY = "server_master_dashboard_token";

export function getStoredToken(): string {
  return sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
}

export function setStoredToken(token: string): void {
  if (token.trim()) {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, token.trim());
  } else {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(init.headers || {});
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const resp = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    headers,
    credentials: "include",
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error((data as { error?: string }).error || `Request failed (${resp.status})`);
  }
  return data as T;
}

export interface ApprovalRequest {
  id: string;
  action: string;
  args: Record<string, unknown>;
  reason: string;
  target: string;
  impact: string;
  plan: string[];
  status: string;
  expires_at: number;
}

export interface OverviewResponse {
  health: {
    system?: { hostname: string; os: string; kernel: string; arch: string };
    hardware?: { machine_model: string; gpu?: string };
    cpu_specs?: { model: string; threads: number; cur_ghz: number; max_ghz: number };
    cpu_percent: number;
    load_average?: { "1m": number; "5m": number; "15m": number };
    memory?: { percent: number; used_gb: number; total_gb: number; avail_gb: number; swap_percent: number };
    disks?: Array<{ mount: string; percent: number; used_gb: number; total_gb: number; free_gb: number }>;
    temperatures?: { max_temp_c: number | null };
    uptime?: string;
    network?: { local_ip: string; primary_iface: string; rx_human: string; tx_human: string; active_tcp: number };
  };
  history: Array<{
    cpu_pct: number;
    ram_pct: number;
    disk_pct: number;
    max_temp_c: number | null;
    recorded_at: number;
  }>;
}

export interface DockerContainer {
  id: string;
  name: string;
  image: string;
  state: string;
  status_str: string;
  is_running: boolean;
  ports: string;
  cpu_perc?: string;
  mem_usage?: string;
  mem_perc?: string;
}

export interface ServiceItem {
  name: string;
  status: string;
  type: string;
  details: string;
}

export interface ProcessItem {
  pid: string;
  cpu: string;
  mem: string;
  comm: string;
}

export interface PortItem {
  proto: string;
  ip: string;
  port: number;
  pid: string;
  proc: string;
}

export interface SecurityReport {
  score: number;
  firewall: { tool: string; active: boolean; summary: string };
  fail2ban: { installed: boolean; active: boolean; jails: string[] };
  remote_access: {
    tailscale: { installed: boolean; running: boolean; ip: string };
    cloudflared: { installed: boolean; running: boolean };
  };
  failed_ssh_attempts_recent: number;
  listening_ports_total: number;
  docker_exposed_ports: Array<{ name: string; ports: string }>;
  warnings: string[];
  notes: string[];
}

export interface AuditEntry {
  id: number;
  actor: string;
  channel: string;
  action: string;
  target: string;
  permission_level: number;
  status: string;
  details_json: string;
  created_at: number;
}

export interface AIChatMessage {
  role: "user" | "assistant";
  content: string;
  plan?: string[];
  pending_approvals?: ApprovalRequest[];
  tool_events?: Array<Record<string, unknown>>;
}
