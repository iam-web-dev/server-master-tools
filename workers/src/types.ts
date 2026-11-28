export interface Env {
  DB: D1Database;
  AGENT_COORDINATOR: DurableObjectNamespace;
  AI?: {
    run(model: string, input: Record<string, unknown>): Promise<unknown>;
  };
  AGENT_SHARED_SECRET: string;
  DASHBOARD_AUTH_TOKEN: string;
  TELEGRAM_WEBHOOK_SECRET?: string;
  ALLOWED_ORIGIN: string;
  AGENT_MAX_SKEW_SECONDS?: string;
  RATE_LIMIT_RPM?: string;
}

export interface JobRecord {
  id: string;
  agent_id: string;
  requested_by: string;
  action: string;
  args_json: string;
  approval_id: string | null;
  nonce: string;
  status: string;
  result_json: string | null;
  created_at: number;
  updated_at: number;
}
