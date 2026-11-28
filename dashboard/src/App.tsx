import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  Bot,
  Box,
  CheckCircle2,
  Cpu,
  FileText,
  HardDrive,
  Lock,
  Network,
  RefreshCw,
  Server,
  Shield,
  Terminal,
  XCircle,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  AIChatMessage,
  apiFetch,
  ApprovalRequest,
  AuditEntry,
  DockerContainer,
  getStoredToken,
  OverviewResponse,
  PortItem,
  ProcessItem,
  SecurityReport,
  ServiceItem,
  setStoredToken,
} from "./lib/api";

type TabId =
  | "overview"
  | "docker"
  | "services"
  | "processes"
  | "network"
  | "security"
  | "assistant"
  | "audit";

const TABS: Array<{ id: TabId; label: string; icon: typeof Activity }> = [
  { id: "overview", label: "Overview", icon: Activity },
  { id: "docker", label: "Docker", icon: Box },
  { id: "services", label: "Services", icon: Server },
  { id: "processes", label: "Processes", icon: Cpu },
  { id: "network", label: "Network", icon: Network },
  { id: "security", label: "Security", icon: Shield },
  { id: "assistant", label: "AI Assistant", icon: Bot },
  { id: "audit", label: "Audit Logs", icon: FileText },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [tokenInput, setTokenInput] = useState(getStoredToken());
  const [authReady, setAuthReady] = useState(true);
  const [selectedLogs, setSelectedLogs] = useState<{ title: string; content: string } | null>(null);
  const [chatInput, setChatInput] = useState("");
  const [chatMessages, setChatMessages] = useState<AIChatMessage[]>([]);
  const queryClient = useQueryClient();

  const overviewQuery = useQuery({
    queryKey: ["overview"],
    queryFn: () => apiFetch<OverviewResponse>("/api/overview"),
    retry: false,
  });

  const dockerQuery = useQuery({
    queryKey: ["docker"],
    queryFn: () => apiFetch<{ containers: DockerContainer[] }>("/api/docker"),
    enabled: activeTab === "docker",
  });

  const servicesQuery = useQuery({
    queryKey: ["services"],
    queryFn: () => apiFetch<{ monitored_services: ServiceItem[] }>("/api/services"),
    enabled: activeTab === "services",
  });

  const processesQuery = useQuery({
    queryKey: ["processes"],
    queryFn: () => apiFetch<{ processes: ProcessItem[] }>("/api/processes"),
    enabled: activeTab === "processes",
  });

  const networkQuery = useQuery({
    queryKey: ["network"],
    queryFn: () =>
      apiFetch<{ network: OverviewResponse["health"]["network"]; listening_ports: PortItem[] }>("/api/network"),
    enabled: activeTab === "network",
  });

  const securityQuery = useQuery({
    queryKey: ["security"],
    queryFn: () => apiFetch<SecurityReport>("/api/security"),
    enabled: activeTab === "security",
  });

  const approvalsQuery = useQuery({
    queryKey: ["approvals"],
    queryFn: () => apiFetch<{ approvals: ApprovalRequest[] }>("/api/approvals"),
  });

  const auditQuery = useQuery({
    queryKey: ["audit"],
    queryFn: () => apiFetch<{ logs: AuditEntry[] }>("/api/audit"),
    enabled: activeTab === "audit",
  });

  const approvalDecision = useMutation({
    mutationFn: ({ id, approve }: { id: string; approve: boolean }) =>
      apiFetch(`/api/approvals/${id}/decide`, {
        method: "POST",
        body: JSON.stringify({ approve }),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["approvals"] });
      queryClient.invalidateQueries({ queryKey: ["docker"] });
      queryClient.invalidateQueries({ queryKey: ["services"] });
      queryClient.invalidateQueries({ queryKey: ["audit"] });
    },
  });

  const containerAction = useMutation({
    mutationFn: ({ id, action }: { id: string; action: "start" | "stop" | "restart" }) =>
      apiFetch(`/api/docker/${encodeURIComponent(id)}/${action}`, {
        method: "POST",
        body: JSON.stringify({ reason: `Dashboard triggered ${action} on ${id}` }),
      }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["approvals"] }),
  });

  const serviceAction = useMutation({
    mutationFn: ({ name, action }: { name: string; action: "start" | "stop" | "restart" }) =>
      apiFetch(`/api/services/${encodeURIComponent(name)}/${action}`, {
        method: "POST",
        body: JSON.stringify({ reason: `Dashboard triggered ${action} on ${name}` }),
      }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["approvals"] }),
  });

  const aiChatMutation = useMutation({
    mutationFn: (message: string) =>
      apiFetch<{
        reply: string;
        plan?: string[];
        pending_approvals?: ApprovalRequest[];
        tool_events?: Array<Record<string, unknown>>;
      }>("/api/ai/chat", {
        method: "POST",
        body: JSON.stringify({ message, user_ref: "dashboard_owner" }),
      }),
    onSuccess: (data) => {
      setChatMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          content: data.reply,
          plan: data.plan,
          pending_approvals: data.pending_approvals,
          tool_events: data.tool_events,
        },
      ]);
      queryClient.invalidateQueries({ queryKey: ["approvals"] });
      queryClient.invalidateQueries({ queryKey: ["audit"] });
    },
  });

  const handleSaveToken = (e: React.FormEvent) => {
    e.preventDefault();
    setStoredToken(tokenInput);
    setAuthReady(true);
    queryClient.invalidateQueries();
  };

  const handleSendChat = (e: React.FormEvent) => {
    e.preventDefault();
    const msg = chatInput.trim();
    if (!msg || aiChatMutation.isPending) return;
    setChatMessages((prev) => [...prev, { role: "user", content: msg }]);
    setChatInput("");
    aiChatMutation.mutate(msg);
  };

  const openLogs = async (kind: "docker" | "services", target: string) => {
    const data = await apiFetch<{ logs?: string }>(`/api/${kind}/${encodeURIComponent(target)}/logs`);
    setSelectedLogs({ title: `${kind.toUpperCase()} Logs: ${target}`, content: data.logs || "(empty)" });
  };

  const isUnauthorized = overviewQuery.error?.message.includes("Unauthorized") || overviewQuery.error?.message.includes("401");
  const health = overviewQuery.data?.health;
  const chartData = (overviewQuery.data?.history || []).map((p) => ({
    time: new Date(p.recorded_at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
    cpu: p.cpu_pct,
    ram: p.ram_pct,
    disk: p.disk_pct,
  }));
  const pendingApprovals = approvalsQuery.data?.approvals || [];

  if (isUnauthorized && authReady) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-950 p-4">
        <form onSubmit={handleSaveToken} className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900/80 p-6 space-y-4">
          <div className="flex items-center gap-3 text-sky-400">
            <Lock className="w-6 h-6" />
            <h1 className="text-xl font-semibold text-slate-100">Server Master Tools</h1>
          </div>
          <p className="text-sm text-slate-400">
            Authenticate via Cloudflare Access or enter your Dashboard Bearer Token (`DASHBOARD_AUTH_TOKEN`).
          </p>
          <input
            type="password"
            value={tokenInput}
            onChange={(e) => setTokenInput(e.target.value)}
            placeholder="Dashboard Auth Token"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
          />
          <button
            type="submit"
            className="w-full rounded-lg bg-sky-600 hover:bg-sky-500 px-4 py-2 text-sm font-medium text-white transition"
          >
            Connect to Server Agent
          </button>
        </form>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col md:flex-row">
      {/* Sidebar */}
      <aside className="w-full md:w-64 border-b md:border-b-0 md:border-r border-slate-800 bg-slate-900/50 p-4 flex flex-col gap-2">
        <div className="flex items-center justify-between px-2 py-2 mb-2">
          <div className="flex items-center gap-2.5">
            <Terminal className="w-5 h-5 text-sky-400" />
            <div>
              <div className="text-sm font-semibold tracking-tight">Server Master</div>
              <div className="text-xs text-slate-400">{health?.system?.hostname || "Debian 13 Agent"}</div>
            </div>
          </div>
          <span
            className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium ${
              overviewQuery.isError ? "bg-rose-500/15 text-rose-400" : "bg-emerald-500/15 text-emerald-400"
            }`}
          >
            <span className={`h-1.5 w-1.5 rounded-full ${overviewQuery.isError ? "bg-rose-400" : "bg-emerald-400"}`} />
            {overviewQuery.isError ? "Offline" : "Online"}
          </span>
        </div>

        <nav className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-1 gap-1">
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className={`flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition ${
                  active ? "bg-sky-500/15 text-sky-300 border border-sky-500/30" : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-200"
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </nav>

        {pendingApprovals.length > 0 && (
          <div className="mt-auto rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
            <div className="font-semibold mb-1">{pendingApprovals.length} Pending Approval(s)</div>
            <button onClick={() => setActiveTab("assistant")} className="underline text-amber-300">
              Review in AI Assistant
            </button>
          </div>
        )}
      </aside>

      {/* Main Content */}
      <main className="flex-1 p-4 md:p-6 overflow-y-auto space-y-6">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
          <div>
            <h1 className="text-xl font-semibold capitalize">{activeTab.replace("-", " ")}</h1>
            <p className="text-xs text-slate-400">
              {health?.system?.os || "Linux"} · {health?.cpu_specs?.model || "CPU"} · Uptime: {health?.uptime || "-"}
            </p>
          </div>
          <button
            onClick={() => queryClient.invalidateQueries()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </header>

        {/* Pending Approvals Banner */}
        {pendingApprovals.length > 0 && (
          <section className="space-y-2">
            {pendingApprovals.map((app) => (
              <div key={app.id} className="rounded-xl border border-amber-500/30 bg-amber-950/20 p-4 flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-1">
                  <div className="text-sm font-semibold text-amber-300">
                    Level 2 Approval Required: <code>{app.action}</code> → <code>{app.target}</code>
                  </div>
                  <div className="text-xs text-slate-300">Reason: {app.reason}</div>
                  <div className="text-xs text-slate-400">Impact: {app.impact}</div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => approvalDecision.mutate({ id: app.id, approve: true })}
                    className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-medium text-white"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" /> Approve
                  </button>
                  <button
                    onClick={() => approvalDecision.mutate({ id: app.id, approve: false })}
                    className="inline-flex items-center gap-1 rounded-lg bg-rose-600/80 hover:bg-rose-500 px-3 py-1.5 text-xs font-medium text-white"
                  >
                    <XCircle className="w-3.5 h-3.5" /> Reject
                  </button>
                </div>
              </div>
            ))}
          </section>
        )}

        {/* 1. OVERVIEW */}
        {activeTab === "overview" && health && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <MetricCard label="CPU Usage" value={`${health.cpu_percent}%`} sub={`Load 1m: ${health.load_average?.["1m"] ?? 0}`} icon={Cpu} />
              <MetricCard
                label="RAM Usage"
                value={`${health.memory?.percent ?? 0}%`}
                sub={`${health.memory?.used_gb ?? 0} / ${health.memory?.total_gb ?? 0} GB`}
                icon={Activity}
              />
              <MetricCard
                label="Root Disk"
                value={`${health.disks?.[0]?.percent ?? 0}%`}
                sub={`${health.disks?.[0]?.free_gb ?? 0} GB free`}
                icon={HardDrive}
              />
              <MetricCard
                label="Network I/O"
                value={health.network?.local_ip || "-"}
                sub={`RX ${health.network?.rx_human || "0"} · TX ${health.network?.tx_human || "0"}`}
                icon={Network}
              />
            </div>

            <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
              <h2 className="text-sm font-medium text-slate-300 mb-4">Resource Utilization History</h2>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                    <YAxis domain={[0, 100]} stroke="#64748b" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }} />
                    <Area type="monotone" dataKey="cpu" name="CPU %" stroke="#38bdf8" fill="#38bdf8" fillOpacity={0.18} />
                    <Area type="monotone" dataKey="ram" name="RAM %" stroke="#a855f7" fill="#a855f7" fillOpacity={0.15} />
                    <Area type="monotone" dataKey="disk" name="Disk %" stroke="#10b981" fill="#10b981" fillOpacity={0.12} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        )}

        {/* 2. DOCKER */}
        {activeTab === "docker" && (
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 overflow-hidden">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-900 text-xs uppercase text-slate-400">
                <tr>
                  <th className="p-3">Container</th>
                  <th className="p-3">State</th>
                  <th className="p-3">CPU / RAM</th>
                  <th className="p-3">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {(dockerQuery.data?.containers || []).map((c) => (
                  <tr key={c.id} className="hover:bg-slate-800/40">
                    <td className="p-3">
                      <div className="font-medium text-slate-100">{c.name}</div>
                      <div className="text-xs text-slate-400">{c.image}</div>
                    </td>
                    <td className="p-3">
                      <span className={`rounded-full px-2 py-0.5 text-xs ${c.is_running ? "bg-emerald-500/15 text-emerald-400" : "bg-slate-700 text-slate-300"}`}>
                        {c.state}
                      </span>
                    </td>
                    <td className="p-3 text-xs text-slate-300">{c.cpu_perc || "-"} · {c.mem_usage || "-"}</td>
                    <td className="p-3 flex flex-wrap gap-2">
                      <button onClick={() => openLogs("docker", c.name)} className="rounded bg-slate-800 px-2.5 py-1 text-xs hover:bg-slate-700">Logs</button>
                      <button onClick={() => containerAction.mutate({ id: c.name, action: "restart" })} className="rounded bg-sky-600/80 px-2.5 py-1 text-xs hover:bg-sky-500">Restart</button>
                      <button onClick={() => containerAction.mutate({ id: c.name, action: c.is_running ? "stop" : "start" })} className="rounded bg-amber-600/80 px-2.5 py-1 text-xs hover:bg-amber-500">
                        {c.is_running ? "Stop" : "Start"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* 3. SERVICES */}
        {activeTab === "services" && (
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 overflow-hidden">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-900 text-xs uppercase text-slate-400">
                <tr>
                  <th className="p-3">Service</th>
                  <th className="p-3">Status</th>
                  <th className="p-3">Details</th>
                  <th className="p-3">Control</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {(servicesQuery.data?.monitored_services || []).map((s) => (
                  <tr key={s.name} className="hover:bg-slate-800/40">
                    <td className="p-3 font-medium">{s.name}</td>
                    <td className="p-3">
                      <span className={`rounded-full px-2 py-0.5 text-xs ${s.status === "active" ? "bg-emerald-500/15 text-emerald-400" : "bg-rose-500/15 text-rose-400"}`}>
                        {s.status}
                      </span>
                    </td>
                    <td className="p-3 text-xs text-slate-400">{s.details}</td>
                    <td className="p-3 flex gap-2">
                      <button onClick={() => openLogs("services", s.name)} className="rounded bg-slate-800 px-2.5 py-1 text-xs hover:bg-slate-700">Logs</button>
                      <button onClick={() => serviceAction.mutate({ name: s.name, action: "restart" })} className="rounded bg-sky-600/80 px-2.5 py-1 text-xs hover:bg-sky-500">Restart</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* 4. PROCESSES */}
        {activeTab === "processes" && (
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 overflow-hidden">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-900 text-xs uppercase text-slate-400">
                <tr>
                  <th className="p-3">PID</th>
                  <th className="p-3">Command</th>
                  <th className="p-3">CPU %</th>
                  <th className="p-3">MEM %</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {(processesQuery.data?.processes || []).map((p) => (
                  <tr key={p.pid} className="hover:bg-slate-800/40">
                    <td className="p-3 font-mono text-xs">{p.pid}</td>
                    <td className="p-3 font-medium">{p.comm}</td>
                    <td className="p-3 text-sky-400">{p.cpu}%</td>
                    <td className="p-3 text-purple-400">{p.mem}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* 5. NETWORK */}
        {activeTab === "network" && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <MetricCard label="Primary IP" value={networkQuery.data?.network?.local_ip || "-"} sub={networkQuery.data?.network?.primary_iface || ""} icon={Network} />
              <MetricCard label="RX / TX" value={networkQuery.data?.network?.rx_human || "0"} sub={`TX: ${networkQuery.data?.network?.tx_human || "0"}`} icon={Activity} />
              <MetricCard label="Active TCP" value={String(networkQuery.data?.network?.active_tcp ?? 0)} sub="Established sockets" icon={Server} />
            </div>
            <div className="rounded-2xl border border-slate-800 bg-slate-900/60 overflow-hidden">
              <table className="w-full text-left text-sm">
                <thead className="bg-slate-900 text-xs uppercase text-slate-400">
                  <tr>
                    <th className="p-3">Port</th>
                    <th className="p-3">Proto</th>
                    <th className="p-3">Bind Address</th>
                    <th className="p-3">Process (PID)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800">
                  {(networkQuery.data?.listening_ports || []).map((port, idx) => (
                    <tr key={`${port.proto}-${port.port}-${idx}`} className="hover:bg-slate-800/40">
                      <td className="p-3 font-mono text-sky-300">{port.port}</td>
                      <td className="p-3 uppercase text-xs">{port.proto}</td>
                      <td className="p-3 font-mono text-xs">{port.ip}</td>
                      <td className="p-3 text-xs">{port.proc} ({port.pid})</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* 6. SECURITY */}
        {activeTab === "security" && securityQuery.data && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
              <MetricCard label="Security Score" value={`${securityQuery.data.score}/100`} sub="Posture rating" icon={Shield} />
              <MetricCard label="Firewall" value={securityQuery.data.firewall.active ? "Active" : "Inactive"} sub={securityQuery.data.firewall.tool} icon={Lock} />
              <MetricCard label="Fail2ban" value={securityQuery.data.fail2ban.active ? "Active" : "Inactive"} sub={`${securityQuery.data.fail2ban.jails.length} jails`} icon={Shield} />
              <MetricCard label="Failed SSH" value={String(securityQuery.data.failed_ssh_attempts_recent)} sub="Recent attempts" icon={Terminal} />
            </div>
            <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 space-y-2">
              <h2 className="text-sm font-semibold">Warnings & Remote Access Separation</h2>
              <div className="text-xs text-slate-400">
                Tailscale: {securityQuery.data.remote_access.tailscale.running ? `Online (${securityQuery.data.remote_access.tailscale.ip})` : "Offline"} ·
                Cloudflared: {securityQuery.data.remote_access.cloudflared.running ? "Active" : "Inactive"}
              </div>
              <ul className="list-disc pl-5 text-sm text-amber-300 space-y-1">
                {securityQuery.data.warnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            </div>
          </div>
        )}

        {/* 7. AI ASSISTANT */}
        {activeTab === "assistant" && (
          <div className="flex flex-col h-[68vh] rounded-2xl border border-slate-800 bg-slate-900/60 overflow-hidden">
            <div className="flex-1 p-4 overflow-y-auto space-y-3">
              {chatMessages.length === 0 && (
                <div className="text-sm text-slate-400">
                  Ask Server Master AI about health, containers, logs, security, or service recovery.
                </div>
              )}
              {chatMessages.map((m, idx) => (
                <div key={idx} className={`rounded-xl p-3 text-sm ${m.role === "user" ? "bg-sky-500/15 border border-sky-500/30 ml-8" : "bg-slate-800/80 mr-8"}`}>
                  <div className="text-[11px] uppercase text-slate-400 mb-1">{m.role}</div>
                  <pre className="whitespace-pre-wrap font-sans text-slate-100">{m.content}</pre>
                </div>
              ))}
            </div>
            <form onSubmit={handleSendChat} className="border-t border-slate-800 p-3 flex gap-2">
              <input
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                placeholder="Ask e.g. 'Check my server health' or 'Find containers consuming the most RAM'"
                className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm focus:border-sky-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={aiChatMutation.isPending}
                className="rounded-lg bg-sky-600 hover:bg-sky-500 px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
              >
                {aiChatMutation.isPending ? "Thinking..." : "Send"}
              </button>
            </form>
          </div>
        )}

        {/* 8. AUDIT LOGS */}
        {activeTab === "audit" && (
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 overflow-hidden">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-900 text-xs uppercase text-slate-400">
                <tr>
                  <th className="p-3">Time</th>
                  <th className="p-3">Actor / Channel</th>
                  <th className="p-3">Action</th>
                  <th className="p-3">Target</th>
                  <th className="p-3">Level / Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {(auditQuery.data?.logs || []).map((entry) => (
                  <tr key={entry.id} className="hover:bg-slate-800/40">
                    <td className="p-3 text-xs text-slate-400">{new Date(entry.created_at * 1000).toLocaleString()}</td>
                    <td className="p-3 text-xs">{entry.actor} ({entry.channel})</td>
                    <td className="p-3 font-mono text-xs">{entry.action}</td>
                    <td className="p-3 text-xs">{entry.target}</td>
                    <td className="p-3 text-xs">L{entry.permission_level} · {entry.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Log Modal */}
        {selectedLogs && (
          <div className="fixed inset-0 bg-black/70 flex items-center justify-center p-4 z-50">
            <div className="w-full max-w-3xl rounded-2xl border border-slate-700 bg-slate-900 p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold">{selectedLogs.title}</h3>
                <button onClick={() => setSelectedLogs(null)} className="text-xs text-slate-400 hover:text-white">Close</button>
              </div>
              <pre className="max-h-96 overflow-auto rounded-lg bg-slate-950 p-3 text-xs font-mono text-slate-200">{selectedLogs.content}</pre>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

function MetricCard({ label, value, sub, icon: Icon }: { label: string; value: string; sub: string; icon: typeof Activity }) {
  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 space-y-1">
      <div className="flex items-center justify-between text-slate-400 text-xs">
        <span>{label}</span>
        <Icon className="w-4 h-4 text-sky-400" />
      </div>
      <div className="text-2xl font-semibold text-slate-100">{value}</div>
      <div className="text-xs text-slate-400">{sub}</div>
    </div>
  );
}
