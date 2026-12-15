import {
  createContext,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  Activity,
  AlertTriangle,
  BellRing,
  Blocks,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Database,
  FileText,
  LayoutDashboard,
  Search,
  Server,
  X,
  type LucideIcon,
} from "lucide-react";

export const pages = {
  dashboard: { title: "Visão geral", icon: LayoutDashboard },
  live: { title: "Telemetria ao vivo", icon: Server },
  alerts: { title: "Alertas", icon: BellRing },
  incidents: { title: "Incidentes", icon: AlertTriangle },
  anomalies: { title: "Anomalias", icon: Activity },
  mitre: { title: "MITRE ATT&CK", icon: Blocks },
  reports: { title: "Relatórios", icon: FileText },
  ingest: { title: "Ingestão de logs", icon: Database },
};
export type Page = keyof typeof pages;
export type Telemetry = {
  timestamp: string;
  source: "siem" | "firewall" | "endpoint";
  host: string;
  user: string;
  src_ip: string;
  dst_ip: string;
  port: number;
  bytes: number;
  action: string;
  message: string;
  criticality: number;
  geo: string;
  reputation: string;
  count: number;
};
export type Analysis = {
  verdict: "TP" | "FP";
  probability: number;
  category: string;
  probabilities: Record<string, number>;
  severity: string;
  anomaly: number;
  signals: string[];
  features: { name: string; weight: number }[];
  iocs: string[];
  narrative: string;
};
export type Alert = {
  id: number;
  incident_id: number | null;
  event: Telemetry;
  analysis: Analysis;
  risk: number;
  technique: string;
  technique_name: string;
  tactic: string;
};
export type Status = "open" | "investigating" | "resolved";
export type Incident = {
  id: number;
  title: string;
  status: Status;
  risk: number;
  first_seen: string;
  last_seen: string;
  alert_count: number;
  host: string;
  recommendations: string[];
};
export type Report = {
  id: number;
  incident_id: number;
  title: string;
  created_at: string;
};
export type Detail = Report & {
  summary: string;
  timeline: { timestamp: string; message: string }[];
  techniques: string[];
  iocs: string[];
  recommendations: string[];
};
export type Overview = {
  alerts: Alert[];
  incidents: Incident[];
  reports: Report[];
  total_logs: number;
  total_fp: number;
  total_alerts: number;
  periods: Record<string, { logs: number; fp: number; alerts: number }>;
  splunk_configured: boolean;
  engine_online: boolean;
  agent_ingest: boolean;
  agents: Agent[];
  username: string;
  role: "admin" | "analyst";
};
export type Agent = {
  id: string;
  hostname: string;
  os: string;
  ip: string;
  version: string;
  online: boolean;
  first_seen: string;
  last_seen: string;
  criticality: number;
  response_enabled: boolean;
  cpu_percent: number;
  memory_percent: number;
  process_count: number;
  socket_count: number;
  collectors: Record<string, string>;
};
export type ProcessRow = {
  pid: number;
  ppid: number;
  name: string;
  user: string;
  cpu_percent: number;
  memory_mb: number;
  create_time: number;
  exe: string;
  cmdline: string;
  risk: number;
  indicators: string[];
};
export type SocketRow = {
  pid: number;
  process: string;
  status: string;
  local: string;
  remote: string;
  remote_ip: string;
  remote_port: number;
  external: boolean;
  risk: number;
  indicators: string[];
};
export type CommandView = {
  id: number;
  agent_id: string;
  action: string;
  status: "pending" | "sent" | "done" | "failed" | "expired";
  result: string;
  pid: number | null;
  process: string;
  requested_by: string;
  created_at: string;
  updated_at: string;
};
export type AgentDetail = Agent & {
  processes: ProcessRow[];
  sockets: SocketRow[];
  commands: CommandView[];
};
export type LiveEvent = {
  timestamp: string;
  priority: "candidate" | "routine";
  event_type: string;
  host: string;
  user: string;
  process: string;
  pid: number;
  parent_name: string;
  message: string;
  indicators: string[];
  sha256: string;
};
export type LiveState = {
  connected: boolean;
  agents: Agent[];
  primary?: Agent;
  detail: AgentDetail | null;
  events: LiveEvent[];
  refreshDetail: () => void;
  sendCommand: (
    agent: string,
    body: {
      action: "terminate_process";
      pid: number;
      create_time: number;
      process: string;
      confirm: true;
    },
  ) => Promise<CommandView>;
};
export type Drawer =
  | { kind: "alert"; alert: Alert }
  | { kind: "incident" | "report"; id: number }
  | { kind: "process"; agent: string; pid: number; create?: number };
type Workspace = {
  data: Overview;
  alerts: Alert[];
  incidents: Incident[];
  hours: number;
  now: number;
  setHours: (n: number) => void;
  go: (p: Page, q?: string) => void;
  open: (d: Drawer | null) => void;
  refresh: () => Promise<void>;
  notify: (s: string, error?: boolean) => void;
  query: string;
  setQuery: (s: string) => void;
  live: LiveState;
};
export const Context = createContext<Workspace | null>(null);
export const useSoc = () => useContext(Context)!;
export const statuses = {
  open: "Aberto",
  investigating: "Em investigação",
  resolved: "Resolvido",
};
export const ranges = {
  "1": "Última hora",
  "6": "Últimas 6 horas",
  "24": "Últimas 24 horas",
  "168": "Últimos 7 dias",
  "0": "Todo o período",
};
export const riskLabels = ["Crítico", "Alto", "Médio", "Baixo"];
export const riskColors = ["#ff5f72", "#ff9852", "#f4c85d", "#35d3aa"];
export const level = (risk: number) =>
  risk >= 85 ? 0 : risk >= 65 ? 1 : risk >= 40 ? 2 : 3;
export const verdict = (a: Alert) =>
  a.analysis.verdict === "TP" ? "Verdadeiro positivo" : "Falso positivo";
export const confidence = (a: Alert) =>
  a.analysis.verdict === "TP"
    ? a.analysis.probability
    : 1 - a.analysis.probability;
export const nf = (x: number) => x.toLocaleString("pt-BR");
export const pct = (x: number) =>
  x > 0 && x < 0.001
    ? "<0,1%"
    : x > 0.999 && x < 1
      ? ">99,9%"
      : x.toLocaleString("pt-BR", {
          style: "percent",
          maximumFractionDigits: 1,
        });
export const clock = (d: string | number, seconds = true) =>
  new Date(d).toLocaleTimeString("pt-BR", {
    hour: "2-digit",
    minute: "2-digit",
    ...(seconds ? { second: "2-digit" } : {}),
  });
export const day = (d: string | number) =>
  new Date(d).toLocaleDateString("pt-BR", { day: "2-digit", month: "2-digit" });
export const stamp = (d: string | number) => day(d) + " " + clock(d);
export const incId = (id: number) => "INC-" + String(id).padStart(4, "0");
export const match = (query: string, ...parts: unknown[]) =>
  !query.trim() ||
  parts.join(" ").toLowerCase().includes(query.trim().toLowerCase());
export const matchAlert = (a: Alert, q: string) =>
  match(
    q,
    a.analysis.verdict === "FP" ? "Falso positivo" : "Verdadeiro positivo",
    a.analysis.category,
    a.event.message,
    a.event.host,
    a.event.src_ip,
    a.event.dst_ip,
    a.event.user,
    a.technique,
    a.technique_name,
    a.tactic,
    a.event.source,
    a.analysis.signals.join(" "),
    a.analysis.iocs.join(" "),
    a.incident_id ? incId(a.incident_id) : "",
    riskLabels[level(a.risk)],
  );
export const nameOf = (a: Alert) =>
  a.analysis.category === "Benign" ? "Atividade legítima" : a.analysis.category;
export const groups = (alerts: Alert[]) => {
  const map = new Map<
    string,
    { name: string; tactic: string; id: string; items: Alert[] }
  >();
  for (const a of alerts) {
    if (!a.technique) continue;
    if (!map.has(a.technique))
      map.set(a.technique, {
        name: a.technique_name,
        tactic: a.tactic,
        id: a.technique,
        items: [],
      });
    map.get(a.technique)!.items.push(a);
  }
  return [...map.values()].sort((a, b) => b.items.length - a.items.length);
};

export const token = () => sessionStorage.getItem("jwt");
export async function request(path: string, options: RequestInit = {}) {
  const auth = token();
  const response = await fetch("/api" + path, {
    ...options,
    headers: {
      ...(auth ? { Authorization: "Bearer " + auth } : {}),
      ...(typeof options.body === "string"
        ? { "Content-Type": "application/json" }
        : {}),
      ...options.headers,
    },
  });
  if (response.status === 401 && auth && auth === token())
    window.dispatchEvent(new Event("unauthorized"));
  if (!response.ok) {
    const result = await response.json().catch(() => null);
    throw new Error(
      typeof result?.detail === "string"
        ? result.detail
        : "Não foi possível concluir a operação (" + response.status + ").",
    );
  }
  return response;
}
export async function api<T>(
  path: string,
  body?: unknown,
  method = body === undefined ? "GET" : "POST",
): Promise<T> {
  const res = await request(path, {
    method,
    body: body instanceof FormData ? body : JSON.stringify(body),
  });
  return res.json();
}
export const message = (e: unknown) =>
  e instanceof Error ? e.message : "Falha de conexão.";
export function Risk({
  score,
  numeric = false,
}: {
  score: number;
  numeric?: boolean;
}) {
  const i = level(score);
  return (
    <span className={"risk r" + i}>
      <i />
      {riskLabels[i]}
      {numeric ? " · " + score : ""}
    </span>
  );
}
export function Panel({
  title,
  children,
  actions,
  className = "",
  icon: Icon,
}: {
  title: ReactNode;
  children: ReactNode;
  actions?: ReactNode;
  className?: string;
  icon?: LucideIcon;
}) {
  return (
    <section className={"panel " + className}>
      <div className="panel-head">
        <h2>
          {Icon && <Icon />}
          {title}
        </h2>
        {actions}
      </div>
      {children}
    </section>
  );
}
export function Empty({
  children = "Sem registros no período selecionado.",
}: {
  children?: ReactNode;
}) {
  return <div className="empty">{children}</div>;
}
export function LinkTo({
  page,
  children = "Ver todos",
}: {
  page: Page;
  children?: ReactNode;
}) {
  const { go } = useSoc();
  return (
    <button className="more" onClick={() => go(page)}>
      {children}
      <ChevronRight size={14} />
    </button>
  );
}
export function Select({
  label,
  value,
  options,
  onChange,
  icon: Icon,
}: {
  label: string;
  value: string;
  options: Record<string, string>;
  onChange: (v: string) => void;
  icon?: LucideIcon;
}) {
  return (
    <label className="select">
      {Icon && <Icon size={16} />}
      <span>{options[value]}</span>
      <ChevronDown size={14} />
      <select
        aria-label={label}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      >
        {Object.entries(options).map(([id, name]) => (
          <option key={id} value={id}>
            {name}
          </option>
        ))}
      </select>
    </label>
  );
}
export function Filter({
  placeholder = "Filtrar resultados",
}: {
  placeholder?: string;
}) {
  const { query, setQuery } = useSoc();
  return (
    <label className="field flex items-center gap-2">
      <Search />
      <input
        type="search"
        placeholder={placeholder}
        aria-label={placeholder}
        value={query}
        onChange={(e) => setQuery(e.target.value)}
      />
    </label>
  );
}
export function Paged<T>({
  rows,
  children,
  limit = 12,
}: {
  rows: T[];
  children: (rows: T[]) => ReactNode;
  limit?: number;
}) {
  const [index, setIndex] = useState(0);
  const max = Math.ceil(rows.length / limit) - 1,
    page = Math.min(index, max);
  useEffect(() => setIndex(0), [rows.length]);
  if (!rows.length) return <Empty>Nenhum resultado para esses filtros.</Empty>;
  return (
    <>
      {children(rows.slice(page * limit, page * limit + limit))}
      <div className="pagination">
        <span>
          {page * limit + 1}–{Math.min(rows.length, (page + 1) * limit)} de{" "}
          {nf(rows.length)}
        </span>
        <button
          aria-label="Página anterior"
          disabled={!page}
          onClick={() => setIndex(page - 1)}
        >
          <ChevronLeft />
        </button>
        <button
          aria-label="Próxima página"
          disabled={page === max}
          onClick={() => setIndex(page + 1)}
        >
          <ChevronRight />
        </button>
      </div>
    </>
  );
}
export function Modal({
  close,
  children,
  title,
  center = false,
}: {
  close: () => void;
  children: ReactNode;
  title: string;
  center?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const el = ref.current!;
    el.showModal();
    return () => el.close();
  }, []);
  return (
    <dialog
      className={center ? "popup" : "drawer"}
      ref={ref}
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
      onClick={(e) => {
        if (e.target === ref.current) close();
      }}
    >
      <div className="modal-inner">
        <div className="modal-header">
          <h2>{title}</h2>
          <button className="icon" onClick={close} aria-label="Fechar">
            <X />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  );
}
export function Copy({ value }: { value: string }) {
  const [done, set] = useState(false);
  return (
    <button
      className="tag"
      title="Copiar"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          set(true);
          setTimeout(() => set(false), 1800);
        } catch {
          window.prompt("Copiar", value);
        }
      }}
    >
      {value}
      {done && <Check size={12} />}
    </button>
  );
}
