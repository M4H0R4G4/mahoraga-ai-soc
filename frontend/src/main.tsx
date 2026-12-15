import { createRoot } from "react-dom/client";
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
} from "react";
import {
  Bell,
  CalendarDays,
  ChevronDown,
  Clock3,
  Cpu,
  LogOut,
  Menu,
  PanelLeft,
  RefreshCw,
  Search,
  Upload,
  X,
  LoaderCircle,
  CheckCircle2,
  CircleAlert,
  Radio,
  Server,
  LockKeyhole,
} from "lucide-react";
import {
  api,
  clock,
  Context,
  incId,
  match,
  matchAlert,
  message,
  Modal,
  nameOf,
  pages,
  ranges,
  request,
  Risk,
  Select,
  token,
  type Drawer,
  type Alert,
  type Overview,
  type Page,
} from "./core";
import { Dashboard } from "./dashboard";
import { Alerts, Anomalies, Incidents, Mitre, Reports } from "./lists";
import { Investigation } from "./investigation";
import { Ingest } from "./ingest";
import { HostStrip, Live, useLive } from "./live";
import "./styles.css";

type Auth = { access_token: string };
function Brand() {
  return (
    <div className="brand">
      <img src="/mark.svg" width="36" height="36" alt="" />
      <div>
        Mahoraga <small>AI SOC</small>
      </div>
    </div>
  );
}
function Login({ enter }: { enter: (s: string) => void }) {
  const [loading, setLoading] = useState(false),
    [error, setError] = useState("");
  async function login(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      enter(
        (
          await api<Auth>(
            "/auth/login",
            Object.fromEntries(new FormData(e.currentTarget)),
          )
        ).access_token,
      );
    } catch (err) {
      setError(message(err));
    } finally {
      setLoading(false);
    }
  }
  return (
    <main className="login">
      <form className="panel stack" onSubmit={login}>
        <Brand />
        <h1>Acesso ao SOC</h1>
        <label>
          Usuário
          <input
            className="field"
            name="username"
            autoComplete="username"
            placeholder="Usuário"
            required
          />
        </label>
        <label>
          Senha
          <input
            className="field"
            name="password"
            type="password"
            autoComplete="current-password"
            required
          />
        </label>
        {error && <p role="alert">{error}</p>}
        <button className="btn primary" disabled={loading}>
          <LockKeyhole />
          Entrar
        </button>
      </form>
    </main>
  );
}
function Clock() {
  const [time, set] = useState(Date.now());
  useEffect(() => {
    const id = setInterval(() => set(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);
  return (
    <span className="clock">
      <Clock3 />
      {clock(time)}
    </span>
  );
}
const getPage = (): Page => {
  const hash = location.hash.slice(1);
  return Object.hasOwn(pages, hash) ? (hash as Page) : "dashboard";
};
const nav: [string, Page[]][] = [
  ["Monitoramento", ["dashboard", "live", "alerts", "incidents", "anomalies"]],
  ["Inteligência", ["mitre", "reports"]],
  ["Dados", ["ingest"]],
];
const screens = {
  dashboard: Dashboard,
  live: Live,
  alerts: Alerts,
  incidents: Incidents,
  anomalies: Anomalies,
  mitre: Mitre,
  reports: Reports,
  ingest: Ingest,
};
function Workspace({ logout }: { logout: () => void }) {
  const [data, setData] = useState<Overview>(),
    [page, setPage] = useState<Page>(getPage),
    [hours, setHours] = useState(24),
    [now, setNow] = useState(Date.now());
  const [query, setQuery] = useState(""),
    [online, setOnline] = useState(false),
    [drawer, open] = useState<Drawer | null>(null);
  const [popup, setPopup] = useState<"search" | "bell" | "account" | null>(
      null,
    ),
    [search, setSearch] = useState(""),
    [compact, collapse] = useState(false),
    [mobile, setMobile] = useState(false);
  const [toast, setToast] = useState<{ text: string; error: boolean }>(),
    [busy, setBusy] = useState(false),
    [failure, setFailure] = useState("");
  const seq = useRef(0),
    timer = useRef<number>(0),
    depth = useRef(1);
  const live = useLive(logout);
  const notify = useCallback((text: string, error = false) => {
    setToast({ text, error });
    clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setToast(undefined), 4000);
  }, []);
  const refresh = useCallback(async () => {
    const key = ++seq.current;
    setBusy(true);
    try {
      const result = await api<Overview>("/overview");
      if (key !== seq.current) return;
      for (
        let page = 1;
        page < depth.current && result.alerts.length < result.total_alerts;
        page++
      ) {
        const batch = await api<{ alerts: Alert[] }>(
          "/alerts?before_id=" + result.alerts.at(-1)!.id,
        );
        if (key !== seq.current) return;
        if (!batch.alerts.length) break;
        result.alerts.push(...batch.alerts);
      }
      setData(result);
      setNow(Date.now());
      setFailure("");
    } catch (e) {
      if (key === seq.current) setFailure(message(e));
    } finally {
      if (key === seq.current) setBusy(false);
    }
  }, []);
  useEffect(() => {
    const abort = new AbortController();
    let reconnect = 0;
    async function stream() {
      try {
        const res = await request("/stream", { signal: abort.signal });
        const reader = res
          .body!.pipeThrough(new TextDecoderStream())
          .getReader();
        let buffer = "";
        while (!abort.signal.aborted) {
          const part = await reader.read();
          if (part.done) break;
          buffer += part.value.replaceAll("\r", "");
          const frames = buffer.split("\n\n");
          buffer = frames.pop()!;
          for (const frame of frames) {
            if (frame.includes("event: ready")) {
              setOnline(true);
              void refresh();
            }
            if (frame.includes("event: update")) void refresh();
          }
        }
      } catch {
        /* No connection. The next attempt also reloads the snapshot. */
      }
      if (!abort.signal.aborted) {
        setOnline(false);
        reconnect = window.setTimeout(stream, 3500);
      }
    }
    void stream();
    const initial = window.setTimeout(() => {
      if (!seq.current) void refresh();
    }, 1600);
    const tick = setInterval(() => setNow(Date.now()), 30000);
    const health = setInterval(() => {
      if (!document.hidden) void refresh();
    }, 90000);
    return () => {
      abort.abort();
      clearTimeout(initial);
      clearTimeout(reconnect);
      clearInterval(tick);
      clearInterval(health);
      clearTimeout(timer.current);
    };
  }, [refresh]);
  async function older() {
    if (!data || busy) return;
    const key = ++seq.current;
    setBusy(true);
    try {
      const batch = await api<{ alerts: Alert[] }>(
        "/alerts?before_id=" + data.alerts.at(-1)!.id,
      );
      if (key === seq.current) {
        depth.current++;
        setData({ ...data, alerts: data.alerts.concat(batch.alerts) });
      }
    } catch (e) {
      notify(message(e), true);
    } finally {
      if (key === seq.current) setBusy(false);
    }
  }
  function reset() {
    setPopup(null);
    open(null);
    setMobile(false);
    setSearch("");
  }
  function go(p: Page, q = "") {
    if (getPage() !== p) history.pushState({}, "", "#" + p);
    setPage(p);
    setQuery(q);
    reset();
    window.scrollTo(0, 0);
  }
  useEffect(() => {
    function key(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        open(null);
        setPopup("search");
      }
      if (e.key === "Escape") setMobile(false);
    }
    function onHistory() {
      setPage(getPage());
      setQuery("");
      reset();
    }
    window.addEventListener("keydown", key);
    window.addEventListener("hashchange", onHistory);
    return () => {
      window.removeEventListener("keydown", key);
      window.removeEventListener("hashchange", onHistory);
    };
  }, []);
  if (!data)
    return (
      <main className="login">
        {failure ? (
          <div className="stack">
            <p role="alert">{failure}</p>
            <button className="btn" onClick={refresh}>
              Tentar novamente
            </button>
            <button className="btn" onClick={logout}>
              Sair
            </button>
          </div>
        ) : (
          <LoaderCircle className="animate-spin" />
        )}
      </main>
    );
  const within = (d: string) =>
    hours === 0 ||
    (Date.parse(d) >= now - hours * 36e5 && Date.parse(d) <= now + 60000);
  const alerts = data.alerts.filter((a) => within(a.event.timestamp));
  const incidents = data.incidents.filter((i) => within(i.last_seen));
  const active = data.incidents.filter((i) => i.status !== "resolved");
  const urgent = active.filter((i) => i.risk >= 85);
  const Screen = screens[page];
  const role = data.role === "admin" ? "Administrador" : "Analista SOC";
  function account() {
    reset();
    setPopup("account");
  }
  return (
    <Context.Provider
      value={{
        data,
        alerts,
        incidents,
        hours,
        now,
        setHours,
        go,
        open,
        refresh,
        notify,
        query,
        setQuery,
        live,
      }}
    >
      <div
        className={
          "shell" + (compact ? " compact" : "") + (mobile ? " mobile" : "")
        }
      >
        {mobile && <div className="overlay" onClick={() => setMobile(false)} />}
        <aside>
          <button
            className="brand-wrap"
            title="Mahoraga AI SOC"
            onClick={() => go("dashboard")}
          >
            <Brand />
          </button>
          <nav>
            {nav.map(([section, items]) => (
              <div className="nav-group" key={section}>
                <h3>{section}</h3>
                {items.map((p) => {
                  const { title, icon: Icon } = pages[p];
                  return (
                    <button
                      key={p}
                      title={title}
                      aria-current={page === p ? "page" : undefined}
                      onClick={() => go(p)}
                    >
                      <Icon />
                      <span>{title}</span>
                      {p === "incidents" && !!active.length && (
                        <b>{active.length}</b>
                      )}
                    </button>
                  );
                })}
              </div>
            ))}
          </nav>
          <div className="side-foot">
            <div
              className="engine"
              title={data.engine_online ? "IA operacional" : "IA indisponível"}
            >
              <Cpu />
              <div>
                <strong>AI Engine</strong>
                <span className={data.engine_online ? "ok" : "warn"}>
                  <i />
                  {data.engine_online ? "Operacional" : "Indisponível"}
                </span>
              </div>
            </div>
            <button className="profile" title="Minha conta" onClick={account}>
              <span className="avatar">
                {data.role === "admin" ? "AD" : "AS"}
              </span>
              <span>
                {role}
                <small>{data.username}</small>
              </span>
              <ChevronDown size={15} />
            </button>
          </div>
        </aside>
        <div className="content">
          <header>
            <button
              className="icon desktop"
              title="Alternar menu"
              onClick={() => collapse(!compact)}
            >
              <PanelLeft />
            </button>
            <button
              className="icon hamburger"
              title="Abrir menu"
              onClick={() => setMobile(true)}
            >
              <Menu />
            </button>
            <div className="mobile-brand">
              <Brand />
            </div>
            <span className="vline" />
            <button
              aria-label="Busca global"
              className="search"
              onClick={() => {
                setSearch("");
                setPopup("search");
              }}
            >
              <Search />
              <span>Buscar alertas, IPs, hosts...</span>
              <kbd>Ctrl K</kbd>
            </button>
            <HostStrip agent={live.primary} />
            <div className="grow" />
            <span className={online && !failure ? "live" : "live warn"}>
              <i />
              {online && !failure ? "Ao vivo" : "Reconectando"}
            </span>
            <span className="vline" />
            <Clock />
            <button
              className="icon bell"
              title="Notificações"
              onClick={() => setPopup("bell")}
            >
              <Bell />
              {!!urgent.length && <i />}
            </button>
          </header>
          <main className="workspace">
            <div className="heading">
              <h1>{pages[page].title}</h1>
              <div className="actions">
                {page !== "reports" && page !== "ingest" && (
                  <Select
                    icon={CalendarDays}
                    label="Período"
                    options={ranges}
                    value={String(hours)}
                    onChange={(s) => setHours(Number(s))}
                  />
                )}
                <button
                  className="btn square"
                  title="Atualizar dados"
                  onClick={refresh}
                  disabled={busy}
                >
                  <RefreshCw className={busy ? "animate-spin" : ""} />
                </button>
                {page !== "ingest" && (
                  <button
                    aria-label="Importar logs"
                    className="btn primary upload-btn"
                    onClick={() => go("ingest")}
                  >
                    <Upload />
                    <span>Importar logs</span>
                  </button>
                )}
              </div>
            </div>
            {failure && <p role="alert">Dados desatualizados. {failure}</p>}
            {data.total_alerts > data.alerts.length &&
              !["ingest", "reports", "incidents"].includes(page) && (
                <div className="notice flex items-center flex-wrap justify-between gap-2">
                  <p>
                    Gráficos e buscas usam{" "}
                    {data.alerts.length.toLocaleString("pt-BR")} de{" "}
                    {data.total_alerts.toLocaleString("pt-BR")} alertas. Os
                    indicadores incluem todo o período.
                  </p>
                  <button className="btn" disabled={busy} onClick={older}>
                    Carregar anteriores
                  </button>
                </div>
              )}
            <Screen key={page} />
          </main>
        </div>
        {drawer && <Investigation drawer={drawer} />}
        {popup && (
          <Modal
            title={
              popup === "bell"
                ? "Incidentes críticos ativos"
                : popup === "account"
                  ? "Minha conta"
                  : "Busca global"
            }
            close={() => reset()}
            center
          >
            {popup === "search" && (
              <label className="field mx-5 my-4 flex items-center gap-3">
                <Search />
                <input
                  type="search"
                  autoFocus
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Buscar em alertas e incidentes"
                />
              </label>
            )}
            {popup === "account" ? (
              <div className="stack p-5">
                <p className="flex items-center gap-3">
                  <Server size={17} />
                  {data.username} · {role}
                </p>
                <button className="btn" onClick={logout}>
                  <LogOut />
                  Sair da conta
                </button>
              </div>
            ) : (
              <div className="results">
                {(popup === "bell"
                  ? urgent
                  : data.incidents
                      .filter((i) =>
                        match(search, i.title, incId(i.id), i.host),
                      )
                      .slice(0, 5)
                ).map((i) => (
                  <button
                    key={i.id}
                    onClick={() => {
                      reset();
                      open({ kind: "incident", id: i.id });
                    }}
                  >
                    <Risk score={i.risk} />
                    <span>
                      {i.title}
                      <small>
                        {incId(i.id)} · {i.host}
                      </small>
                    </span>
                  </button>
                ))}
                {popup === "search" &&
                  data.alerts
                    .filter((a) => matchAlert(a, search))
                    .slice(0, 8)
                    .map((a) => (
                      <button
                        key={a.id}
                        onClick={() => {
                          reset();
                          open({ kind: "alert", alert: a });
                        }}
                      >
                        <Radio size={16} />
                        <span>
                          {nameOf(a)}
                          <small>
                            {a.event.host} · {a.event.src_ip} ·{" "}
                            {clock(a.event.timestamp)}
                          </small>
                        </span>
                      </button>
                    ))}
                <p className="empty-results">Nenhum resultado.</p>
              </div>
            )}
          </Modal>
        )}
        {toast && (
          <div
            className={"toast" + (toast.error ? " error" : "")}
            role="status"
          >
            {toast.error ? <CircleAlert /> : <CheckCircle2 />}
            {toast.text}
            <button onClick={() => setToast(undefined)}>
              <X size={14} />
            </button>
          </div>
        )}
      </div>
    </Context.Provider>
  );
}
function App() {
  const [session, set] = useState(token());
  function enter(s: string) {
    sessionStorage.setItem("jwt", s);
    sessionStorage.removeItem("signedOut");
    set(s);
  }
  function logout() {
    sessionStorage.removeItem("jwt");
    sessionStorage.setItem("signedOut", "1");
    set(null);
  }
  useEffect(() => {
    window.addEventListener("unauthorized", logout);
    return () => window.removeEventListener("unauthorized", logout);
  }, []);
  return session ? (
    <Workspace logout={logout} />
  ) : (
    <Login enter={enter} />
  );
}
createRoot(document.getElementById("root")!).render(<App />);
