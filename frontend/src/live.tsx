import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import "./live.css";
import {
  Activity,
  Cpu,
  Download,
  LoaderCircle,
  Network,
  Power,
  Server,
  ShieldAlert,
} from "lucide-react";
import {
  api,
  clock,
  Copy,
  Empty,
  match,
  message,
  nf,
  Panel,
  Paged,
  Risk,
  useSoc,
  type Agent,
  type AgentDetail,
  type CommandView,
  type LiveEvent,
  type LiveState,
  type ProcessRow,
} from "./core";

const RECONNECT_MS = 3000;
const DETAIL_THROTTLE_MS = 5000;
const EVENT_LIMIT = 300;

// Justificativa de cada indicador, em linguagem de analista. O agente marca os
// indicadores por regras explícitas; nenhuma pontuação é escondida.
export const REASONS: Record<string, string> = {
  encoded_command:
    "Linha de comando com conteúdo codificado (-EncodedCommand, Base64 ou Invoke-Expression).",
  download_cradle: "Download e execução direta de conteúdo remoto.",
  suspicious_parent: "Programa de escritório ou navegador iniciou um shell.",
  temp_execution: "Executável em pasta temporária.",
  user_writable_path: "Executável em pasta gravável pelo usuário.",
  unexpected_network: "Processo que normalmente não acessa a internet abriu conexão externa.",
  c2_port: "Conexão em porta comumente usada por comando e controle.",
  beaconing: "Conexões periódicas com intervalo regular para o mesmo destino.",
  connection_spike: "Pico de conexões externas em curto intervalo.",
  failed_logon: "Falhas repetidas de autenticação.",
  special_privileges: "Atribuição de privilégios especiais a uma conta de usuário.",
  sudo_shell: "Shell executado com privilégios elevados via sudo.",
  service_install: "Instalação de serviço do sistema.",
  persistence_change: "Alteração em item de inicialização automática.",
  scheduled_task_change: "Criação ou alteração de tarefa agendada.",
  account_change: "Alteração em conta de usuário.",
  remote_thread: "Thread criada em outro processo, possível injeção de código.",
  mass_file_change: "Muitos arquivos alterados em pouco tempo.",
  high_entropy: "Conteúdo com entropia próxima de dados criptografados.",
  ransom_extension: "Extensão associada a ransomware.",
  remote_service: "Serviço remoto.",
  large_outbound: "Volume de saída acima do esperado.",
  suspicious_script: "Script com técnicas comuns de evasão ou carga remota.",
};

type Wire =
  | { type: "ready"; username: string }
  | { type: "hosts"; agents: Agent[] }
  | { type: "host"; agent: Agent }
  | { type: "telemetry"; events: LiveEvent[] }
  | { type: "command"; command: CommandView }
  | { type: "ping" };

const upsertAgent = (list: Agent[], agent: Agent) =>
  list.some((a) => a.id === agent.id)
    ? list.map((a) => (a.id === agent.id ? { ...a, ...agent } : a))
    : [agent, ...list];

const upsertCommand = (list: CommandView[], command: CommandView) =>
  [command, ...list.filter((c) => c.id !== command.id)].slice(0, 20);

export function useLive(onSessionEnd: () => void): LiveState {
  const [connected, setConnected] = useState(false);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [detail, setDetail] = useState<AgentDetail | null>(null);
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const sessionEnd = useRef(onSessionEnd),
    activeRef = useRef(""),
    lastFetch = useRef(0);

  const primary =
    agents.find((a) => a.online) ?? agents[0] ?? undefined;
  const activeId = primary?.id ?? "";

  useEffect(() => {
    sessionEnd.current = onSessionEnd;
  }, [onSessionEnd]);

  const fetchDetail = useCallback(async (id: string) => {
    lastFetch.current = Date.now();
    try {
      const next = await api<AgentDetail>(
        "/v1/agents/" + encodeURIComponent(id),
      );
      if (activeRef.current === id) setDetail(next);
    } catch {
      /* The next host update retries. */
    }
  }, []);

  useEffect(() => {
    activeRef.current = activeId;
    if (!activeId) {
      setDetail(null);
      return;
    }
    void fetchDetail(activeId);
  }, [activeId, fetchDetail]);

  useEffect(() => {
    let socket: WebSocket | null = null;
    let timer = 0;
    let closed = false;

    function handle(item: Wire) {
      switch (item.type) {
        case "ready":
          setConnected(true);
          break;
        case "hosts":
          setAgents(item.agents);
          break;
        case "host":
          setAgents((list) => upsertAgent(list, item.agent));
          setDetail((current) =>
            current && current.id === item.agent.id
              ? { ...current, ...item.agent }
              : current,
          );
          if (
            item.agent.id === activeRef.current &&
            Date.now() - lastFetch.current > DETAIL_THROTTLE_MS
          )
            void fetchDetail(item.agent.id);
          break;
        case "telemetry":
          setEvents((list) =>
            [...item.events.slice().reverse(), ...list].slice(0, EVENT_LIMIT),
          );
          break;
        case "command":
          setDetail((current) =>
            current && current.id === item.command.agent_id
              ? {
                  ...current,
                  commands: upsertCommand(current.commands, item.command),
                }
              : current,
          );
          break;
        case "ping":
          break;
      }
    }

    function connect() {
      const jwt = sessionStorage.getItem("jwt");
      if (!jwt || closed) return;
      const scheme = location.protocol === "https:" ? "wss:" : "ws:";
      socket = new WebSocket(`${scheme}//${location.host}/ws/telemetry`);
      socket.onopen = () => socket?.send(JSON.stringify({ token: jwt }));
      socket.onmessage = (event) => {
        try {
          handle(JSON.parse(event.data) as Wire);
        } catch {
          /* Ignore a malformed frame; the next one is independent. */
        }
      };
      socket.onclose = (event) => {
        setConnected(false);
        if (closed) return;
        // 4401 means the session ended or the token expired: sign in again.
        if (event.code === 4401) {
          sessionEnd.current();
          return;
        }
        timer = window.setTimeout(connect, RECONNECT_MS);
      };
    }

    connect();
    return () => {
      closed = true;
      clearTimeout(timer);
      socket?.close();
    };
  }, [fetchDetail]);

  const sendCommand = useCallback<LiveState["sendCommand"]>(
    async (agent, body) => {
      const view = await api<CommandView>(
        `/v1/agents/${encodeURIComponent(agent)}/commands`,
        body,
      );
      setDetail((current) =>
        current && current.id === view.agent_id
          ? { ...current, commands: upsertCommand(current.commands, view) }
          : current,
      );
      return view;
    },
    [],
  );

  return {
    connected,
    agents,
    primary,
    detail,
    events,
    refreshDetail: () => {
      if (activeRef.current) void fetchDetail(activeRef.current);
    },
    sendCommand,
  };
}

export function HostStrip({ agent }: { agent?: Agent }) {
  if (!agent)
    return (
      <span className="host-strip host-empty">
        <Server size={15} />
        Nenhum host conectado
      </span>
    );
  return (
    <div className="host-strip" aria-label="Status do host">
      <span className={"host-state " + (agent.online ? "online" : "offline")}>
        <i />
        {agent.online ? "ONLINE" : "OFFLINE"}
      </span>
      <strong>{agent.hostname}</strong>
      <span className="muted host-os">{agent.os}</span>
      <span className="mono">{agent.ip || "IP indisponível"}</span>
      <span className="mono">CPU {agent.cpu_percent.toFixed(0)}%</span>
      <span className="mono">RAM {agent.memory_percent.toFixed(0)}%</span>
      <span className="mono">{nf(agent.process_count)} processos</span>
      <span className="mono">{nf(agent.socket_count)} conexões</span>
    </div>
  );
}

function Anomaly({ tags }: { tags: string[] }) {
  return tags.length ? (
    <span className="anomaly">
      <ShieldAlert size={13} />
      Anômalo · {tags.length}
    </span>
  ) : (
    <span className="muted">Normal</span>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="detail-section">
      <h3>{title}</h3>
      {children}
    </section>
  );
}

function Chips({ values }: { values: string[] }) {
  return values.length ? (
    <div className="chips">
      {values.map((v) => (
        <span key={v} className="chip" title={REASONS[v] ?? v}>
          {v}
        </span>
      ))}
    </div>
  ) : (
    <span className="muted">Nenhum indicador.</span>
  );
}

export function Live() {
  const { live, open, query, go } = useSoc();
  const { detail, primary, events, connected, agents } = live;

  if (!agents.length)
    return (
      <Panel title="Telemetria ao vivo" icon={Server}>
        <Empty>
          Nenhum agente registrado. No host, execute{" "}
          <code>python agent/mahoraga_agent.py</code> com AGENT_TOKEN
          configurado no backend.
        </Empty>
      </Panel>
    );

  const processes = (detail?.processes ?? []).filter((p) =>
    match(query, p.name, p.pid, p.user, p.cmdline, p.exe, p.indicators.join(" ")),
  );
  const external = (detail?.sockets ?? []).filter((s) => s.external);
  const feed = events.filter((e) =>
    match(query, e.message, e.process, e.host, e.event_type, e.indicators.join(" ")),
  );
  const hostId = primary?.id ?? "";

  return (
    <div className="live-grid">
      <Panel title="Host monitorado" icon={Server} className="live-host">
        {primary ? (
          <>
            <div className="host-kv">
              <div>
                <span>Estado</span>
                <b className={primary.online ? "cyan" : "warn"}>
                  {primary.online ? "ONLINE" : "OFFLINE"}
                </b>
              </div>
              <div>
                <span>Host</span>
                <b>{primary.hostname}</b>
              </div>
              <div>
                <span>Sistema</span>
                <b>{primary.os || "—"}</b>
              </div>
              <div>
                <span>IP</span>
                <b className="mono">{primary.ip || "—"}</b>
              </div>
              <div>
                <span>Último heartbeat</span>
                <b>{clock(primary.last_seen)}</b>
              </div>
              <div>
                <span>Criticidade</span>
                <b>{primary.criticality}/5</b>
              </div>
              <div>
                <span>Resposta</span>
                <b>{primary.response_enabled ? "Habilitada" : "Desabilitada"}</b>
              </div>
              <div>
                <span>Painel</span>
                <b className={connected ? "cyan" : "warn"}>
                  {connected ? "Recebendo" : "Reconectando"}
                </b>
              </div>
            </div>
            <h3 className="sub-head">Coletores</h3>
            <ul className="collector-list">
              {Object.entries(primary.collectors).map(([name, text]) => (
                <li key={name}>
                  <span>{name}</span>
                  <em className={text === "ok" ? "cyan" : "warn"}>{text}</em>
                </li>
              ))}
            </ul>
          </>
        ) : null}
      </Panel>

      <Panel
        title="Processos em execução"
        icon={Cpu}
        className="live-processes"
        actions={
          <span className="counter">
            {detail ? nf(detail.process_count) + " no host" : "Carregando"}
          </span>
        }
      >
        {!detail ? (
          <LoaderCircle className="animate-spin" />
        ) : (
          <Paged rows={processes} limit={12}>
            {(rows: ProcessRow[]) => (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Processo</th>
                      <th>PID</th>
                      <th>PPID</th>
                      <th>Usuário</th>
                      <th>CPU</th>
                      <th>RAM</th>
                      <th>Estado</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((p) => (
                      <tr key={p.pid + "-" + p.create_time}>
                        <td>
                          <button
                            className="row-link"
                            onClick={() =>
                              open({
                                kind: "process",
                                agent: hostId,
                                pid: p.pid,
                                create: p.create_time,
                              })
                            }
                          >
                            {p.name || "desconhecido"}
                          </button>
                        </td>
                        <td className="mono">{p.pid}</td>
                        <td className="mono">{p.ppid}</td>
                        <td>{p.user || "—"}</td>
                        <td className="mono">{p.cpu_percent.toFixed(1)}%</td>
                        <td className="mono">{p.memory_mb.toFixed(0)} MB</td>
                        <td>
                          <Anomaly tags={p.indicators} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Paged>
        )}
      </Panel>

      <Panel
        title="Conexões externas"
        icon={Network}
        className="live-sockets"
        actions={
          <span className="counter">{nf(external.length)} externas</span>
        }
      >
        {!detail ? (
          <LoaderCircle className="animate-spin" />
        ) : external.length ? (
          <ul className="socket-list">
            {external.slice(0, 40).map((s) => (
              <li key={s.pid + s.remote + s.local}>
                <button
                  className="row-link"
                  onClick={() =>
                    open({ kind: "process", agent: hostId, pid: s.pid })
                  }
                >
                  <strong>{s.process || "desconhecido"}</strong>
                  <span className="mono">{s.remote}</span>
                </button>
                {s.indicators.length ? <Risk score={s.risk} /> : null}
              </li>
            ))}
          </ul>
        ) : (
          <Empty>Nenhuma conexão externa estabelecida.</Empty>
        )}
      </Panel>

      <Panel
        title="Telemetria ao vivo"
        icon={Activity}
        className="live-feed"
        actions={<span className="counter">{nf(feed.length)} eventos</span>}
      >
        {feed.length ? (
          <ol className="feed">
            {feed.map((e, i) => (
              <li
                key={e.timestamp + i}
                className={e.priority === "candidate" ? "candidate" : ""}
              >
                <time className="mono">{clock(e.timestamp)}</time>
                <span className="feed-type mono">{e.event_type}</span>
                <button
                  className="row-link feed-msg"
                  disabled={!e.pid}
                  onClick={() =>
                    e.pid &&
                    open({ kind: "process", agent: hostId, pid: e.pid })
                  }
                >
                  {e.message}
                </button>
                <Chips values={e.indicators} />
              </li>
            ))}
          </ol>
        ) : (
          <Empty>
            Aguardando eventos. Eventos rotineiros aparecem aqui sem entrar no
            histórico; candidatos são analisados pela IA.
          </Empty>
        )}
        <button className="more" onClick={() => go("alerts")}>
          Ver alertas gerados
        </button>
      </Panel>
    </div>
  );
}

export function ProcessDetail({
  agent,
  pid,
  create,
}: {
  agent: string;
  pid: number;
  create?: number;
}) {
  const { live, notify, data } = useSoc();
  const [acknowledged, acknowledge] = useState(false),
    [sending, send] = useState(false),
    [error, fail] = useState("");
  const { detail } = live;
  if (!detail || detail.id !== agent)
    return (
      <div className="detail-section">
        <LoaderCircle className="animate-spin" />
      </div>
    );
  const proc = detail.processes.find(
    (p) => p.pid === pid && (!create || Math.abs(p.create_time - create) < 0.01),
  );
  if (!proc)
    return (
      <p className="notice" role="status">
        Processo encerrado ou fora do inventário atual. O inventário é atualizado a
        cada 10 segundos.
      </p>
    );

  const byPid = new Map(detail.processes.map((p) => [p.pid, p]));
  const chain: ProcessRow[] = [];
  const seen = new Set<number>([proc.pid]);
  let cursor = byPid.get(proc.ppid);
  while (cursor && !seen.has(cursor.pid) && chain.length < 8) {
    chain.unshift(cursor);
    seen.add(cursor.pid);
    cursor = byPid.get(cursor.ppid);
  }
  const children = detail.processes.filter((p) => p.ppid === proc.pid).slice(0, 40);
  const sockets = detail.sockets.filter((s) => s.pid === proc.pid);
  const events = live.events.filter((e) => e.pid === proc.pid).slice(0, 40);
  const hash = events.find((e) => e.sha256)?.sha256 ?? "";
  const commands = detail.commands.filter((c) => c.pid === proc.pid);
  const canAct = detail.response_enabled && detail.online;

  async function terminate() {
    send(true);
    fail("");
    try {
      await live.sendCommand(agent, {
        action: "terminate_process",
        pid: proc!.pid,
        create_time: proc!.create_time,
        process: proc!.name,
        confirm: true,
      });
      acknowledge(false);
      notify("Comando de finalização enviado ao agente.");
    } catch (e) {
      fail(message(e));
    } finally {
      send(false);
    }
  }

  function exportDossier() {
    const dossier = {
      exported_at: new Date().toISOString(),
      exported_by: data.username,
      host: {
        id: detail!.id,
        hostname: detail!.hostname,
        ip: detail!.ip,
        os: detail!.os,
      },
      process: proc,
      ancestors: chain,
      children,
      sockets,
      events,
      commands,
    };
    const blob = new Blob([JSON.stringify(dossier, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `mahoraga-processo-${proc!.pid}-${Date.now()}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  return (
    <>
      <div className="flex items-center gap-3">
        <Risk score={proc.risk} numeric />
        <code>PID {proc.pid}</code>
        <span className="mono muted">{detail.hostname}</span>
      </div>
      <h1>{proc.name || "Processo sem nome"}</h1>
      <div className="risk-score">
        <span>Risco local</span>
        <div className="bar">
          <i style={{ width: proc.risk + "%" }} />
        </div>
        <b>{proc.risk}/100</b>
      </div>

      <Section title="Justificativa por regras">
        <p className="muted">
          O agente marca cada indicador por uma regra explícita. Nenhum indicador
          é inferido por modelo nesta tela.
        </p>
        {proc.indicators.length ? (
          <ul className="reasons">
            {proc.indicators.map((tag) => (
              <li key={tag}>
                <span className="chip">{tag}</span>
                <span>{REASONS[tag] ?? tag}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p>Nenhum indicador. Processo com comportamento esperado para as regras.</p>
        )}
      </Section>

      <Section title="Árvore de processos">
        <ol className="tree">
          {chain.map((p, index) => (
            <li key={p.pid} style={{ paddingLeft: index * 14 }}>
              <span className="mono">{p.pid}</span> {p.name || "desconhecido"}
            </li>
          ))}
          <li
            className="current"
            style={{ paddingLeft: chain.length * 14 }}
          >
            <span className="mono">{proc.pid}</span> {proc.name || "desconhecido"}
          </li>
          {children.map((c) => (
            <li key={c.pid} style={{ paddingLeft: (chain.length + 1) * 14 }}>
              <span className="mono">{c.pid}</span> {c.name || "desconhecido"}
            </li>
          ))}
        </ol>
        {!children.length && <p className="muted">Sem processos filhos no inventário.</p>}
      </Section>

      <Section title="Identidade">
        <dl>
          <div>
            <dt>Executável</dt>
            <dd className="mono wrap">{proc.exe || "Não disponível"}</dd>
          </div>
          <div>
            <dt>SHA-256</dt>
            <dd className="mono wrap">
              {hash ? (
                <Copy value={hash} />
              ) : (
                "Não coletado (o hash é calculado para processos candidatos)"
              )}
            </dd>
          </div>
          <div>
            <dt>Usuário</dt>
            <dd>{proc.user || "—"}</dd>
          </div>
          <div>
            <dt>PPID</dt>
            <dd className="mono">{proc.ppid}</dd>
          </div>
          <div>
            <dt>Iniciado em</dt>
            <dd>
              {proc.create_time
                ? new Date(proc.create_time * 1000).toLocaleString("pt-BR")
                : "—"}
            </dd>
          </div>
          <div>
            <dt>CPU · memória</dt>
            <dd className="mono">
              {proc.cpu_percent.toFixed(1)}% · {proc.memory_mb.toFixed(0)} MB
            </dd>
          </div>
        </dl>
      </Section>

      <Section title="Linha de comando completa">
        <pre>{proc.cmdline || "Não disponível"}</pre>
      </Section>

      <Section title={`Conexões deste processo (${sockets.length})`}>
        {sockets.length ? (
          <ul className="socket-list">
            {sockets.map((s) => (
              <li key={s.local + s.remote}>
                <span className="mono">{s.remote}</span>
                <span className="muted">{s.external ? "externa" : "local"}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted">Sem conexões estabelecidas.</p>
        )}
      </Section>

      <Section title="Eventos recentes deste processo">
        {events.length ? (
          <ol className="feed">
            {events.map((e, i) => (
              <li key={e.timestamp + i} className={e.priority === "candidate" ? "candidate" : ""}>
                <time className="mono">{clock(e.timestamp)}</time>
                <span className="feed-type mono">{e.event_type}</span>
                <span className="feed-msg">{e.message}</span>
              </li>
            ))}
          </ol>
        ) : (
          <p className="muted">Nenhum evento recebido para este PID nesta sessão.</p>
        )}
      </Section>

      <Section title="Resposta">
        {!detail.response_enabled ? (
          <p className="notice">
            Respostas desativadas neste agente. Para habilitar, defina
            MAHORAGA_ALLOW_RESPONSE=1 no ambiente do host e reinicie o agente.
          </p>
        ) : !detail.online ? (
          <p className="notice">Host offline. A resposta só é aceita com o agente conectado.</p>
        ) : (
          <div className="stack gap-3">
            <label className="flex items-start gap-2">
              <input
                type="checkbox"
                checked={acknowledged}
                onChange={(e) => acknowledge(e.target.checked)}
              />
              <span>
                Confirmo que quero finalizar <b>{proc.name}</b> (PID {proc.pid}) neste
                host. O comando fica registrado com o seu usuário.
              </span>
            </label>
            <button
              className="btn danger w-full"
              disabled={!acknowledged || sending || !canAct}
              onClick={terminate}
            >
              <Power />
              {sending ? "Enviando..." : "Finalizar processo"}
            </button>
            {error && <p role="alert">{error}</p>}
          </div>
        )}
        {commands.length > 0 && (
          <ul className="command-list">
            {commands.map((c) => (
              <li key={c.id}>
                <span className="mono">CMD-{c.id}</span>
                <span>{c.status}</span>
                <span className="muted">{c.result || "Aguardando o agente"}</span>
              </li>
            ))}
          </ul>
        )}
        <p className="muted">
          Processos protegidos do sistema não podem ser finalizados pelo agente.
        </p>
      </Section>

      <button className="btn w-full" onClick={exportDossier}>
        <Download />
        Exportar dossiê (JSON)
      </button>
    </>
  );
}
