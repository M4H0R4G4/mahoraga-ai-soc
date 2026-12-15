import { useState } from "react";
import {
  Activity,
  ArrowDownWideNarrow,
  ChevronRight,
  Clock3,
  FileText,
  FilePlus2,
  Monitor,
  Network,
  ShieldEllipsis,
  Zap,
} from "lucide-react";
import {
  Filter,
  Panel,
  Paged,
  useSoc,
  groups,
  match,
  matchAlert,
  incId,
  nameOf,
  Select,
  Risk,
  level,
  riskLabels,
  riskColors,
  statuses,
  stamp,
  pct,
  confidence,
  verdict,
  Empty,
  type Alert,
  type Incident,
} from "./core";
import { Generate } from "./investigation";

const severities: Record<string, string> = {
  all: "Toda severidade",
  ...Object.fromEntries(riskLabels.map((x, i) => [i, x])),
};
function SeverityFilter({
  value,
  set,
}: {
  value: string;
  set: (v: string) => void;
}) {
  return (
    <Select
      label="Severidade"
      options={severities}
      value={value}
      onChange={set}
      icon={ShieldEllipsis}
    />
  );
}
export function Alerts() {
  const { alerts, query } = useSoc(),
    [v, ver] = useState("all"),
    [risk, set] = useState("all"),
    [src, source] = useState("all");
  const rows = alerts.filter(
    (a) =>
      (v === "all" || a.analysis.verdict === v) &&
      (risk === "all" || risk === String(level(a.risk))) &&
      (src === "all" || src === a.event.source) &&
      matchAlert(a, query),
  );
  return (
    <Panel
      title="Triagem de alertas"
      actions={<span className="counter">{rows.length} registros</span>}
    >
      <div className="filters">
        <Filter placeholder="Buscar IP, host, técnica..." />
        <Select
          label="Veredito"
          value={v}
          options={{
            all: "Todo veredito",
            TP: "Verdadeiro positivo",
            FP: "Falso positivo",
          }}
          onChange={ver}
        />
        <Select
          label="Fonte"
          value={src}
          options={{
            all: "Todas as fontes",
            siem: "SIEM",
            firewall: "Firewall",
            endpoint: "Endpoint",
          }}
          onChange={source}
        />
        <SeverityFilter value={risk} set={set} />
      </div>
      <Paged rows={rows}>{(slice) => <AlertTable rows={slice} />}</Paged>
    </Panel>
  );
}
function AlertTable({
  rows,
  mode = "alert",
}: {
  rows: Alert[];
  mode?: "alert" | "anomaly" | "mitre";
}) {
  const { open } = useSoc();
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Data e hora</th>
            <th>Classificação</th>
            <th>Host / IP</th>
            {mode === "alert" ? (
              <>
                <th>Veredito IA</th>
                <th>Confiança</th>
              </>
            ) : mode === "mitre" ? (
              <>
                <th>Técnica</th>
                <th>Tática</th>
              </>
            ) : (
              <>
                <th>Sinais</th>
                <th>Desvio</th>
              </>
            )}
            <th>Risco</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {rows.map((a) => (
            <tr key={a.id} onClick={() => open({ kind: "alert", alert: a })}>
              <td className="mono muted">{stamp(a.event.timestamp)}</td>
              <td>
                <button>{nameOf(a)}</button>
                <small>{a.event.source.toUpperCase()}</small>
              </td>
              <td className="mono">
                {a.event.host || "—"}
                <small>{a.event.src_ip || "—"}</small>
              </td>
              {mode === "alert" ? (
                <>
                  <td>{verdict(a)}</td>
                  <td className="mono">{pct(confidence(a))}</td>
                </>
              ) : mode === "mitre" ? (
                <>
                  <td>
                    <code>{a.technique}</code>
                  </td>
                  <td>{a.tactic}</td>
                </>
              ) : (
                <>
                  <td>
                    <div className="signals">
                      {a.analysis.signals.join(" · ") ||
                        "Desvio do padrão histórico"}
                    </div>
                  </td>
                  <td className="mono cyan">{pct(a.analysis.anomaly)}</td>
                </>
              )}
              <td>
                <Risk score={a.risk} numeric />
              </td>
              <td>
                <ChevronRight size={15} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
export function Incidents() {
  const { incidents, query, open } = useSoc();
  const [status, setStatus] = useState("all"),
    [risk, set] = useState("all"),
    [order, sort] = useState("risk");
  const rows = incidents
    .filter(
      (i) =>
        (status === "all" || status === i.status) &&
        (risk === "all" || risk === String(level(i.risk))) &&
        match(query, i.title, i.host, incId(i.id), riskLabels[level(i.risk)]),
    )
    .sort(
      (a, b) =>
        (order === "risk" ? b.risk - a.risk : 0) ||
        Date.parse(b.last_seen) - Date.parse(a.last_seen),
    );
  return (
    <Panel
      title="Fila de incidentes"
      actions={<span className="counter">{rows.length} incidentes</span>}
    >
      <div className="filters">
        <Filter placeholder="Buscar incidente ou host..." />
        <Select
          label="Estado"
          options={{ all: "Todos os estados", ...statuses }}
          value={status}
          onChange={setStatus}
        />
        <SeverityFilter value={risk} set={set} />
        <Select
          label="Ordenação"
          icon={ArrowDownWideNarrow}
          options={{ risk: "Maior risco", time: "Mais recentes" }}
          value={order}
          onChange={sort}
        />
      </div>
      <Paged rows={rows}>
        {(slice) => (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Risco</th>
                  <th>Incidente</th>
                  <th>Ativo</th>
                  <th>Alertas</th>
                  <th>Estado</th>
                  <th>Último evento</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {slice.map((i) => (
                  <tr
                    key={i.id}
                    onClick={() => open({ kind: "incident", id: i.id })}
                  >
                    <td>
                      <b
                        className="score"
                        style={{ color: riskColors[level(i.risk)] }}
                      >
                        {i.risk}
                      </b>
                      <small>{riskLabels[level(i.risk)]}</small>
                    </td>
                    <td>
                      <button>{i.title}</button>
                      <small className="mono">{incId(i.id)}</small>
                    </td>
                    <td className="mono">{i.host}</td>
                    <td>{i.alert_count}</td>
                    <td>
                      <span className={"status " + i.status}>
                        <i />
                        {statuses[i.status]}
                      </span>
                    </td>
                    <td className="mono muted">{stamp(i.last_seen)}</td>
                    <td>
                      <ChevronRight size={15} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Paged>
    </Panel>
  );
}

export function Anomalies() {
  const { alerts, query } = useSoc(),
    [signal, filter] = useState("");
  const list = alerts.filter(
    (a) => a.analysis.anomaly >= 0.65 || a.analysis.signals.length,
  );
  const definitions = [
    { key: "Pico de eventos", label: "Picos de eventos", icon: Activity },
    { key: "Acesso fora de horário", label: "Fora de horário", icon: Clock3 },
    { key: "Comunicação atípica", label: "Conexões atípicas", icon: Network },
    { key: "Usuário em novo host", label: "Novos acessos", icon: Monitor },
  ];
  const rows = list
    .filter(
      (a) =>
        (!signal || a.analysis.signals.includes(signal)) &&
        matchAlert(a, query),
    )
    .sort((a, b) => b.analysis.anomaly - a.analysis.anomaly);
  return (
    <div className="stack">
      <div className="metrics">
        {definitions.map(({ key, label, icon: Icon }) => (
          <button
            className={"metric panel " + (signal === key ? "chosen" : "")}
            key={key}
            aria-pressed={signal === key}
            onClick={() => filter(signal === key ? "" : key)}
          >
            <span className="metric-name">
              <Icon className="cyan" size={17} />
              {label}
            </span>
            <strong>
              {list.filter((a) => a.analysis.signals.includes(key)).length}
            </strong>
          </button>
        ))}
      </div>
      <Panel
        title="Desvios comportamentais"
        icon={Zap}
        actions={<span className="counter">{rows.length} alertas</span>}
      >
        <p className="caption">
          Eventos com índice de anomalia a partir de 65% ou com um sinal
          comportamental. O índice mede o desvio em relação ao padrão de
          referência.
        </p>
        <div className="filters">
          <Filter placeholder="Buscar usuário, host ou sinal..." />
          {signal && (
            <button className="btn" onClick={() => filter("")}>
              Remover filtro
            </button>
          )}
        </div>
        <Paged rows={rows}>
          {(slice) => <AlertTable rows={slice} mode="anomaly" />}
        </Paged>
      </Panel>
    </div>
  );
}
export function Mitre() {
  const { alerts, query, setQuery } = useSoc(),
    [selected, set] = useState("");
  const techniques = groups(alerts);
  const visible = techniques.filter((t) =>
    match(query, t.id, t.name, t.tactic),
  );
  const tactics = [...new Set(visible.map((t) => t.tactic))];
  const rows = alerts.filter(
    (a) =>
      visible.some((t) => t.id === a.technique) &&
      (!selected || a.technique === selected),
  );
  return (
    <div className="stack">
      <Panel
        title="Matriz de técnicas detectadas"
        actions={<span className="counter">{visible.length} técnicas</span>}
      >
        <p className="caption">
          Selecione uma técnica para investigar os alertas associados à tática.
          Os mapeamentos são hipóteses de triagem.
        </p>
        {visible.length ? (
          <div className="matrix">
            {tactics.map((tactic) => (
              <div className="tactic" key={tactic}>
                <h3>{tactic}</h3>
                {visible
                  .filter((t) => t.tactic === tactic)
                  .map((t) => (
                    <button
                      key={t.id}
                      aria-pressed={selected === t.id}
                      onClick={() => set(t.id === selected ? "" : t.id)}
                      style={{
                        backgroundColor: `rgba(25,193,221,${0.04 + (0.12 * t.items.length) / techniques[0].items.length})`,
                      }}
                    >
                      <code>{t.id}</code>
                      <strong>{t.name}</strong>
                      <span>
                        {t.items.length}{" "}
                        {t.items.length === 1 ? "alerta" : "alertas"}
                      </span>
                    </button>
                  ))}
              </div>
            ))}
          </div>
        ) : (
          <Empty />
        )}
      </Panel>
      <Panel
        title="Evidências correlacionadas"
        actions={
          (query || selected) && (
            <button
              className="more"
              onClick={() => {
                setQuery("");
                set("");
              }}
            >
              Mostrar todas
            </button>
          )
        }
      >
        <Paged rows={rows}>
          {(slice) => <AlertTable rows={slice} mode="mitre" />}
        </Paged>
      </Panel>
    </div>
  );
}

export function Reports() {
  const { data, open, query } = useSoc();
  const options: Incident[] = data.incidents;
  const [id, select] = useState("");
  const current = options.find((i) => String(i.id) === id) ?? options[0];
  return (
    <div className="stack">
      <Panel title="Gerar relatório de incidente" icon={FilePlus2}>
        {current ? (
          <div className="filters">
            <select
              className="field grow min-w-0"
              aria-label="Incidente para relatório"
              value={current.id}
              onChange={(e) => select(e.target.value)}
            >
              {options.map((i) => (
                <option key={i.id} value={i.id}>
                  {incId(i.id)} · {i.title} · {i.host}
                </option>
              ))}
            </select>
            <Generate id={current.id} />
          </div>
        ) : (
          <Empty>
            O primeiro relatório poderá ser gerado quando houver um incidente.
          </Empty>
        )}
      </Panel>
      <Panel
        title="Relatórios gerados"
        actions={<Filter placeholder="Buscar relatório..." />}
      >
        {data.reports.length ? (
          <Paged
            rows={data.reports.filter((r) =>
              match(query, r.title, incId(r.incident_id)),
            )}
          >
            {(slice) => (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Relatório</th>
                      <th>Incidente</th>
                      <th>Gerado em</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {slice.map((r) => (
                      <tr
                        key={r.id}
                        onClick={() => open({ kind: "report", id: r.id })}
                      >
                        <td>
                          <button className="flex items-center gap-3">
                            <FileText size={16} />
                            {r.title}
                          </button>
                        </td>
                        <td className="mono">{incId(r.incident_id)}</td>
                        <td className="mono">{stamp(r.created_at)}</td>
                        <td>
                          <ChevronRight size={15} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Paged>
        ) : (
          <Empty>
            Nenhum relatório gerado. Escolha um incidente para criar o primeiro.
          </Empty>
        )}
      </Panel>
    </div>
  );
}
