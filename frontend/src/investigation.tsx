import { useEffect, useState, type ReactNode } from "react";
import {
  ArrowRight,
  ChevronRight,
  Cpu,
  Download,
  FilePlus2,
  Send,
  LoaderCircle,
} from "lucide-react";
import { ProcessDetail } from "./live";
import {
  api,
  request,
  Copy,
  Modal,
  confidence,
  incId,
  level,
  message,
  nameOf,
  nf,
  pct,
  Risk,
  riskColors,
  Select,
  stamp,
  statuses,
  useSoc,
  verdict,
  type Alert,
  type Detail,
  type Drawer,
  type Incident,
  type Report,
} from "./core";

export function Investigation({ drawer }: { drawer: Drawer }) {
  const { open } = useSoc();
  const title: Record<Drawer["kind"], string> = {
    alert: "Detalhes do alerta",
    incident: "Investigação de incidente",
    report: "Relatório de incidente",
    process: "Processo em execução",
  };
  const key =
    drawer.kind === "alert"
      ? "alert" + drawer.alert.id
      : drawer.kind === "process"
        ? `process-${drawer.agent}-${drawer.pid}-${drawer.create ?? 0}`
        : drawer.kind + drawer.id;
  return (
    <Modal key={key} title={title[drawer.kind]} close={() => open(null)}>
      <div className="detail">
        {drawer.kind === "alert" ? (
          <AlertDetail alert={drawer.alert} />
        ) : drawer.kind === "incident" ? (
          <Chain id={drawer.id} />
        ) : drawer.kind === "process" ? (
          <ProcessDetail
            agent={drawer.agent}
            pid={drawer.pid}
            create={drawer.create}
          />
        ) : (
          <ReportView id={drawer.id} />
        )}
      </div>
    </Modal>
  );
}
function Block({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="detail-section">
      <h3>{title}</h3>
      {children}
    </section>
  );
}
function Tags({ values }: { values: string[] }) {
  return (
    <div className="flex flex-wrap gap-2">
      {values.length
        ? values.map((v) => <Copy key={v} value={v} />)
        : "Nenhum identificado."}
    </div>
  );
}
function Meter({ risk }: { risk: number }) {
  return (
    <div className="risk-score">
      <span>Risk Score</span>
      <div className="bar">
        <i style={{ width: risk + "%", background: riskColors[level(risk)] }} />
      </div>
      <b>{risk}/100</b>
    </div>
  );
}
function AlertDetail({ alert: a }: { alert: Alert }) {
  const { event: e, analysis: m } = a;
  const { data, open } = useSoc();
  const [sending, send] = useState(false),
    [status, set] = useState("");
  async function forward() {
    if (
      !window.confirm(
        "Enviar este registro normalizado ao coletor HEC configurado?",
      )
    )
      return;
    send(true);
    try {
      await api("/splunk/hec", { alert_id: a.id });
      set("Registro enviado ao Splunk.");
    } catch (err) {
      set(message(err));
    } finally {
      send(false);
    }
  }
  return (
    <>
      <div className="flex items-center gap-3">
        <Risk score={a.risk} />
        <span className="mono muted">
          ALT-{a.id} · {stamp(e.timestamp)}
        </span>
      </div>
      <h1>{nameOf(a)}</h1>
      <Meter risk={a.risk} />
      <div className="ai-note">
        <strong>
          <Cpu size={16} />
          Mahoraga AI Engine
        </strong>
        <p>{m.narrative}</p>
        <div className="flex items-center justify-between">
          <b>{verdict(a)}</b>
          <b>{pct(confidence(a))} de confiança</b>
        </div>
      </div>
      {a.incident_id && (
        <button
          className="btn w-full"
          onClick={() => open({ kind: "incident", id: a.incident_id! })}
        >
          Investigar {incId(a.incident_id)}
          <ArrowRight />
        </button>
      )}
      <Block title="Telemetria normalizada">
        <dl>
          {Object.entries({
            Fonte: e.source.toUpperCase(),
            Host: e.host,
            Usuário: e.user,
            "IP de origem": e.src_ip,
            "IP de destino": e.dst_ip,
            Porta: e.port || "—",
            Transferência: nf(e.bytes) + " bytes",
            Ocorrências: nf(e.count),
            Geolocalização: e.geo,
            Reputação: e.reputation,
            "Criticidade do ativo": e.criticality + "/5",
            Ação: e.action,
          }).map(([k, v]) => (
            <div key={k}>
              <dt>{k}</dt>
              <dd>{v || "—"}</dd>
            </div>
          ))}
        </dl>
        <pre>{e.message}</pre>
      </Block>
      {a.technique && (
        <Block title="MITRE ATT&CK">
          <p>{a.tactic}</p>
          <p>
            <code>{a.technique}</code> · {a.technique_name}
          </p>
        </Block>
      )}
      <Block title="Indicadores para validação">
        <Tags values={m.iocs} />
      </Block>
      <Block title="Análise comportamental">
        <p>
          Severidade <b>{m.severity}</b>
          {m.anomaly > 0 && (
            <>
              {" "}
              · Índice de anomalia <b>{pct(m.anomaly)}</b>
            </>
          )}
        </p>
        <p>{m.signals.join(" · ") || "Nenhum sinal específico."}</p>
      </Block>
      <Block title="Probabilidade por classe">
        {Object.entries(m.probabilities)
          .sort((a, b) => b[1] - a[1])
          .map(([key, val]) => (
            <div key={key} className="probability">
              <span>{key}</span>
              <div className="bar">
                <i style={{ width: val * 100 + "%" }} />
              </div>
              <b>{pct(val)}</b>
            </div>
          ))}
      </Block>
      {m.features.length > 0 && (
        <Block title="Principais fatores do modelo">
          <p className="muted">
            Contribuições do modelo treinado com o corpus real. Pesos positivos
            favorecem a hipótese de ameaça.
          </p>
          {m.features.map(({ name, weight }, i) => (
            <div
              key={i}
              className="flex items-center justify-between gap-3 py-1 mono"
            >
              <span>{name}</span>
              <b className={weight > 0 ? "cyan" : "muted"}>
                {weight > 0 ? "+" : ""}
                {weight.toFixed(3)}
              </b>
            </div>
          ))}
        </Block>
      )}
      {data.role === "admin" && data.splunk_configured && (
        <>
          <button className="btn w-full" disabled={sending} onClick={forward}>
            <Send />
            Enviar ao Splunk HEC
          </button>
          <div role="status">{status}</div>
        </>
      )}
    </>
  );
}
export function Generate({ id }: { id: number }) {
  const { open, refresh } = useSoc();
  const [loading, set] = useState(false),
    [error, fail] = useState("");
  async function generate() {
    set(true);
    fail("");
    try {
      const report = await api<Report>(`/incidents/${id}/reports`, {});
      open({ kind: "report", id: report.id });
      void refresh();
    } catch (e) {
      fail(message(e));
    } finally {
      set(false);
    }
  }
  return (
    <>
      <button className="btn primary" disabled={loading} onClick={generate}>
        <FilePlus2 />
        {loading ? "Gerando..." : "Gerar relatório"}
      </button>
      {error && <p role="alert">{error}</p>}
    </>
  );
}
function useDetail<T>(url: string, version?: unknown) {
  const [item, set] = useState<T>(),
    [error, fail] = useState("");
  useEffect(() => {
    let current = true;
    api<T>(url)
      .then((r) => {
        if (current) {
          set(r);
          fail("");
        }
      })
      .catch((e) => {
        if (current) fail(message(e));
      });
    return () => {
      current = false;
    };
  }, [url, version]);
  const fallback = error ? (
    <p role="alert">{error}</p>
  ) : (
    <LoaderCircle className="animate-spin" />
  );
  return { item, fallback };
}
function Plan({ steps }: { steps: string[] }) {
  return (
    <Block title="Plano de remediação">
      <ol>
        {steps.map((s, n) => (
          <li key={n}>{s}</li>
        ))}
      </ol>
    </Block>
  );
}
function Chain({ id }: { id: number }) {
  const { open, refresh, data } = useSoc();
  const path = "/incidents/" + id;
  const { item: i, fallback } = useDetail<Incident & { alerts: Alert[] }>(
    path,
    data,
  );
  const [busy, set] = useState(false),
    [error, fail] = useState("");
  async function change(status: string) {
    set(true);
    fail("");
    try {
      await api(path, { status }, "PATCH");
      await refresh();
    } catch (e) {
      fail(message(e));
    } finally {
      set(false);
    }
  }
  if (!i) return fallback;
  return (
    <>
      <div className="flex items-center gap-3">
        <Risk score={i.risk} />
        <code>{incId(id)}</code>
        <span className="mono muted">{i.host}</span>
      </div>
      <h1>{i.title}</h1>
      <Meter risk={i.risk} />
      <div className="flex flex-wrap gap-3">
        <fieldset disabled={busy}>
          <Select
            label="Estado do incidente"
            value={i.status}
            options={statuses}
            onChange={change}
          />
        </fieldset>
        <Generate id={i.id} />
      </div>
      {error && <p role="alert">{error}</p>}
      <Block
        title={
          "Cadeia de ataque · " +
          i.alert_count +
          (i.alert_count === 1 ? " alerta" : " alertas")
        }
      >
        <div className="timeline">
          {i.alerts.map((a) => (
            <button
              key={a.id}
              onClick={() => open({ kind: "alert", alert: a })}
            >
              <small>
                {stamp(a.event.timestamp)} · {a.event.host}
              </small>
              <strong>{a.tactic || nameOf(a)}</strong>
              <p>
                <code>{a.technique}</code> {a.technique_name}
              </p>
              <span>{a.event.message}</span>
              <ChevronRight size={16} />
            </button>
          ))}
        </div>
      </Block>
      <Block title="Indicadores de comprometimento">
        <Tags values={[...new Set(i.alerts.flatMap((a) => a.analysis.iocs))]} />
      </Block>
      <Plan steps={i.recommendations} />
    </>
  );
}
function ReportView({ id }: { id: number }) {
  const path = "/reports/" + id;
  const { item: r, fallback } = useDetail<Detail>(path);
  const [error, fail] = useState("");
  const { open } = useSoc();
  async function download(format: string) {
    try {
      const res = await request(path + "?format=" + format);
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement("a");
      a.href = url;
      a.download = `mahoraga-${id}.${format}`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
    } catch (e) {
      fail(message(e));
    }
  }
  if (!r) return fallback;
  return (
    <>
      <button
        className="more"
        onClick={() => open({ kind: "incident", id: r.incident_id })}
      >
        {incId(r.incident_id)}
        <ChevronRight size={14} />
      </button>
      <h1>{r.title}</h1>
      <span className="muted">
        Relatório #{id} · {new Date(r.created_at).toLocaleString("pt-BR")}
      </span>
      <div className="flex flex-wrap gap-2">
        {["pdf", "md", "json"].map((fmt) => (
          <button key={fmt} onClick={() => download(fmt)} className="btn">
            <Download />
            {fmt === "md" ? "Markdown" : fmt.toUpperCase()}
          </button>
        ))}
      </div>
      {error && <p role="alert">{error}</p>}
      <Block title="Resumo executivo">
        <p>{r.summary}</p>
      </Block>
      <Block title="Linha do tempo dos eventos">
        <div className="timeline">
          {r.timeline.map((item, i) => (
            <div key={i}>
              <small>{stamp(item.timestamp)}</small>
              <p>{item.message}</p>
            </div>
          ))}
        </div>
      </Block>
      <Block title="Táticas e técnicas MITRE ATT&CK">
        {r.techniques.map((t) => (
          <p key={t}>{t}</p>
        ))}
      </Block>
      <Block title="Indicadores de comprometimento">
        <Tags values={r.iocs} />
      </Block>
      <Plan steps={r.recommendations} />
    </>
  );
}
