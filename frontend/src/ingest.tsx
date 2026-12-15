import { useState } from "react";
import {
  ArrowRight,
  CheckCircle2,
  CloudUpload,
  Database,
  FileCheck2,
  FileText,
  LoaderCircle,
  LockKeyhole,
  Play,
  ShieldCheck,
  TerminalSquare,
  Upload,
} from "lucide-react";
import { api, message, Panel, Select, useSoc } from "./core";
type Batch = {
  received: number;
  inserted: number;
  duplicates: number;
  incidents: number;
};
const sources = {
  auto: "Detecção automática",
  siem: "SIEM / Splunk",
  endpoint: "Endpoint",
  firewall: "Firewall",
};
export function Ingest() {
  const { data, go, refresh, setHours } = useSoc();
  const [source, set] = useState("auto"),
    [file, choose] = useState<File>(),
    [drag, over] = useState(false);
  const [query, edit] = useState("search index=main earliest=-24h | head 100");
  const [result, show] = useState<Batch>(),
    [error, fail] = useState(""),
    [busy, loading] = useState("");
  function selectFile(f?: File) {
    fail("");
    show(undefined);
    choose(undefined);
    if (!f) return;
    if (!/\.(jsonl?|csv|log|syslog|txt)$/i.test(f.name))
      return fail("Escolha um arquivo JSON, CSV ou Syslog.");
    if (!f.size || f.size > 5 * 1024 * 1024)
      return fail("Escolha um arquivo com conteúdo e tamanho máximo de 5 MiB.");
    choose(f);
  }
  async function process(method: "file" | "splunk") {
    if (busy) return;
    loading(method);
    fail("");
    show(undefined);
    try {
      const body = new FormData();
      if (file) {
        body.append("file", file);
        body.append("source", source);
      }
      const batch =
        method === "file"
          ? await api<Batch>("/ingest/upload", body)
          : await api<Batch>("/splunk/pull", { query });
      show(batch);
      await refresh();
    } catch (e) {
      fail(message(e));
    } finally {
      loading("");
    }
  }
  return (
    <div className="stack">
      <div className="import-grid">
        <Panel title="Importar arquivo" icon={Upload}>
          <div className="import-body">
            <label
              className={"dropzone " + (drag ? "drag" : "")}
              onDragOver={(e) => {
                e.preventDefault();
                over(true);
              }}
              onDragLeave={() => over(false)}
              onDrop={(e) => {
                e.preventDefault();
                over(false);
                selectFile(e.dataTransfer.files[0]);
              }}
            >
              <input
                type="file"
                aria-label="Arquivo de logs"
                accept=".json,.jsonl,.csv,.log,.txt,.syslog"
                onChange={(e) => {
                  selectFile(e.target.files?.[0]);
                  e.target.value = "";
                }}
              />
              {file ? <FileCheck2 /> : <CloudUpload />}
              <strong>
                {file
                  ? file.name
                  : "Arraste um arquivo ou clique para selecionar"}
              </strong>
              <span>
                {file
                  ? Math.ceil(file.size / 1024) + " KiB · Clique para trocar"
                  : "JSON, JSONL, CSV ou Syslog · Até 5 MiB e 500 registros"}
              </span>
            </label>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <Select
                label="Fonte do arquivo"
                options={sources}
                value={source}
                onChange={set}
                icon={Database}
              />
              <button
                className="btn primary"
                disabled={!file || !!busy}
                onClick={() => process("file")}
              >
                {busy === "file" ? (
                  <LoaderCircle className="animate-spin" />
                ) : (
                  <Upload />
                )}
                Processar arquivo
              </button>
            </div>
          </div>
        </Panel>
        <Panel
          title="Splunk"
          icon={TerminalSquare}
          actions={
            <span className="counter">
              {data.splunk_configured ? "Configurado" : "Desconectado"}
            </span>
          }
        >
          <div className="import-body">
            <label className="stack gap-2">
              Consulta SPL
              <textarea
                className="field mono"
                value={query}
                onChange={(e) => edit(e.target.value)}
                disabled={data.role !== "admin"}
                spellCheck={false}
              />
            </label>
            {data.role !== "admin" ? (
              <p className="notice flex items-center gap-2">
                <LockKeyhole size={15} />
                Entre como administrador para consultar o Splunk ou enviar
                registros via HEC.
              </p>
            ) : (
              <p className="muted">
                Use index, sourcetype, host, earliest e head. Para enviar um
                registro via HEC, abra os detalhes do alerta.
              </p>
            )}
            <button
              className="btn self-start"
              disabled={
                !data.splunk_configured ||
                !!busy ||
                !query.trim() ||
                data.role !== "admin"
              }
              onClick={() => process("splunk")}
            >
              {busy === "splunk" ? (
                <LoaderCircle className="animate-spin" />
              ) : (
                <Play />
              )}
              Executar consulta
            </button>
          </div>
        </Panel>
      </div>
      {error && <p role="alert">{error}</p>}
      {busy && (
        <p className="notice flex items-center gap-2" role="status">
          <LoaderCircle size={15} className="animate-spin" />
          Processando o lote e correlacionando eventos com a IA...
        </p>
      )}
      {result && (
        <Panel
          title="Processamento concluído"
          icon={CheckCircle2}
          actions={
            <button
              className="more"
              onClick={() => {
                setHours(0);
                go("alerts");
              }}
            >
              Ver alertas
              <ArrowRight size={15} />
            </button>
          }
        >
          <div className="metrics p-5 pt-1">
            {Object.entries({
              Recebidos: result.received,
              Classificados: result.inserted,
              Duplicados: result.duplicates,
              "Incidentes afetados": result.incidents,
            }).map(([key, count]) => (
              <div className="metric" key={key}>
                <span className="muted">{key}</span>
                <strong>{count}</strong>
              </div>
            ))}
          </div>
        </Panel>
      )}
      <Panel title="Formato dos registros" icon={FileText}>
        <div className="import-body">
          <p>
            Use UTF-8 e inclua uma mensagem ou ação. Defina o horário em ISO
            8601 com fuso ou em Unix. Sem horário, a ingestão usa o momento de
            recebimento.
          </p>
          <pre>
            {JSON.stringify({
              source: "endpoint",
              host: "ws-01",
              user: "ana",
              src_ip: "192.0.2.10",
              message: "Successful login MFA approved",
              count: 1,
            })}
          </pre>
          <p className="flex items-center gap-2 muted">
            <ShieldCheck size={16} />O lote inteiro é validado antes de ser
            salvo. Registros repetidos são ignorados.
          </p>
        </div>
      </Panel>
    </div>
  );
}
