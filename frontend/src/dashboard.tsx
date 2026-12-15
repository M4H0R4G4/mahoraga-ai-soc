import { useState } from "react";
import {
  ArrowUpRight,
  BellRing,
  ChevronRight,
  Database,
  ShieldCheck,
  ShieldAlert,
  type LucideIcon,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  clock,
  day,
  Empty,
  groups,
  level,
  LinkTo,
  nameOf,
  nf,
  Panel,
  pct,
  Risk,
  riskColors,
  riskLabels,
  useSoc,
  type Alert,
  type Page,
} from "./core";

const cyan = "#25d3ec",
  blue = "#7288ff",
  green = "#34daa0",
  red = "#ff6278";
type Bin = {
  at: number;
  logs: number;
  fp: number;
  threats: number;
  critical: number;
  alerts: number;
};
function bins(events: Alert[], start: number, end: number, n: number) {
  const width = (end - start) / n;
  const rows: Bin[] = Array.from({ length: n }, (_, i) => ({
    at: start + width * i,
    logs: 0,
    fp: 0,
    threats: 0,
    critical: 0,
    alerts: 0,
  }));
  for (const a of events) {
    const index = Math.max(
      0,
      Math.min(
        n - 1,
        Math.floor((Date.parse(a.event.timestamp) - start) / width),
      ),
    );
    const bucket = rows[index];
    bucket.logs += a.event.count;
    bucket.alerts++;
    if (a.analysis.verdict === "FP") bucket.fp += a.event.count;
    else bucket.threats++;
    if (a.risk >= 85) bucket.critical++;
  }
  return rows;
}
function Metric({
  name,
  value,
  info,
  color,
  icon: Icon,
  series,
  to,
  filter,
}: {
  name: string;
  value: string;
  info: string;
  color: string;
  icon: LucideIcon;
  series: number[];
  to: Page;
  filter?: string;
}) {
  const { go } = useSoc();
  const id = "line-" + color.slice(1);
  return (
    <button
      className="metric panel"
      onClick={() => go(to, filter)}
      title={info}
    >
      <span className="metric-name">
        <span
          className="metric-ico"
          style={{ color, background: color + "16" }}
        >
          <Icon size={17} />
        </span>
        {name}
      </span>
      <span className="flex items-end justify-between gap-2">
        <strong className={value.length > 7 ? "compact-number" : ""}>
          {value}
        </strong>
        <span className="spark" aria-hidden="true">
          <ResponsiveContainer width="100%" height="100%" minWidth={0}>
            <AreaChart
              data={series.map((v) => ({ v }))}
              margin={{ top: 4, left: 1, right: 1, bottom: 0 }}
            >
              <defs>
                <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={color} stopOpacity={0.28} />
                  <stop offset="100%" stopColor={color} stopOpacity={0} />
                </linearGradient>
              </defs>
              <Area
                dataKey="v"
                type="monotone"
                stroke={color}
                strokeWidth={1.7}
                fill={`url(#${id})`}
                dot={false}
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        </span>
      </span>
    </button>
  );
}
function Volume({ rows, hours }: { rows: Bin[]; hours: number }) {
  const [hidden, set] = useState<string[]>([]);
  const keys = [
    ["alerts", "Alertas", cyan],
    ["threats", "Ameaças", blue],
  ];
  const format = (n: number) =>
    hours && hours <= 24 ? clock(n, false) : day(n);
  return (
    <Panel
      className="volume"
      title="Volume de alertas"
      actions={
        <div className="legend">
          {keys.map(([key, label, color]) => (
            <button
              key={key}
              aria-pressed={!hidden.includes(key)}
              onClick={() => set((h) => (h.includes(key) ? [] : [key]))}
            >
              <i style={{ background: color }} />
              {label}
            </button>
          ))}
        </div>
      }
    >
      <div className="graph">
        <ResponsiveContainer width="100%" height="100%" minWidth={0}>
          <AreaChart
            data={rows}
            margin={{ top: 8, left: -18, right: 24, bottom: 0 }}
          >
            <defs>
              {keys.map(([id, , color]) => (
                <linearGradient key={id} id={id} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={color} stopOpacity={0.36} />
                  <stop offset="100%" stopColor={color} stopOpacity={0.01} />
                </linearGradient>
              ))}
            </defs>
            <CartesianGrid
              vertical={false}
              stroke="#252d38"
              strokeDasharray="3 5"
            />
            <XAxis
              dataKey="at"
              minTickGap={32}
              tickFormatter={format}
              tickLine={false}
              axisLine={false}
              tickMargin={12}
              interval="preserveStartEnd"
              tick={{ fill: "#8290a6", fontSize: 11 }}
            />
            <YAxis
              allowDecimals={false}
              tickCount={5}
              axisLine={false}
              tickLine={false}
              tickMargin={10}
              tick={{ fill: "#8290a6", fontSize: 11 }}
            />
            <Tooltip
              cursor={{ stroke: "#697586", strokeDasharray: "4 4" }}
              content={({ active, payload }) =>
                active && payload?.length ? (
                  <div className="graph-tip">
                    <span>
                      {day(payload[0].payload.at)} às{" "}
                      {clock(payload[0].payload.at, false)}
                    </span>
                    {payload.map((x) => (
                      <div key={String(x.dataKey)} style={{ color: x.color }}>
                        {x.name} <b>{x.value}</b>
                      </div>
                    ))}
                  </div>
                ) : null
              }
            />
            {keys.map(([key, name, color]) => (
              <Area
                key={key}
                type="monotone"
                dataKey={key}
                name={name}
                stroke={color}
                strokeWidth={2.2}
                fill={`url(#${key})`}
                hide={hidden.includes(key)}
                isAnimationActive={false}
                dot={false}
                activeDot={{ r: 4, stroke: "#0d1117", strokeWidth: 2 }}
              />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </Panel>
  );
}
function Severity() {
  const { incidents, go } = useSoc();
  const slices = riskLabels.map((name, i) => ({
    name,
    count: incidents.filter((a) => level(a.risk) === i).length,
    color: riskColors[i],
  }));
  const [hover, setHover] = useState<number | null>(null);
  const focus = hover === null ? null : slices[hover];
  return (
    <Panel title="Incidentes por severidade" className="severity">
      <div className="distribution">
        <div className="donut">
          <ResponsiveContainer width="100%" height="100%" minWidth={0}>
            <PieChart>
              <Pie
                data={
                  incidents.length ? slices : [{ count: 1, color: "#243040" }]
                }
                dataKey="count"
                innerRadius="75%"
                outerRadius="98%"
                startAngle={90}
                endAngle={-270}
                paddingAngle={2}
                cornerRadius={2}
                stroke="none"
                isAnimationActive={false}
                onMouseEnter={(_, i) => incidents.length && setHover(i)}
                onMouseLeave={() => setHover(null)}
                onClick={(_, i) => go("incidents", slices[i].name)}
              >
                {incidents.length ? (
                  slices.map((s, i) => (
                    <Cell
                      key={s.name}
                      fill={s.color}
                      opacity={hover === null || hover === i ? 1 : 0.32}
                    />
                  ))
                ) : (
                  <Cell fill="#273041" />
                )}
              </Pie>
            </PieChart>
          </ResponsiveContainer>
          <div className="donut-text">
            <b>{focus?.count ?? incidents.length}</b>
            {focus?.name ?? "Total"}
          </div>
        </div>
        <div className="severity-list">
          {slices.map((s, i) => (
            <button
              key={s.name}
              onMouseEnter={() => setHover(i)}
              onMouseLeave={() => setHover(null)}
              onClick={() => go("incidents", s.name)}
            >
              <i style={{ background: s.color }} />
              {s.name}
              <b>{s.count}</b>
            </button>
          ))}
        </div>
      </div>
    </Panel>
  );
}
export function Techniques() {
  const { alerts, go } = useSoc();
  const techniques = groups(alerts).slice(0, 5);
  return (
    <Panel
      className="tech-top"
      title="Top técnicas MITRE"
      actions={
        <button
          className="icon"
          aria-label="Abrir matriz MITRE"
          onClick={() => go("mitre")}
        >
          <ArrowUpRight />
        </button>
      }
    >
      <div className="top-list">
        {techniques.map((t) => (
          <button key={t.id} onClick={() => go("mitre", t.id)}>
            <span className="flex items-center gap-2">
              <code>{t.id}</code>
              <span className="truncate">{t.name}</span>
              <b className="ml-auto">{t.items.length}</b>
            </span>
            <span className="bar">
              <i
                style={{
                  width: pctCSS(t.items.length / techniques[0].items.length),
                }}
              />
            </span>
          </button>
        ))}
        {!techniques.length && <Empty />}
      </div>
    </Panel>
  );
}
const pctCSS = (ratio: number) => Math.round(ratio * 100) + "%";
function Feed() {
  const { alerts, open, hours } = useSoc();
  const threats = alerts.filter((a) => a.analysis.verdict === "TP").slice(0, 6);
  return (
    <Panel
      title={
        <>
          <span className="pulse" />
          Alertas recentes
        </>
      }
      actions={<LinkTo page="alerts" />}
      className="feed"
    >
      {threats.length ? (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Horário</th>
                <th>Ameaça</th>
                <th>Origem</th>
                <th>Severidade</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {threats.map((a) => (
                <tr
                  key={a.id}
                  onClick={() => open({ kind: "alert", alert: a })}
                >
                  <td className="mono muted">
                    {hours > 24 || !hours ? day(a.event.timestamp) + " " : ""}
                    {clock(a.event.timestamp)}
                  </td>
                  <td>
                    <button className="font-medium">{nameOf(a)}</button>
                  </td>
                  <td className="mono">{a.event.src_ip || a.event.host}</td>
                  <td>
                    <Risk score={a.risk} />
                  </td>
                  <td>
                    <ChevronRight size={15} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <Empty>Nenhuma ameaça no período.</Empty>
      )}
    </Panel>
  );
}
export function Dashboard() {
  const { alerts, incidents, now, hours, data } = useSoc();
  const start = hours
    ? now - hours * 36e5
    : Math.min(
        now - 36e5,
        Date.parse(alerts.at(-1)?.event.timestamp ?? "") || now,
      );
  const end = hours
    ? now
    : Math.max(now, Date.parse(alerts[0]?.event.timestamp ?? "") || now);
  const rows = bins(alerts, start, end, hours === 24 ? 48 : 32);
  const aggregate =
    data.total_alerts > data.alerts.length ? data.periods[String(hours)] : null;
  const logs = aggregate?.logs ?? rows.reduce((n, x) => n + x.logs, 0),
    fp = aggregate?.fp ?? rows.reduce((n, x) => n + x.fp, 0);
  const trends = bins(alerts, start, end, 18);
  const critical = incidents.filter(
    (i) => i.risk >= 85 && i.status !== "resolved",
  );
  return (
    <div className="stack">
      <div className="metrics">
        <Metric
          name="Logs ingeridos"
          to="alerts"
          value={nf(logs)}
          info="Soma das ocorrências nos registros do período"
          icon={Database}
          color={cyan}
          series={trends.map((b) => b.logs)}
        />
        <Metric
          name="Alertas gerados"
          to="alerts"
          value={nf(aggregate?.alerts ?? alerts.length)}
          info="Registros únicos analisados pela IA, incluindo falsos positivos"
          icon={BellRing}
          color={blue}
          series={trends.map((b) => b.alerts)}
        />
        <Metric
          name="FP filtrados"
          to="alerts"
          filter="Falso positivo"
          value={logs ? pct(fp / logs) : "—"}
          info="Redução estimada de falsos positivos na fila, medida pela fração de logs classificados como FP"
          icon={ShieldCheck}
          color={green}
          series={trends.map((b) => (b.logs ? b.fp / b.logs : 0))}
        />
        <Metric
          name="Incidentes críticos"
          to="incidents"
          filter="Crítico"
          value={nf(critical.length)}
          info="Incidentes ativos com risco igual ou superior a 85. Linha de alertas críticos por intervalo."
          icon={ShieldAlert}
          color={red}
          series={trends.map((b) => b.critical)}
        />
      </div>
      <div className="overview">
        <Volume rows={rows} hours={hours} />
        <Severity />
        <Feed />
        <Techniques />
      </div>
    </div>
  );
}
