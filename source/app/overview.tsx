"use client";
import { useState, type ReactNode } from "react";
import {
  Server,
  Network,
  Layers,
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  ChartNoAxesCombined,
  TriangleAlert,
  MonitorCheck,
  ChevronDown,
  CircleCheck,
  Database,
} from "lucide-react";
import type { Device, Service, State } from "@/lib/types";

export function Logo() {
  return (
    <svg viewBox="0 0 38 38" width="36" height="36" aria-hidden="true">
      <path fill="#3d75ff" d="M1 23 19 14 37 23 19 33Z" />
      <path
        fill="#80adff"
        d="M1 16 19 7 37 16 19 26Z"
        stroke="#101b33"
        strokeWidth="2.3"
      />
      <path
        fill="#f1f7ff"
        d="M1 10 19 1 37 10 19 20Z"
        stroke="#101b33"
        strokeWidth="2.3"
      />
      <path fill="#3d75ff" d="m12 10 7-3.5 7 3.5-7 3.7Z" />
    </svg>
  );
}
const vendorMarks = new Map([
  ["F5", { file: "f5.svg", label: "F5", size: 24 }],
  ["Alteon", { file: "radware.png", label: "Radware Alteon", size: 23 }],
  ["A10", { file: "a10.png", label: "A10 Networks", size: 28 }],
  ["NetScaler", { file: "netscaler.svg", label: "NetScaler", size: 22 }],
]);

export function vendorLabel(name: string) {
  return vendorMarks.get(name)?.label ?? name;
}

export function Mark({
  name,
  standalone = false,
}: {
  name: string;
  standalone?: boolean;
}) {
  const mark = vendorMarks.get(name);
  const [failedFile, setFailedFile] = useState("");
  const label = vendorLabel(name);
  return (
    <span
      className="vendor-mark"
      title={label}
      role={standalone ? "img" : undefined}
      aria-label={standalone ? label : undefined}
      aria-hidden={standalone ? undefined : true}
    >
      {mark && failedFile !== mark.file ? (
        <img
          src={`/vendors/${mark.file}`}
          alt=""
          width={mark.size}
          height={mark.size}
          onError={() => setFailedFile(mark.file)}
        />
      ) : (
        <Server size={18} aria-hidden="true" />
      )}
    </span>
  );
}
const n = (v: number) => v.toLocaleString("ko-KR");
const colors = [
  "#356bf3",
  "#16b8a1",
  "#8c6cee",
  "#f4ab40",
  "#7892b0",
  "#ec6981",
];
const series = [
  2.35, 2.26, 2.46, 2.21, 1.96, 2.1, 1.8, 1.64, 1.92, 2.25, 2.07, 2.42, 2.46,
  2.23, 2.58, 2.79, 3.51, 3.08, 3.2, 4.15, 4.84, 4.36, 4.58, 5.32, 5.6, 5.16,
  4.94, 5.67, 6.3, 5.62, 5.51, 5.85, 6.16, 5.04, 4.66, 4.97, 4.43, 4.87, 5.6,
  6.02, 6.72, 6.13, 6.52, 5.92, 6.23, 5.46, 5.08, 5.54, 6.0,
];
function curve(pts: number[], max: number) {
  const step = 640 / (pts.length - 1);
  let d = "M0 " + (180 - (pts[0] * 180) / max);
  for (let i = 1; i < pts.length; i++) {
    const x = i * step,
      y = 180 - (pts[i] * 180) / max,
      prev = 180 - (pts[i - 1] * 180) / max;
    d +=
      " C" +
      (x - step * 0.55) +
      " " +
      prev +
      "," +
      (x - step * 0.45) +
      " " +
      y +
      "," +
      x +
      " " +
      y;
  }
  return d;
}
function Traffic({ devices, live, presentation }: {
  devices: Device[]; live: boolean; presentation: boolean;
}) {
  const [range, setRange] = useState("24"),
    [hover, setHover] = useState<number | null>(null),
    [name, setName] = useState("");
  const device =
    devices.find((d) => d.id === name) ||
    devices.find((d) => d.history?.length) ||
    devices[0];
  const history = device?.history || [];
  const sampling = Number(range);
  const raw = series.map((v, i) =>
    sampling === 24
      ? v
      : sampling === 6
        ? series[36 + Math.floor(i / 4)] + Math.sin(i * 2) * 0.29
        : series[46 + Math.floor(i / 24)] + Math.sin(i * 1.5) * 0.24,
  );
  const samples = presentation
    ? history.filter(h => h.rx != null && h.tx != null)
    : history;
  const first = presentation ? samples.map(h => h.rx!) : live ? history.map((h) => h.up) : raw;
  const second = presentation ? samples.map(h => h.tx!) : live
    ? history.map((h) => h.down)
    : raw.map((v, i) => v * 0.44 + Math.cos(i * 0.64) * 0.15 + 0.25);
  const max = live || presentation
    ? Math.max(4, Math.ceil(Math.max(...first, ...second) / 4) * 4)
    : 8;
  const labels = live || presentation
    ? samples.map((h) =>
        new Date(h.at).toLocaleTimeString("ko-KR", {
          timeZone: "Asia/Seoul",
          hour12: false,
        }),
      )
    : raw.map((v, i) => {
        const minutes = (24 - sampling) * 60 + (sampling * 60 * i) / 48;
        return (
          String(Math.floor(minutes / 60)).padStart(2, "0") +
          ":" +
          String(Math.floor(minutes % 60)).padStart(2, "0")
        );
      });
  const show = hover !== null && hover < first.length ? hover : null;
  const a = live ? "정상 활성" : "수신",
    b = live ? "장애" : "송신";
  const value = (v: number) => presentation ? n(v) + " Mbps" : live ? n(v) + "대" : v.toFixed(2) + " Gbps";
  return (
    <section className="panel traffic">
      <div className="panel-head">
        <h2>{live ? "서버 상태 추이" : "트래픽 추이"}</h2>
        {live || presentation ? (
          <select
            aria-label="추이 장비"
            value={device?.id || ""}
            onChange={(e) => setName(e.target.value)}
          >
            {devices.map((d) => (
              <option key={d.id} value={d.id}>
                {d.name}
              </option>
            ))}
          </select>
        ) : (
          <select
            className="chart-select"
            value={range}
            aria-label="트래픽 기간"
            onChange={(e) => setRange(e.target.value)}
          >
            {[1, 6, 24].map((h) => (
              <option value={h} key={h}>
                최근 {h}시간
              </option>
            ))}
          </select>
        )}
      </div>
      {first.length > 0 ? (
        <>
          <div className="traffic-summary">
            <span>
              <i />
              {a}
              <b>{value(first.at(-1)!)}</b>
            </span>
            <span>
              <i />
              {b}
              <b>{value(second.at(-1)!)}</b>
            </span>
          </div>
          {first.length > 1 ? (
            <div className="plot-box">
              <div className="y-axis">
                {[4, 3, 2, 1, 0].map((i) => (
                  <span key={i}>{(i * max) / 4}</span>
                ))}
              </div>
              <div
                className="plot"
                onPointerMove={(e) => {
                  const rect = e.currentTarget.getBoundingClientRect();
                  setHover(
                    Math.min(
                      first.length - 1,
                      Math.max(
                        0,
                        Math.round(
                          ((e.clientX - rect.left) * (first.length - 1)) /
                            rect.width,
                        ),
                      ),
                    ),
                  );
                }}
                onPointerLeave={() => setHover(null)}
              >
                <svg
                  viewBox="0 0 640 180"
                  preserveAspectRatio="none"
                  aria-label={
                    live ? "수집한 서버 상태" : "데모 수신 및 송신 트래픽"
                  }
                  role="img"
                >
                  <defs>
                    {["#356bf3", "#10b5a1"].map((c, i) => (
                      <linearGradient
                        key={c}
                        id={"fill" + i}
                        x1="0"
                        y1="0"
                        x2="0"
                        y2="1"
                      >
                        <stop stopColor={c} stopOpacity=".19" />
                        <stop offset="1" stopColor={c} stopOpacity=".01" />
                      </linearGradient>
                    ))}
                  </defs>
                  {[0, 45, 90, 135, 180].map((y) => (
                    <line
                      x1="0"
                      x2="640"
                      key={y}
                      y1={y}
                      y2={y}
                      stroke="var(--line)"
                      strokeDasharray={y === 180 ? "0" : "4 4"}
                    />
                  ))}
                  {[first, second].map((list, i) => (
                    <g key={i}>
                      <path
                        d={curve(list, max) + " L640 180 L0 180Z"}
                        fill={"url(#fill" + i + ")"}
                      />
                      <path
                        d={curve(list, max)}
                        stroke={colors[i]}
                        fill="none"
                        strokeWidth="2.4"
                        vectorEffect="non-scaling-stroke"
                        strokeLinecap="round"
                      />
                    </g>
                  ))}
                </svg>
                {show !== null && (
                  <div
                    className="hover-line"
                    style={{ left: (show * 100) / (first.length - 1) + "%" }}
                  >
                    <div
                      className={show > first.length / 2 ? "hover-left" : ""}
                    >
                      <b>{labels[show]}</b>
                      <span>
                        {a}　{value(first[show])}
                      </span>
                      <span>
                        {b}　{value(second[show])}
                      </span>
                    </div>
                  </div>
                )}
                <div className="x-axis">
                  {Array.from({ length: Math.min(7, first.length) }, (_, i) => (
                    <span key={i}>
                      {labels[
                        Math.round(
                          (i * (first.length - 1)) /
                            (Math.min(7, first.length) - 1),
                        )
                      ].slice(0, 5)}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="empty">
              <ChartNoAxesCombined />
              <p>두 번째 수집부터 추이가 표시됩니다.</p>
            </div>
          )}
        </>
      ) : (
        <div className="empty">
          <ChartNoAxesCombined size={30} />
          <strong>수집된 장비 지표가 없습니다</strong>
          <p>{presentation ? "다른 장비를 선택하거나 데모 데이터를 다시 수집하세요." : "장비 연결에서 수집을 시작하세요."}</p>
        </div>
      )}
    </section>
  );
}

export function Overview({
  state,
  live,
  table,
  devices,
  services,
  status,
}: {
  state: State;
  live: boolean;
  table: (d: Device[]) => ReactNode;
  devices: (v?: string, filter?: string) => void;
  services: () => void;
  status: (s: Service) => string;
}) {
  const ds = state.devices,
    ss = state.services,
    ms = state.members;
  const vendors = [...new Set(ds.map((d) => d.vendor))];
  const ok = ds.filter((d) => d.status === "healthy").length;
  const up = ms.filter((m) => m.health === "up" && m.enabled === 1).length;
  const alerts = ds.filter((d) =>
    ["warning", "offline", "stale"].includes(d.status),
  );
  const issues = ms.filter((m) => m.health === "down" && m.enabled === 1);
  const [focus, setFocus] = useState("");
  const parts = vendors.map((name, i) => ({
    name,
    color: colors[i % colors.length],
    count: ds.filter((d) => d.vendor === name).length,
  }));
  const active = parts.find((p) => p.name === focus);
  const [tab, setTab] = useState("전체");
  const tabs = [
    "전체",
    "정상",
    "주의",
    "연결 끊김",
    ...(live ? ["연결 대기", "수집 지연"] : []),
  ];
  const stats = ["", "healthy", "warning", "offline", "pending", "stale"];
  const items = ds.filter(
    (d) => !stats[tabs.indexOf(tab)] || d.status === stats[tabs.indexOf(tab)],
  );
  const metrics = [
    {
      name: "전체 장비",
      count: ds.length,
      unit: "대",
      icon: Server,
      sub: (live ? "수집 성공 " : "정상 ") + ok,
      tail: "벤더 " + vendors.length + "개",
      click: () => devices(),
    },
    {
      name: "가상 서비스",
      count: ss.length,
      unit: "개",
      icon: Layers,
      sub: "정상 " + ss.filter((s) => status(s) === "healthy").length,
      tail: "VIP " + new Set(ss.map((s) => s.vip)).size + "개",
      click: services,
    },
    {
      name: live ? "서비스 멤버" : "백엔드 서버",
      count: ms.length,
      unit: live ? "건" : "대",
      icon: Network,
      sub: "정상 활성 " + up,
      tail: "비활성 " + ms.filter((m) => m.enabled === 0).length,
      click: services,
    },
    {
      name: "확인 필요",
      count: alerts.length + issues.length,
      unit: "건",
      icon: TriangleAlert,
      sub: "장비 " + alerts.length,
      tail: "서버 " + issues.length,
      click: () => (alerts.length ? devices("", alerts[0].status) : services),
    },
  ];
  return (
    <>
      <div className="metrics">
        {metrics.map((m, i) => (
          <button className={"metric m" + i} key={m.name} onClick={m.click}>
            <div className="metric-top">
              <span>{m.name}</span>
              <span className="metric-icon">
                <m.icon size={20} />
              </span>
            </div>
            <strong className="metric-value">
              {n(m.count)}
              <span>{m.unit}</span>
            </strong>
            <div className="metric-note">
              <span>{m.sub}</span>
              <i />
              {m.tail}
            </div>
          </button>
        ))}
      </div>
      <div className="chart-grid">
        <Traffic devices={ds} live={live} presentation={state.account.id.startsWith("show-")} />
        <section className="panel vendor-panel">
          <div className="panel-head">
            <h2>벤더별 장비 분포</h2>
            <span className="subtle">{parts.length}개 벤더</span>
          </div>
          <div className="donut-row">
            <div className="donut-wrap">
              <svg
                viewBox="0 0 160 160"
                role="img"
                aria-label="벤더별 관리 장비 분포"
              >
                <circle
                  cx="80"
                  cy="80"
                  r="65"
                  stroke="var(--line)"
                  fill="none"
                  strokeWidth="18"
                />
                {parts.map((p, i) => (
                  <circle
                    key={p.name}
                    cx="80"
                    cy="80"
                    r="65"
                    fill="none"
                    stroke={p.color}
                    strokeWidth={focus === p.name ? 21 : 18}
                    pathLength="100"
                    strokeDasharray={
                      Math.max(
                        0.1,
                        (p.count * 100) / ds.length -
                          (parts.length > 1 ? 0.75 : 0),
                      ) + " 100"
                    }
                    strokeDashoffset={
                      (-parts.slice(0, i).reduce((sum, a) => sum + a.count, 0) *
                        100) /
                      ds.length
                    }
                    transform="rotate(-90 80 80)"
                    onMouseEnter={() => setFocus(p.name)}
                    onMouseLeave={() => setFocus("")}
                  />
                ))}
              </svg>
              <div>
                <strong>{active?.count ?? ds.length}</strong>
                <span>{active?.name || "전체 장비"}</span>
              </div>
            </div>
            <div className="vendor-legend">
              {parts.map((p) => (
                <button
                  key={p.name}
                  onMouseEnter={() => setFocus(p.name)}
                  onMouseLeave={() => setFocus("")}
                  onClick={() => devices(p.name)}
                >
                  <i style={{ background: p.color }} />
                  <span>{p.name}</span>
                  <b>{p.count}</b>
                  <small>{Math.round((100 * p.count) / ds.length)}%</small>
                </button>
              ))}
              {!parts.length && <span className="muted">등록 대기</span>}
            </div>
          </div>
        </section>
      </div>
      <section className="panel list-panel overview-list">
        <div className="panel-head">
          <div className="inline-heading">
            <h2>장비 현황</h2>
            <span className="count-pill">{items.length}</span>
          </div>
          <div className="head-tools">
            <select
              aria-label="장비 상태"
              value={tab}
              onChange={(e) => setTab(e.target.value)}
            >
              {tabs.map((t) => (
                <option key={t} value={t}>
                  {t === "전체" ? "전체 상태" : t}
                </option>
              ))}
            </select>
            <button
              className="text-btn"
              onClick={() => devices("", stats[tabs.indexOf(tab)])}
            >
              전체 보기
            </button>
          </div>
        </div>
        {table(items)}
      </section>
    </>
  );
}
