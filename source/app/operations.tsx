"use client";
import { useState, useEffect, useRef, type ReactNode } from "react";
import {
  Check,
  ChevronRight,
  Download,
  FileDiff,
  GitFork,
  Layers,
  Network,
  Search,
  SlidersHorizontal,
  Undo2,
  Radio,
  Save,
  Database,
  Copy,
} from "lucide-react";
import type { Device, State, Service } from "@/lib/types";
import {
  configRows,
  configHash,
  currentSessions,
  defaults,
  differences,
  endpoint,
  incidents,
  indexMembers,
  isUp,
  isDown,
  report,
  prometheus,
  type Baseline,
  type Rules,
} from "@/lib/operations";
import { Mark, vendorLabel } from "./overview";
import { roleLabel } from "@/lib/alteon";
import { PathDiagnosis } from "./path-diagnosis";
import { LabFlag } from "./collection-status";

type OpsPage = "map" | "events" | "config" | "report";
type Props = {
  state: State;
  live: boolean;
  openService: (s: Service) => void;
  openDevice: (d: Device) => void;
  goMap: (s: Service) => void;
  selected: string;
  watch: ReturnType<typeof useWatch>;
  busy: boolean;
  save: (data: unknown) => Promise<void>;
};
const n = (v?: number | null) =>
  v == null ? "—" : v.toLocaleString("ko-KR", { maximumFractionDigits: 3 });
const when = (s?: string | null) =>
  s
    ? new Date(s).toLocaleString("ko-KR", {
        timeZone: "Asia/Seoul",
        hour12: false,
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      })
    : "—";
const match = (q: string, ...items: (string | number | undefined)[]) =>
  items.join(" ").toLowerCase().includes(q.trim().toLowerCase());
const mark = (s: string, kind: string) => (
  <span className={"op-tag " + kind}>{s}</span>
);
function file(name: string, data: string, mime: string) {
  const link = document.createElement("a");
  const url = URL.createObjectURL(new Blob([data], { type: mime }));
  link.href = url;
  link.download = "L4-Unify-" + name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}
function csv(name: string, rows: unknown[][]) {
  const escape = (v: unknown) => {
    let s = String(v ?? "");
    if (/^\s*[=+@-]/.test(s)) s = "'" + s;
    return '"' + s.replaceAll('"', '""') + '"';
  };
  file(
    name + ".csv",
    "\ufeff" + rows.map((row) => row.map(escape).join(",")).join("\r\n"),
    "text/csv;charset=utf-8",
  );
}
function searchBox(
  value: string,
  change: (q: string) => void,
  placeholder: string,
) {
  return (
    <label className="op-search">
      <Search size={16} />
      <input
        value={value}
        aria-label={placeholder}
        placeholder={placeholder}
        onChange={(e) => change(e.target.value)}
      />
    </label>
  );
}
function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="op-empty">
      <Database size={24} />
      {children}
    </div>
  );
}
function Stats({ items }: { items: [string, ReactNode, string?][] }) {
  return (
    <div className="op-stats">
      {items.map(([title, value, tone]) => (
        <div key={title}>
          <span>{title}</span>
          <strong className={tone}>{value}</strong>
        </div>
      ))}
    </div>
  );
}
function selectDevice(
  list: Device[],
  id: string,
  onChange: (id: string) => void,
  includeAll = true,
) {
  return (
    <select
      aria-label="분석 장비"
      value={id}
      onChange={(e) => onChange(e.target.value)}
    >
      {includeAll && <option value="">전체 장비</option>}
      {list.map((d) => (
        <option key={d.id} value={d.id}>
          {d.name} · {d.vendor}
        </option>
      ))}
    </select>
  );
}
function useSelection(state: State) {
  const [device, setDevice] = useState(""),
    [q, setQ] = useState("");
  const id = state.devices.some((d) => d.id === device) ? device : "";
  return {
    id,
    q,
    clearSearch: () => setQ(""),
    filters: (
      <div className="op-tools">
        {searchBox(q, setQ, "서비스, VIP, 서버 IP 검색")}
        {selectDevice(state.devices, id, setDevice)}
      </div>
    ),
  };
}
function entries(state: State, q: string, id: string) {
  const ms = indexMembers(state.members),
    ds = new Map(state.devices.map((d) => [d.id, d]));
  return state.services
    .filter((s) => !id || id === s.deviceId)
    .map((s) => ({ s, d: ds.get(s.deviceId)!, ms: ms.get(s.id) || [] }))
    .filter(
      ({ d, s, ms }) =>
        match(
          q,
          d.name,
          vendorLabel(d.vendor),
          s.name,
          endpoint(s.vip, s.port),
          s.group,
          s.protocol,
        ) || ms.some((m) => match(q, m.name, endpoint(m.ip, m.port))),
    );
}
type Preferences = { rules: Rules; ack: Record<string, number> };
// The presentation is a standalone document. Its data lasts until reload.
const showPrefs = new Map<string, Preferences>();
const showReferences = new Map<string, Baseline>();
function isShow(state: State | null) {
  return !!state?.account.id.startsWith("show-");
}
function showLog(action: string, target: string, deviceId?: string, before?: string, after?: string, serviceId?: string) {
  window.dispatchEvent(new CustomEvent("l4-show-log", {
    detail: { action, target, deviceId, before, after, serviceId },
  }));
}
export function showBaseline(state: State, deviceId: string): Baseline | null {
  if (!isShow(state) || !state.devices.some(
    d => d.id === deviceId && !d.restricted && d.source === "demo",
  )) return null;
  const saved = showReferences.get(deviceId);
  if (saved) return saved;
  const rows = configRows(state, deviceId);
  if (!rows.length) return null;
  // Model yesterday's policy without changing the current service or members.
  const service = rows.find(r => r.type === "서비스");
  if (service) {
    const fields = service.fields;
    fields["분산 방식"] = /round/i.test(fields["분산 방식"]) ? "Least Connections" : "Round Robin";
    fields["세션 유지"] = /none|없음/i.test(fields["세션 유지"]) ? "Source IP" : "None";
  }
  const baseline = {
    id: "show-initial-" + deviceId,
    by: "데모 시나리오",
    at: new Date(Date.parse(state.fetchedAt) - 86400000).toISOString(),
    rows,
  };
  showReferences.set(deviceId, baseline);
  return baseline;
}
function readPrefs(key: string): Preferences {
  try {
    const v = JSON.parse(localStorage.getItem(key) || "{}");
    if (
      Object.keys(defaults).every(
        (k) => Number.isInteger(v.rules?.[k]) && v.rules[k] > 0,
      ) &&
      v.ack &&
      typeof v.ack === "object"
    )
      return v;
  } catch {}
  return { rules: defaults, ack: {} };
}
export function useWatch(state: State | null, live: boolean, filtered=false) {
  const show = isShow(state);
  const key =
    "l4-watch-1/" + (state?.account.id ?? "") + "/" + (live ? "live" : "demo");
  const [prefs, setPrefs] = useState<{ key: string; value: Preferences }>();
  const active =
    prefs?.key === key ? prefs.value : { rules: defaults, ack: {} };
  const rows = state ? incidents(state, active.rules) : [];
  const urgent = rows.filter((r) => !active.ack[r.id] && r.level === "긴급");
  const previous = useRef<{ key: string; ids: Set<string> }>({
    key: "",
    ids: new Set(),
  });
  const [notice, setNotice] = useState("");
  const [blocked, setBlocked] = useState(false);
  function write(value: Preferences) {
    setPrefs({ key, value });
    if (show) {
      showPrefs.set(key, value);
      return;
    }
    try {
      localStorage.setItem(key, JSON.stringify(value));
      setBlocked(false);
    } catch {
      setBlocked(true);
    }
  }
  useEffect(() => {
    if (!state) return;
    setPrefs({ key, value: show ? showPrefs.get(key) ?? { rules: defaults, ack: {} } : readPrefs(key) });
    if (show) setBlocked(false);
    setNotice("");
  }, [key]);
  useEffect(() => {
    if (show && state && !filtered && !state.preview && state.account.role === "owner") {
      for (const d of state.devices) showBaseline(state, d.id);
    }
  }, [show, state?.account.id, filtered, state?.preview]);
  useEffect(() => {
    if (!state || prefs?.key !== key) return;
    const current = new Set(rows.map((r) => r.id));
    const ack = Object.entries(active.ack).filter(
      ([id, t]) => (filtered || current.has(id)) && Date.now() - t < 86400000,
    );
    if (ack.length !== Object.keys(active.ack).length)
      write({ ...active, ack: Object.fromEntries(ack) });
    const fresh = urgent.filter((r) => !previous.current.ids.has(r.id));
    if (previous.current.key === key && fresh.length)
      setNotice(
        fresh[0].device.name +
          " · " +
          fresh[0].title +
          (fresh.length > 1 ? " 외 " + (fresh.length - 1) + "건" : ""),
      );
    previous.current = { key, ids: current };
  }, [key, state?.fetchedAt, prefs?.key, rows.map((r) => r.id).join("|")]);
  useEffect(() => {
    if (!notice) return;
    const timer = setTimeout(() => setNotice(""), 7500);
    return () => clearTimeout(timer);
  }, [notice]);
  return {
    rows,
    notice,
    blocked,
    ack: active.ack,
    rules: active.rules,
    count: rows.filter((r) => !active.ack[r.id] && r.level !== "정보").length,
    update: (rules: Rules) => {
      write({ ...active, rules });
      if (show) {
        const describe = (r: Rules) => "CPU " + r.cpu + "% · 세션 " + n(r.sessions) + "개 · 최소 정상 " + r.minimum + "개";
        showLog("임계치 변경", "이벤트 센터", undefined, describe(active.rules), describe(rules));
      }
    },
    toggle: (ids: string[], value: boolean) => {
      const ack = { ...active.ack };
      for (const id of ids) {
        if (value) ack[id] = Date.now();
        else delete ack[id];
      }
      write({ ...active, ack });
      if (show && ids.length) {
        const row = ids.length === 1 ? rows.find(r => r.id === ids[0]) : undefined;
        showLog(value ? "이벤트 확인" : "이벤트 확인 취소",
          row ? (row.service?.name || row.device.name) + " · " + row.title : "이벤트 " + ids.length + "건",
          row?.device.id, value ? "미확인" : "확인", value ? "확인" : "미확인", row?.service?.id);
      }
    },
  };
}

function MapView({ state, selected, openService, openDevice }: Props) {
  const [chosen, setChosen] = useState(selected);
  const { id, q, filters, clearSearch } = useSelection(state);
  const list = entries(state, q, id);
  const item = list.find((x) => x.s.id === chosen) ?? list[0];
  const [focus, setFocus] = useState("");
  const ref = useRef<HTMLDivElement>(null);
  const choose = (s: Service, memberId = "") => {
    setChosen(s.id);
    setFocus(memberId);
    if (window.innerWidth < 800)
      ref.current?.scrollIntoView({ block: "start", behavior: "smooth" });
  };
  const heading = (
    <div className="op-head">
      <div>
        <h2>
          서비스 경로 <span className="count-pill">{list.length}</span>
        </h2>
        <p>
          가상 서비스에서 실제 서버까지의 연결과 같은 서버를 쓰는 서비스를
          확인합니다.
        </p>
      </div>
      {filters}
    </div>
  );
  if (!item)
    return (
      <div className="panel">
        {heading}
        <Empty>검색된 서비스가 없습니다. 수집 상태와 필터를 확인하세요.</Empty>
      </div>
    );
  const { s, d, ms } = item;
  const show = isShow(state);
  const f5 = d.f5 || (show && d.vendor === "F5");
  const alteon = d.vendor === "Alteon" && (d.source === "live" || show);
  const detailed = d.source === "live" && d.vendor === "Alteon" &&
    !!d.alteon?.network?.interfaces && !d.restricted && !state.preview;
  const target = ms.find((m) => m.id === focus) ?? ms[0];
  const peerIds = new Set(
    state.members
      .filter((m) => target && m.ip === target.ip)
      .map((m) => m.serviceId),
  );
  const peers = state.services.filter(
    (x) => peerIds.has(x.id) && x.id !== s.id && (!detailed || x.deviceId !== d.id),
  );
  const samePool = s.group
    ? state.services.filter(
        (x) => x.deviceId === s.deviceId && x.group === s.group,
      )
    : [s];
  const up = ms.filter(isUp).length;
  return (
    <div className="panel">
      {heading}
      <div className="op-map">
        <div className="op-picker">
          {list.map(({ d, s: x, ms }) => (
            <button
              key={x.id}
              className={s.id === x.id ? "active" : ""}
              aria-pressed={s.id === x.id}
              onClick={() => choose(x)}
            >
              <Mark name={d.vendor} />
              <span>
                <b>{x.name}</b>
                <small>{endpoint(x.vip, x.port)}</small>
              </span>
              <i
                className={
                  ms.some(isDown)
                    ? "red"
                    : ms.length && ms.every(isUp)
                      ? "green"
                      : "amber"
                }
              />
            </button>
          ))}
        </div>
        <div className="op-route" ref={ref}>
          <div className="op-route-head">
            <button className="op-device" onClick={() => openDevice(d)}>
              <Mark name={d.vendor} />
              <span>
                <b>{d.name}</b>
                <small>
                  {d.zone} · {roleLabel(d)}
                </small>
              </span>
              <ChevronRight size={15} />
            </button>
            <button className="btn primary" onClick={() => openService(s)}>
              <SlidersHorizontal size={16} />
              {f5 ? "서버 상세 · Pool 멤버 ENA/DIS" : d.vendor === "Alteon" && d.source !== "demo" ? "서버 상세 · ENA/DIS 영향 확인" : "서버 상세 · ENA/DIS"}
            </button>
          </div>
          {(d.status === "offline" || d.stale) && (
            <div className="op-note bad">
              마지막 수집본입니다. 현재 장비 상태를 확인하세요.
            </div>
          )}
          <div className="op-flow">
            <div className="op-node vip">
              <span>
                <Network size={17} />
                가상 서비스
              </span>
              <b>{s.name}</b>
              <small>{endpoint(s.vip, s.port)}</small>
              <em>
                {s.protocol} · 세션 {n(currentSessions(s, ms))}
              </em>
            </div>
            <i className="op-edge"></i>
            <div className="op-node pool">
              <span>
                <Layers size={17} />
                서버 그룹
              </span>
              <b>{s.group || "그룹명 미수집"}</b>
              <small>{s.algorithm}</small>
              <em>
                정상 활성 {up} / {ms.length}
              </em>
            </div>
            <i className="op-edge"></i>
            <div className="op-targets">
              {ms.map((m) => (
                <button
                  key={m.id}
                  className={m.id === target?.id ? "chosen" : ""}
                  aria-pressed={m.id === target?.id}
                  onClick={() => setFocus(m.id)}
                >
                  <div>
                    <b>{m.name}</b>
                    <small>{endpoint(m.ip, m.port)}</small>
                    {show && <small>세션 {n(m.sessions)}</small>}
                  </div>
                  <div>
                    <span
                      className={
                        m.health === "up"
                          ? "green"
                          : m.health === "down"
                            ? "red"
                            : "amber"
                      }
                    >
                      {m.health === "unknown"
                        ? "미확인"
                        : m.health.toUpperCase()}
                    </span>
                    <small>
                      {alteon && "그룹 "}
                      {m.enabled === 1 ? "ENA" : m.enabled === 0 ? "DIS" : "—"}
                      {alteon && <> · Real {m.operReal ?? "미수집"}</>}
                    </small>
                  </div>
                </button>
              ))}
              {!ms.length && <small>매핑된 서버 없음</small>}
            </div>
          </div>
          <div className="op-facts">
            {[
              ["분산 방식", s.algorithm],
              ["세션 유지", s.persistence],
              ["SNAT", s.snat],
              ["그룹 참조", s.group ? samePool.length + "개" : "—"],
                ...(f5 && target ? [
                  ["Pool 모니터",s.f5Monitor??"미수집"],["Pool 멤버",target.f5Path??target.name],
                  ["세션 정책", target.f5Session??"미수집"],["운영 상태",target.f5State??"미수집"],
                ] : []),
              ...(alteon && target ? [
                ["Real 운영",target.operReal ?? "미수집"],
                ["Real 후보 설정",target.realAdmin || "미확인"],
                ["그룹 관리",target.enabled===1?"ENA":target.enabled===0?"DIS":"미확인"],
                ["Health Check 설정",target.check || "미확인"],
                ["운영 검사",target.runtimeCheck || "미확인"],
              ] : []),
            ].map(([key, value]) => (
              <div key={key}>
                <small>{key}</small>
                <b>{value}</b>
              </div>
            ))}
          </div>
          {detailed && <PathDiagnosis state={state} device={d} service={s} target={target}
            selectService={(next,memberId)=>{clearSearch();choose(next,memberId);}} />}
          {target && (!detailed || peers.length>0) && (
            <div className="op-related">
              <h3>
                <GitFork size={17} />
                {detailed ? "다른 장비에서 같은 IP를 쓰는 서비스" : "같은 IP를 쓰는 다른 서비스"}{" "}
                <span className="count-pill">{peers.length}</span>
              </h3>
              <p>
                {target.ip} 기준 · 포트와 장비가 다른 경우도 포함합니다. 같은
                IP만으로 동일 서버라고 확정할 수 없습니다.
              </p>
              {target.blocked && (
                <div className="op-note bad">{target.blocked}</div>
              )}
              {peers.map((x) => (
                <button key={x.id} onClick={() => openService(x)}>
                  {state.devices.find((o) => o.id === x.deviceId)?.name} ·{" "}
                  {x.name} · {endpoint(x.vip, x.port)}
                  <ChevronRight size={16} />
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
function EventView({ state, watch, goMap, openDevice }: Props) {
  const { rows, ack, rules } = watch;
  const [level, setLevel] = useState("전체"),
    [flag, setFlag] = useState("전체 상태"),
    [q, setQ] = useState(""),
    [edit, setEdit] = useState(false);
  const filtered = rows.filter(
    (r) =>
      (level === "전체" || level === r.level) &&
      (flag === "전체 상태" || (flag === "확인") === !!ack[r.id]) &&
      match(
        q,
        r.title,
        r.detail,
        r.device.name,
        r.service?.name,
        r.service?.vip,
      ),
  );
  const unseen = filtered.filter((r) => !ack[r.id]);
  return (
    <>
      <Stats
        items={[
          ["긴급", rows.filter((r) => r.level === "긴급").length, "red"],
          ["주의", rows.filter((r) => r.level === "주의").length, "amber"],
          ["정보", rows.filter((r) => r.level === "정보").length],
          ["미확인 전체", rows.filter((r) => !ack[r.id]).length, "blue"],
        ]}
      />
      <div className="panel">
        <div className="op-head">
          <div>
            <h2>현재 이벤트</h2>
            <p>
              {isShow(state)
                ? "확인 상태와 임계치는 발표 중 계정별로 유지됩니다. 페이지를 다시 열면 초기화됩니다."
                : "확인 상태와 임계치는 이 브라우저의 계정별 설정입니다. 확인 기록은 상태 해소 시 또는 24시간 후 갱신됩니다."}
            </p>
          </div>
          <div className="op-tools">
            <button className="btn" onClick={() => setEdit(!edit)}>
              <SlidersHorizontal size={16} />
              임계치 설정
            </button>
            <button
              className="btn"
              disabled={!filtered.length}
              onClick={() =>
                csv("events", [
                  ["등급", "장비", "서비스", "이벤트", "세부 정보", "확인"],
                  ...filtered.map((x) => [
                    x.level,
                    x.device.name,
                    x.service?.name,
                    x.title,
                    x.detail,
                    ack[x.id] ? new Date(ack[x.id]).toISOString() : "미확인",
                  ]),
                ])
              }
            >
              <Download size={16} />
              CSV
            </button>
          </div>
        </div>
        {edit && (
          <form
            className="op-rules"
            onSubmit={(e) => {
              e.preventDefault();
              const data = new FormData(e.currentTarget);
              watch.update({
                cpu: Number(data.get("cpu")),
                sessions: Number(data.get("sessions")),
                minimum: Number(data.get("minimum")),
              });
              setEdit(false);
            }}
          >
            <label>
              CPU 경고 (%)
              <input
                required
                name="cpu"
                defaultValue={rules.cpu}
                type="number"
                min="1"
                max="100"
              />
            </label>
            <label>
              세션 경고 (개)
              <input
                required
                name="sessions"
                defaultValue={rules.sessions}
                type="number"
                min="1"
                max="1000000000"
              />
            </label>
            <label>
              최소 정상 활성 서버
              <input
                required
                name="minimum"
                defaultValue={rules.minimum}
                type="number"
                min="1"
                max="1000"
              />
            </label>
            <button className="btn primary">
              <Check size={16} />
              적용
            </button>
            <button
              className="btn"
              type="button"
              onClick={() => {
                watch.update(defaults);
                setEdit(false);
              }}
            >
              기본값
            </button>
          </form>
        )}
        {watch.blocked && (
          <p className="op-note bad">
            브라우저 저장이 차단되어 설정은 현재 화면에서만 유지됩니다.
          </p>
        )}
        <div className="op-head op-filter">
          <div className="op-tools">
            {searchBox(q, setQ, "장비, 서비스, 이벤트 검색")}
            <select
              aria-label="이벤트 등급"
              value={level}
              onChange={(e) => setLevel(e.target.value)}
            >
              {["전체", "긴급", "주의", "정보"].map((s) => (
                <option key={s} value={s}>
                  {s === "전체" ? "전체 등급" : s}
                </option>
              ))}
            </select>
            <select
              aria-label="확인 상태"
              value={flag}
              onChange={(e) => setFlag(e.target.value)}
            >
              {["전체 상태", "미확인", "확인"].map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </div>
          <button
            className="text-btn"
            disabled={!unseen.length}
            onClick={() =>
              watch.toggle(
                unseen.map((x) => x.id),
                true,
              )
            }
          >
            미확인 {unseen.length}건 모두 확인
          </button>
        </div>
        {filtered.map((r) => (
          <div className={"op-event " + (ack[r.id] ? "seen" : "")} key={r.id}>
            {mark(
              r.level,
              r.level === "긴급"
                ? "red"
                : r.level === "주의"
                  ? "amber"
                  : "blue",
            )}
            <div>
              <strong>{r.title}</strong>
              <LabFlag device={r.device}/>
              <small>{r.detail}</small>
            </div>
            <button
              className="op-link"
              onClick={() =>
                r.service ? goMap(r.service) : openDevice(r.device)
              }
            >
              <b>{r.service?.name || r.device.name}</b>
              <small>
                {r.service
                  ? r.device.name +
                    " · " +
                    endpoint(r.service.vip, r.service.port)
                  : r.device.zone + " · " + r.device.haRole}
              </small>
            </button>
            <div>
              <small>
                {r.at
                  ? "전환 관측"
                  : r.device.source === "demo"
                    ? "데모"
                    : r.device.checkedAt
                      ? "최근 수집"
                      : "수집 전"}
              </small>
              <span>{when(r.at || r.device.checkedAt)}</span>
            </div>
            <button
              className="btn compact"
              onClick={() => watch.toggle([r.id], !ack[r.id])}
            >
              {ack[r.id] ? (
                <>
                  <Undo2 size={14} />
                  확인 취소
                </>
              ) : (
                <>
                  <Check size={14} />
                  확인
                </>
              )}
            </button>
          </div>
        ))}
        {!filtered.length && <Empty>해당 조건에 맞는 이벤트가 없습니다.</Empty>}
      </div>
      <p className="op-foot">
        정상 활성 수는 ENA이면서 헬스 체크가 UP인 멤버 수입니다. Alteon은 그룹과 Real 운영이 모두 ENA이고 그룹 동작이 running이어야 합니다. 미수집 값은
        임계치 경보에서 제외합니다. HA 변경은 최근 24시간 이내의 수집 이력에서
        찾습니다.
      </p>
    </>
  );
}
function ConfigView(props: Props) {
  const { state, watch } = props;
  const [id, setId] = useState("");
  const [panel, setPanel] = useState("diff");
  const ds = state.devices.filter((d) => !d.restricted);
  const device = ds.find((d) => d.id === id) ?? ds[0];
  const [method, setMethod] = useState(""),
    [strict, setStrict] = useState(false);
  const findings = entries(state, "", "").map(({ d, s, ms }) => {
    const reasons = [] as string[];
    if (d.stale || d.status === "offline") reasons.push("현재 상태 확인 필요");
    if (!ms.length) reasons.push("멤버 없음");
    else if (ms.filter((m) => m.enabled === 1).length < watch.rules.minimum)
      reasons.push("ENA " + ms.filter((m) => m.enabled === 1).length + "개");
    if (method && s.algorithm !== method)
      reasons.push(
        !s.algorithm || s.algorithm === "—"
          ? "방식 미수집"
          : "분산 방식 불일치",
      );
    if (
      strict &&
      (!s.persistence ||
        ["none", "—", "없음"].includes(s.persistence.toLowerCase()))
    )
      reasons.push(
        s.persistence === "—" ? "세션 유지 미수집" : "세션 유지 없음",
      );
    return { s, d, reasons };
  });
  return (
    <div className="panel">
      <div className="op-head">
        <div className="op-switch">
          <button
            aria-pressed={panel === "diff"}
            onClick={() => setPanel("diff")}
          >
            기준 구성 비교
          </button>
          <button
            aria-pressed={panel === "policy"}
            onClick={() => setPanel("policy")}
          >
            일괄 정책 점검
          </button>
        </div>
        {panel === "diff" &&
          device &&
          selectDevice(ds, device.id, setId, false)}
      </div>
      {panel === "diff" ? (
        device ? (
          <Reference key={device.id} {...props} device={device} />
        ) : (
          <Empty>
            장비 전체 조회 권한이 있는 장비가 없습니다. 할당된 서비스는 일괄
            정책 점검에서 확인하세요.
          </Empty>
        )
      ) : (
        <>
          <div className="op-head op-filter">
            <div>
              <h2>서비스 설정 일괄 점검</h2>
              <p>
                조회 가능한 서비스 {findings.length}개 · 활성 멤버 최소{" "}
                {watch.rules.minimum}개 기준 · 확인 필요{" "}
                {findings.filter((x) => x.reasons.length).length}개
              </p>
            </div>
            <div className="op-tools">
              <select
                aria-label="기준 분산 방식"
                value={method}
                onChange={(e) => setMethod(e.target.value)}
              >
                <option value="">분산 방식 무관</option>
                {[...new Set(state.services.map((s) => s.algorithm))]
                  .filter((s) => s && s !== "—")
                  .map((s) => (
                    <option key={s}>{s}</option>
                  ))}
              </select>
              <label className="check">
                <input
                  type="checkbox"
                  checked={strict}
                  onChange={(e) => setStrict(e.target.checked)}
                />
                세션 유지 필수
              </label>
              <button
                className="btn"
                disabled={!findings.length}
                onClick={() =>
                  csv("policy", [
                    ["장비", "서비스", "분산 방식", "세션 유지", "점검 결과"],
                    ...findings.map(({ s, d, reasons }) => [
                      d.name,
                      s.name,
                      s.algorithm,
                      s.persistence,
                      reasons.join(", ") || "충족",
                    ]),
                  ])
                }
              >
                <Download size={16} />
                CSV
              </button>
            </div>
          </div>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>장비</th>
                  <th>가상 서비스</th>
                  <th>분산 방식</th>
                  <th>세션 유지</th>
                  <th>점검 결과</th>
                </tr>
              </thead>
              <tbody>
                {findings
                  .sort((a, b) => b.reasons.length - a.reasons.length)
                  .map(({ d, s, reasons }) => (
                    <tr key={s.id}>
                      <td>{d.name}</td>
                      <td>
                        <button
                          className="text-btn"
                          onClick={() => props.goMap(s)}
                        >
                          {s.name}
                        </button>
                      </td>
                      <td>{s.algorithm}</td>
                      <td>{s.persistence}</td>
                      <td>
                        {reasons.length
                          ? mark(reasons.join(" · "), "amber")
                          : mark("충족", "green")}
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
          {!findings.length && <Empty>점검 가능한 서비스가 없습니다.</Empty>}
          <p className="op-foot">
            공통 기준에 따른 읽기 전용 점검입니다. 장비의 실제 설정을 바꾸지
            않습니다.
          </p>
        </>
      )}
    </div>
  );
}
function Reference({
  state,
  device: d,
  busy,
  save,
}: Props & { device: Device }) {
  const [reference, setReference] = useState<Baseline | null | undefined>(),
    [error, setError] = useState(""),
    [confirm, setConfirm] = useState(false),
    [locked, setLocked] = useState(false);
  const [q, setQ] = useState("");
  const show = isShow(state);
  const rows = configRows(state, d.id);
  const changes = reference ? differences(reference.rows, rows) : [];
  const filtered = changes.filter((x) =>
    match(q, x.name, x.field, x.before, x.after),
  );
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    if (show) {
      setError("");
      setReference(showBaseline(state, d.id));
      return;
    }
    const ctrl = new AbortController();
    setError("");
    setReference(undefined);
    setConfirm(false);
    (async () => {
      try {
        const result = await fetch(
          "/api/baseline?device=" + encodeURIComponent(d.id),
          {
            cache: "no-store",
            headers: state.preview
              ? { "x-demo-account": state.account.id }
              : {},
            signal: ctrl.signal,
          },
        );
        const body = (await result.json()) as {
          error?: string;
          baseline: Baseline | null;
        };
        if (!result.ok)
          throw Error(body.error || "비교 기준을 불러오지 못했습니다.");
        if (!ctrl.signal.aborted) setReference(body.baseline);
      } catch (e) {
        if (!ctrl.signal.aborted)
          setError(e instanceof Error ? e.message : "기준 조회 실패");
      }
    })();
    return () => ctrl.abort();
  }, [d.id, state.fetchedAt, state.account.id, state.preview, retry]);
  const available =
    rows.length > 0 &&
    !d.busy &&
    (d.source === "demo" ||
      (!d.stale && d.status === "healthy" && !!d.checkedAt));
  const commit = async () => {
    if (locked || busy || !available || reference === undefined) return;
    if (show) {
      if (d.source !== "demo" || d.restricted || state.preview || state.account.role !== "owner") return;
      const baseline: Baseline = {
        id: "show-" + d.id + "-" + Date.now(),
        by: state.account.name, at: new Date().toISOString(), rows,
      };
      showReferences.set(d.id, baseline);
      setReference(baseline);
      setConfirm(false);
      setQ("");
      showLog("구성 비교 기준 저장", d.name, d.id, "차이 " + changes.length + "건", "차이 0건");
      return;
    }
    setLocked(true);
    try {
      await save({
        device: d.id,
        previous: reference?.id ?? null,
        hash: await configHash(rows),
      });
      setConfirm(false);
      setRetry((x) => x + 1);
    } catch {
      setError("저장 중 오류가 발생했습니다. 새로고침 후 확인하세요.");
    } finally {
      setLocked(false);
    }
  };
  return (
    <>
      <div className="op-head op-divider">
        <div>
          <h2>
            {d.name} <span className="count-pill">{rows.length}개 항목</span>
          </h2>
          <p>
            {vendorLabel(d.vendor)} · {d.model} ·{" "}
            {d.source === "demo"
              ? "데모"
              : d.checkedAt
                ? "수집 " + when(d.checkedAt)
                : "수집 전"}
          </p>
        </div>
        <div className="op-tools">
          <button
            className="btn"
            disabled={!rows.length}
            onClick={() =>
              file(
                "current.json",
                JSON.stringify(
                  {
                    device: d.name,
                    vendor: d.vendor,
                    source: d.source,
                    at: d.checkedAt ?? state.fetchedAt,
                    rows,
                  },
                  null,
                  2,
                ),
                "application/json",
              )
            }
          >
            <Download size={16} />
            현재 구성
          </button>
          {reference && (
            <button
              className="btn"
              onClick={() =>
                file(
                  "reference.json",
                  JSON.stringify(
                    {
                      device: d.name,
                      vendor: d.vendor,
                      source: d.source,
                      ...reference,
                    },
                    null,
                    2,
                  ),
                  "application/json",
                )
              }
            >
              <Download size={16} />
              기준 구성
            </button>
          )}
          {state.account.role === "owner" && !state.preview && (
            <button
              className="btn primary"
              disabled={busy || locked || !available || reference === undefined}
              onClick={() => setConfirm(true)}
            >
              <Save size={16} />
              {reference ? "기준 갱신" : "기준 저장"}
            </button>
          )}
        </div>
      </div>
      {confirm && (
        <div className="op-head op-confirm">
          <div>
            <strong>{d.name}의 현재 구성을 비교 기준으로 저장할까요?</strong>
            <p>
              {reference
                ? "이전 기준을 대체합니다. 필요하면 먼저 기준 구성을 내려받으세요. "
                : ""}
              장비 설정에는 영향을 주지 않습니다.
            </p>
          </div>
          <div className="op-tools">
            <button
              className="btn"
              disabled={locked}
              onClick={() => setConfirm(false)}
            >
              취소
            </button>
            <button
              className="btn primary"
              disabled={busy || locked || !available}
              onClick={commit}
            >
              저장 확정
            </button>
          </div>
        </div>
      )}
      {!available && (
        <p className="op-note bad">
          기준 저장에는 유효한 서비스가 있는 최근 정상 수집본이 필요합니다.
        </p>
      )}
      {error ? (
        <div className="op-empty" role="alert">
          {error}
          <button className="btn" onClick={() => setRetry((r) => r + 1)}>
            다시 조회
          </button>
        </div>
      ) : reference === undefined ? (
        <Empty>비교 기준을 불러오는 중입니다.</Empty>
      ) : reference ? (
        <>
          <div className="op-head op-divider">
            <div>
              <h3>
                <FileDiff size={17} />
                차이 {changes.length}건
              </h3>
              <p>
                {when(reference.at)} 기준 · {reference.by} 저장
                {show && " · 발표 중에만 유지"}
              </p>
            </div>
            <div className="op-tools">
              {searchBox(q, setQ, "대상 또는 변경값 검색")}
              <button
                className="btn"
                disabled={!filtered.length}
                onClick={() =>
                  csv("diff", [
                    ["구분", "대상", "항목", "기준", "현재"],
                    ...filtered.map((r) => [
                      r.kind,
                      r.name,
                      r.field,
                      r.before,
                      r.after,
                    ]),
                  ])
                }
              >
                차이 CSV
              </button>
            </div>
          </div>
          {filtered.length ? (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>구분</th>
                    <th>대상</th>
                    <th>항목</th>
                    <th>기준</th>
                    <th>현재</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((r, i) => (
                    <tr key={i}>
                      <td>
                        {mark(
                          r.kind,
                          r.kind === "삭제"
                            ? "red"
                            : r.kind === "변경"
                              ? "amber"
                              : "green",
                        )}
                      </td>
                      <td>{r.name}</td>
                      <td>{r.field}</td>
                      <td>{r.before}</td>
                      <td>{r.after}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <Empty>
              {changes.length
                ? "검색된 변경이 없습니다."
                : "저장된 기준과 마지막 수집 구성이 일치합니다."}
            </Empty>
          )}
        </>
      ) : (
        <Empty>
          아직 비교 기준이 없습니다. 총괄 관리자가 현재 구성을 저장하면 다음
          변경부터 비교할 수 있습니다.
        </Empty>
      )}
      <p className="op-foot">
        VIP, 포트, 서버 그룹, 분산 방식, 세션 유지, SNAT, 멤버와 ENA/DIS를
        비교합니다. 식별자가 바뀌면 삭제·추가로 표시됩니다. 이 자료로 장비 전체
        설정을 복원할 수 없습니다.
      </p>
    </>
  );
}
function Trend({ devices, show }: { devices: Device[]; show: boolean }) {
  const [id, choose] = useState(""),
    [field, setField] = useState<
      "up" | "down" | "rx" | "tx" | "sessions" | "cpu"
    >("sessions");
  const d =
    devices.find((x) => x.id === id) ||
    devices.find((x) => x.history?.some((h) => h.sessions != null)) ||
    devices[0];
  const list = d?.history || [],
    values = list.map((h) => h[field]),
    max = Math.max(1, ...values.map((x) => x ?? 0));
  if (!d) return null;
  return (
    <div className="panel">
      <div className="op-head">
        <div>
          <h2>{d.name} · 수집 추이</h2>
          <p>
            최근 60회까지 · VIP 통계는 수집한 서비스 합계 · 빈 구간은 미수집
          </p>
        </div>
        <div className="op-tools">
          {selectDevice(devices, d.id, choose, false)}
          <select
            aria-label="성능 지표"
            value={field}
            onChange={(e) => setField(e.target.value as typeof field)}
          >
            <option value="sessions">현재 연결 수</option>
            <option value="rx">수신 Mbps</option>
            <option value="tx">송신 Mbps</option>
            <option value="cpu">CPU 사용률 (%)</option>
            <option value="up">정상 활성 서버</option>
            <option value="down">장애 서버</option>
          </select>
          {show && <button className="btn compact" disabled={!list.length}
            onClick={() => csv("demo-trend", [
              ["장비", "기록 UTC", "HA", "세션", "수신 Mbps", "송신 Mbps", "CPU (%)", "정상 활성", "장애"],
              ...list.map(h => [d.name, h.at, h.role, h.sessions, h.rx, h.tx, h.cpu, h.up, h.down]),
            ])}>
            <Download size={15} /> 추이 CSV
          </button>}
        </div>
      </div>
      {values.some((x) => x != null) ? (
        <div className="op-bars">
          <div>
            {values.map((v, i) => (
              <div
                key={i}
                className="op-col"
                title={when(list[i].at) + " · " + n(v)}
              >
                <span
                  style={{
                    height:
                      v == null ? "0" : Math.max(2, (v / max) * 100) + "%",
                  }}
                />
              </div>
            ))}
          </div>
          <div>
            <small>{when(list[0].at)}</small>
            <b>
              최근 {n(values.at(-1))} · 최대{" "}
              {n(Math.max(...values.filter((x): x is number => x != null)))}
            </b>
            <small>{when(list.at(-1)?.at)}</small>
          </div>
        </div>
      ) : (
        <Empty>
          {show ? "선택한 데모 장비의 지표가 없습니다. 장비를 다시 수집하세요." :
            "이 장비의 선택한 지표가 없습니다. 수집 지원 여부와 API 권한을 확인하세요."}
        </Empty>
      )}
    </div>
  );
}
function Reports({ state, live, goMap }: Props) {
  const show = isShow(state);
  const [format, setFormat] = useState("prom");
  const { id, q, filters } = useSelection(state);
  const [sort, setSort] = useState<"sessions" | "rxMbps" | "txMbps" | "down">(
    "sessions",
  );
  const [copied, setCopied] = useState("");
  const relevant = entries(state, q, id),
    services = relevant.map((x) => x.s),
    by = new Map(services.map((s) => [s.id, s]));
  const rows = report({ ...state, services }).sort(
    (a, b) => (b[sort] ?? -1) - (a[sort] ?? -1),
  );
  const measured = rows.filter((x) => x.sessions != null);
  const source = live ? "live" : "demo";
  const jsonOutput = () => JSON.stringify({ source, generatedAt: state.fetchedAt, services: rows }, null, 2);
  const promOutput = () => prometheus(rows);
  const csvRows = [
    [
      "장비",
      "벤더",
      "HA",
      "장비 상태",
      "서비스",
      "VIP",
      "Port",
      "그룹",
      "정상 활성",
      "장애",
      "DIS",
      "미확인",
      "현재 연결",
      "수신 Mbps",
      "송신 Mbps",
      "최근 기록",
    ],
    ...rows.map((r) => [
      r.device,
      r.vendor,
      r.role,
      r.status,
      r.service,
      r.vip,
      r.port,
      r.group,
      r.up,
      r.down,
      r.disabled,
      r.unknown,
      r.sessions,
      r.rxMbps,
      r.txMbps,
      r.at,
    ]),
  ];
  return (
    <>
      <Stats
        items={[
          ["서비스", rows.length],
          ["정상 활성 멤버", rows.reduce((t, r) => t + r.up, 0), "green"],
          ["장애 멤버", rows.reduce((t, r) => t + r.down, 0), "red"],
          ["세션 수집 범위", measured.length + " / " + rows.length, "blue"],
        ]}
      />
      {(live || show) && (
        <Trend
          show={show}
          devices={state.devices.filter(
            (d) => !d.restricted && (!id || id === d.id),
          )}
        />
      )}
      <section className="panel">
        <div className="op-head">
          <div>
            <h2>서비스별 성능</h2>
            <p>마지막 관측값 · 미수집 값은 — 로 표시합니다.</p>
          </div>
          {filters}
        </div>
        <div className="op-head op-filter">
          <select
            aria-label="정렬 기준"
            value={sort}
            onChange={(e) => setSort(e.target.value as typeof sort)}
          >
            <option value="sessions">세션 많은 순</option>
            <option value="down">장애 많은 순</option>
            <option value="rxMbps">수신 많은 순</option>
            <option value="txMbps">송신 많은 순</option>
          </select>
          <div className="op-tools">
            <button
              className="btn compact"
              disabled={!rows.length}
              onClick={() => csv("services-" + source, csvRows)}
            >
              <Download size={15} />
              CSV
            </button>
            <button
              className="btn compact"
              disabled={!rows.length}
              onClick={() =>
                file(
                  source + ".json",
                  jsonOutput(),
                  "application/json",
                )
              }
            >
              JSON
            </button>
            <button
              className="btn compact"
              disabled={!rows.length}
              onClick={() =>
                file(source + ".prom", promOutput(), "text/plain")
              }
            >
              Prometheus
            </button>
          </div>
        </div>
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>서비스 / VIP</th>
                <th>장비 / HA</th>
                <th>UP</th>
                <th>DOWN</th>
                <th>DIS</th>
                <th>미확인</th>
                <th>세션</th>
                <th>수신 Mbps</th>
                <th>송신 Mbps</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.serviceId}>
                  <td>
                    <button
                      className="op-link"
                      onClick={() => goMap(by.get(r.serviceId)!)}
                    >
                      <b>{r.service}</b>
                      <small>{endpoint(r.vip, r.port)}</small>
                    </button>
                  </td>
                  <td>
                    {r.device}
                    <small>
                      {r.role}
                      {r.status === "healthy"
                        ? ""
                        : " · " +
                          ({
                            warning: "주의",
                            offline: "연결 끊김",
                            stale: "수집 지연",
                            pending: "연결 대기",
                          }[r.status] || "미확인")}
                    </small>
                  </td>
                  <td className="green">{r.up}</td>
                  <td className={r.down ? "red" : ""}>{r.down}</td>
                  <td>{r.disabled}</td>
                  <td>{r.unknown}</td>
                  <td>
                    <strong>{n(r.sessions)}</strong>
                  </td>
                  <td>{n(r.rxMbps)}</td>
                  <td>{n(r.txMbps)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!rows.length && <Empty>조회할 수 있는 서비스가 없습니다.</Empty>}
        <p className="op-foot">
          F5·A10·NetScaler는 VIP 기준 연결 수와 두 수집 시점 간 평균 전송률을
          사용합니다. 하나의 VIP가 여러 그룹에 연결되면 같은 통계가 반복될 수
          있습니다. 데모 세션 수는 멤버의 합계입니다.
        </p>
      </section>
      <div className="panel op-api">
        {show ? (
          <>
            <div className="op-code">
              <h3><Radio size={17} /> 모니터링 연동 미리보기</h3>
              <div className="op-switch">
                <button aria-pressed={format === "prom"} onClick={() => setFormat("prom")}>Prometheus</button>
                <button aria-pressed={format === "json"} onClick={() => setFormat("json")}>JSON</button>
              </div>
            </div>
            <p>현재 필터에 맞는 데모 지표입니다. Prometheus는 연결 실패와 오래된 측정값을 제외합니다.</p>
            <pre className="op-output" tabIndex={0} aria-label="모니터링 내보내기 결과">
              {format === "prom" ? promOutput() : jsonOutput()}
            </pre>
          </>
        ) : (
          <>
        <h3>
          <Radio size={17} />
          모니터링 연동
        </h3>
        <p>
          로그인한 계정의 조회 범위만 반환합니다. 파일은 화면 필터를 적용하고
          API는 해당 환경 전체를 조회합니다. Prometheus 출력에서는 연결 실패와
          오래된 측정값을 제외합니다.
        </p>
        {state.account.role === "owner" && (
          <p>
            관리 PC에서 지표 파일을 자동으로 갱신하려면 새 연결 프로그램을 받고,
            보호된 폴더를 만든 후{" "}
            <code>Start.cmd --metrics-dir "C:&#92;L4Metrics"</code>로
            실행하세요. 수집할 때마다 장비별 파일을 교체합니다. 파일은 장비 전체
            정보를 포함하므로 폴더 접근을 제한하세요.
          </p>
        )}
        {state.preview ? (
          <p>권한 미리보기에서는 화면의 내보내기만 사용하세요.</p>
        ) : (
          ["json", "prom"].map((fmt) => {
            const path = "/api/monitoring?source=" + source + "&format=" + fmt;
            return (
              <div className="op-code" key={fmt}>
                <code>GET {path}</code>
                <button
                  className="text-btn"
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(
                        location.origin + path,
                      );
                      setCopied(fmt);
                    } catch {
                      setCopied("error");
                    }
                  }}
                >
                  <Copy size={14} />
                  {copied === fmt ? "복사 완료" : "주소 복사"}
                </button>
              </div>
            );
          })
        )}
        {copied === "error" && <small>주소를 선택해 직접 복사하세요.</small>}
          </>
        )}
      </div>
    </>
  );
}
export function Operations(props: Props & { page: OpsPage }) {
  return (
    <div className="ops">
      {props.page === "map" ? (
        <MapView {...props} />
      ) : props.page === "events" ? (
        <EventView {...props} />
      ) : props.page === "config" ? (
        <ConfigView {...props} />
      ) : (
        <Reports {...props} />
      )}
    </div>
  );
}
