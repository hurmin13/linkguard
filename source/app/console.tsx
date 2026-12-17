"use client";
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
  type FormEvent,
} from "react";
import {
  Moon,
  Sun,
  PanelLeft,
  ChevronsUpDown,
  Server,
  LayoutDashboard,
  Layers3,
  ShieldCheck,
  ScrollText,
  PlugZap,
  Search,
  Plus,
  Download,
  RefreshCw,
  ChevronDown,
  ChevronRight,
  X,
  Check,
  Cpu,
  Bell,
  CircleHelp,
  Menu,
  SlidersHorizontal,
  CheckCircle2,
  AlertCircle,
  Copy,
  Power,
  Eye,
  LockKeyhole,
  Users,
  Network,
  LogOut,
  TriangleAlert,
  Globe2,
  Zap,
  MoreHorizontal,
  GitFork,
  BellRing,
  ArrowRightLeft,
  FileDiff,
  HardDrive,
  Archive,
  Radio,
  ChartNoAxesCombined,
} from "lucide-react";
import { MonitorPlay } from "lucide-react";
import { ShowControls, ShowConnections } from "./show-tools";
import type * as Show from "@/lib/presentation";
import { CapturePanel } from "./capture";
import { isTarget } from "@/lib/capture";
import { Backups } from "./backups";
import { Software } from "./software";
import { DeviceAccess } from "./device-access";
import { Migration } from "./migration";
import { Operations, useWatch } from "./operations";
import { blockChange } from "@/lib/guards";
import { RelayPanel, runRelay, jsonPost, labMode } from "./relay";
import { AlteonControlPanel, groupAdmin, realOperation } from "./alteon-control-panel";
import { availability as alteonAvailability } from "@/lib/operations";
import { alteonCandidates, collectAlteon } from "@/lib/alteon";
import { AlteonDetails } from "./alteon";
import { DeviceHealth } from "./device-health";
import { AlteonPanel } from "./alteon-panel";
import { LabNotes, CoveragePanel, EventContext } from "./collection-status";
import { AlteonNetwork } from "./alteon-network";
import { scopedLive, roleLabel } from "@/lib/alteon";
import { F5TenantPanel } from "./f5-tenants";
import { F5ControlPanel } from "./f5-control-panel";
import { F5NetworkDetails, F5NetworkCompare } from "./f5-network";
import { Overview, Mark, Logo, vendorLabel } from "./overview";
import { canOperate } from "@/lib/policy";
import type {
  Account,
  Audit,
  Device,
  Member,
  Scope,
  Service,
  State,
} from "@/lib/types";

type Page =
  | "dashboard"
  | "map"
  | "events"
  | "report"
  | "capture"
  | "backups"
  | "software"
  | "migration"
  | "config"
  | "devices"
  | "services"
  | "accounts"
  | "audit"
  | "integrations";
const nav = [
  { id: "dashboard", label: "통합 대시보드", icon: LayoutDashboard },
  { id: "devices", label: "장비 관리", icon: Server },
  { id: "services", label: "서비스 · 서버", icon: Layers3 },
  { id: "map", label: "서비스 맵", icon: GitFork },
  { id: "events", label: "이벤트 센터", icon: BellRing },
  { id: "capture", label: "패킷 캡처", icon: Radio },
  { id: "report", label: "운영 리포트", icon: ChartNoAxesCombined },
  { id: "config", label: "구성 비교", icon: FileDiff },
  { id: "backups", label: "구성 자동 백업", icon: Archive },
  { id: "software", label: "OS 통합 관리", icon: HardDrive },
  { id: "migration", label: "마이그레이션", icon: ArrowRightLeft },
  { id: "accounts", label: "계정 및 권한", icon: ShieldCheck },
  { id: "audit", label: "변경 이력", icon: ScrollText },
  { id: "integrations", label: "장비 연결", icon: PlugZap },
] as const;
const titles = Object.fromEntries(
  nav.map((item) => [item.id, item.label]),
) as Record<Page, string>;
const roleName = { owner: "총괄 관리자", operator: "운영자", viewer: "조회자" };
const num = (n: number | null) => (n == null ? "—" : n.toLocaleString("ko-KR"));
const date = (v: string) =>
  new Date(v).toLocaleString("ko-KR", {
    timeZone: "Asia/Seoul",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
function Vendor({ name, full = false }: { name: string; full?: boolean }) {
  return (
    <span className="vendor-wrap">
      <Mark name={name} standalone={!full} />
      {full && <span>{vendorLabel(name)}</span>}
    </span>
  );
}
function Badge({ status }: { status: string }) {
  const map: Record<string, [string, string]> = {
    healthy: ["정상", "green"],
    collected: ["수집 성공", "green"],
    linksDown: ["수집 성공 · 링크 주의", "amber"],
    warning: ["주의", "amber"],
    offline: ["연결 끊김", "red"],
    serviceDown: ["정상 활성 없음", "red"],
    stale: ["수집 지연", "amber"],
    unknown: ["미확인", "gray"],
    pending: ["연결 대기", "gray"],
    up: ["정상", "green"],
    down: ["장애", "red"],
    enabled: ["활성", "green"],
    disabled: ["비활성", "gray"],
  };
  const [label, tone] = map[status] || [status, "gray"];
  return (
    <span className={`badge ${tone}`}>
      <span className="dot" />
      {label}
    </span>
  );
}
function DeviceBadge({ device }: { device: Device }) {
  if (device.f5 && device.status === "healthy")
    return <Badge status={device.f5.incomplete ? "warning" : "collected"} />;
  if (device.status !== "healthy" || !device.alteon)
    return <Badge status={device.status} />;
  const down = [device.alteon.ports, device.alteon.interfaces].some(
    (x) => x && x.total > 0 && x.down === x.total,
  );
  return <Badge status={down ? "linksDown" : "collected"} />;
}

const liveAlteon = (d?: Device) => d?.vendor === "Alteon" && d.source === "live";
const recentSnapshot = (d: Device) => d.status === "healthy" && !d.stale && !d.error;

function alteonServiceStatus(members: Member[]) {
  if (!members.length) return "unknown";
  const states = new Set(members.map(alteonAvailability));
  if (states.has("up")) return states.has("down") || states.has("unknown") ? "warning" : "healthy";
  if (states.has("unknown")) return "unknown";
  return states.has("down") ? "offline" : "disabled";
}

function counts(labels: string[]) {
  const totals = new Map<string, number>();
  for (const label of labels) totals.set(label, (totals.get(label) ?? 0) + 1);
  return ["ENA", "DIS", "미확인", "미수집"]
    .filter(label => totals.has(label))
    .map(label => label + " " + totals.get(label))
    .join(" · ");
}

function AlteonMembers({ device, members }: { device: Device; members: Member[] }) {
  if (!members.length) return <span className="muted">서버 매핑 없음</span>;
  const states = members.map(alteonAvailability);
  const confirmed = states.filter(s => s === "up").length;
  const recent = recentSnapshot(device);
  return (
    <>
      <div className="server-bars">
        {members.map((m, i) => (
          <i key={m.id}
            title={`${m.name} · ${m.ip}:${m.port} · 그룹 관리 ${groupAdmin(m.enabled)} · Real 운영 ${realOperation(m.operReal)} · Health ${m.health}`}
            className={!recent ? "unknown" : states[i] === "up" ? "" : states[i]} />
        ))}
      </div>
      <div>그룹 관리 {counts(members.map(m => groupAdmin(m.enabled)))}</div>
      <div>Real 운영 {counts(members.map(m => realOperation(m.operReal)))}</div>
      <small className="muted">
        {!recent ? "이전 수집본" : states.includes("unknown") && !confirmed
          ? "정상 활성 수 미확인"
          : `정상 활성 ${confirmed} / ${members.length}${states.includes("unknown") ? " · 일부 미확인" : ""}`}
      </small>
    </>
  );
}

function Empty({
  title = "표시할 항목이 없습니다",
  text = "검색 조건이나 할당된 관리 범위를 확인해 주세요.",
}: {
  title?: string;
  text?: string;
}) {
  return (
    <div className="empty">
      <Layers3 size={30} />
      <strong>{title}</strong>
      <p>{text}</p>
    </div>
  );
}
function Modal({
  title,
  subtitle,
  children,
  onClose,
  drawer = false,
}: {
  title: string;
  subtitle?: string;
  children: ReactNode;
  onClose: () => void;
  drawer?: boolean;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const before = document.activeElement as HTMLElement;
    const el = ref.current;
    el?.focus();
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
      if (e.key === "Tab") {
        const items = el?.querySelectorAll<HTMLElement>(
          "button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), a[href]",
        );
        if (!items?.length) return;
        const first = items[0],
          last = items[items.length - 1];
        if (
          e.shiftKey &&
          (document.activeElement === first || document.activeElement === el)
        ) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener("keydown", key);
    const overflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", key);
      document.body.style.overflow = overflow;
      before?.focus();
    };
  }, [onClose]);
  return (
    <div
      className={`overlay ${drawer ? "drawer-overlay" : ""}`}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className={`modal ${drawer ? "drawer" : ""}`}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        tabIndex={-1}
        ref={ref}
      >
        <div className="modal-head">
          <div>
            <h2>{title}</h2>
            {subtitle && <p>{subtitle}</p>}
          </div>
          <button className="icon-btn" aria-label="닫기" onClick={onClose}>
            <X size={21} />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}
function AccountForm({
  account,
  state,
  onSave,
  busy,
}: {
  account?: Account;
  state: State;
  onSave: (b: unknown) => void;
  busy: boolean;
}) {
  const demoForm=state.account.id.startsWith("show-");
  const [name, setName] = useState(account?.name || (demoForm?"시연 운영자":"")),
    [email, setEmail] = useState(account?.email || (demoForm?"ops"+(state.accounts.length+1)+"@example.com":"")),
    [role, setRole] = useState(
      account?.role === "viewer" ? "viewer" : "operator",
    ),
    [active, setActive] = useState(account ? !!account.active : true),
    [scope, setScope] = useState<Scope>(
      account?.scope || { all: false, devices: demoForm?["d1"]:[], services: [] },
    );
  const allowedDevices = state.devices.filter(
    (d) => !account?.demo || d.source === "demo",
  );
  const allowedServices = state.services.filter((s) =>
    allowedDevices.some((d) => d.id === s.deviceId),
  );
  const toggle = (kind: "devices" | "services", id: string) =>
    setScope({
      ...scope,
      [kind]: scope[kind].includes(id)
        ? scope[kind].filter((x) => x !== id)
        : [...scope[kind], id],
    });
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        const clean = {
          ...scope,
          devices: scope.devices.filter((id) =>
            allowedDevices.some((d) => d.id === id),
          ),
          services: scope.services.filter((id) =>
            allowedServices.some((s) => s.id === id),
          ),
        };
        onSave({ id: account?.id, name, email, role, scope: clean, active });
      }}
    >
      <div className="modal-body">
        <div className="form-grid">
          <label>
            담당자 이름
            <input
              required
              maxLength={60}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="예: 서울 DC 운영 담당자"
            />
          </label>
          <label>
            로그인 이메일
            <input
              required
              type="email"
              disabled={!!account}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="name@company.com"
            />
          </label>
        </div>
        <label className="field-label">역할</label>
        <div className="role-options">
          {["operator", "viewer"].map((r) => (
            <button
              type="button"
              key={r}
              className={role === r ? "active" : ""}
              onClick={() => setRole(r)}
            >
              {r === "operator" ? <Power size={20} /> : <Eye size={20} />}
              <span>
                <strong>{r === "operator" ? "운영자" : "조회자"}</strong>
                <small>
                  {r === "operator"
                    ? "조회 및 서버 ena/dis"
                    : "구성·상태 조회만 가능"}
                </small>
              </span>
              {role === r && <CheckCircle2 size={18} />}
            </button>
          ))}
        </div>
        <div className="scope-head">
          <label className="field-label">관리 범위</label>
          <label className="check">
            <input
              type="checkbox"
              checked={scope.all}
              onChange={(e) => setScope({ ...scope, all: e.target.checked })}
            />
            전체 장비 및 서비스
          </label>
        </div>
        {!scope.all && (
          <div className="scope-box">
            <div>
              <strong>장비 단위</strong>
              {allowedDevices.map((d) => (
                <label className="check" key={d.id}>
                  <input
                    type="checkbox"
                    checked={scope.devices.includes(d.id)}
                    onChange={() => toggle("devices", d.id)}
                  />
                  <span>
                    {d.name}
                    <small>
                      {d.source === "demo" ? "데모" : "실장비"} · {d.zone} ·{" "}
                      {d.vendor}
                    </small>
                  </span>
                </label>
              ))}
            </div>
            <div>
              <strong>서비스 단위</strong>
              {allowedServices.map((s) => (
                <label className="check" key={s.id}>
                  <input
                    type="checkbox"
                    checked={
                      scope.devices.includes(s.deviceId) ||
                      scope.services.includes(s.id)
                    }
                    disabled={scope.devices.includes(s.deviceId)}
                    onChange={() => toggle("services", s.id)}
                  />
                  <span>
                    {s.name}
                    <small>
                      {allowedDevices.find((d) => d.id === s.deviceId)?.name} ·{" "}
                      {s.vip}:{s.port}
                    </small>
                  </span>
                </label>
              ))}
            </div>
          </div>
        )}
        <label className="check account-active">
          <input
            type="checkbox"
            checked={active}
            onChange={(e) => setActive(e.target.checked)}
          />
          계정 사용 허용
        </label>
        <p className="form-note">
          <LockKeyhole size={15} />
          {demoForm ? "예시 계정으로 관리 범위와 역할을 시험합니다. 이메일은 전송되지 않습니다." : "등록한 이메일로 로그인하면 권한이 연결됩니다. 현재 사이트는 소유자 전용이며, 다른 사용자의 접속에는 별도 사이트 접근 권한이 필요합니다."}
        </p>
      </div>
      <div className="modal-footer">
        <span>권한 변경은 즉시 적용됩니다.</span>
        <button className="btn primary" disabled={busy}>
          {busy ? "저장 중…" : "권한 저장"}
        </button>
      </div>
    </form>
  );
}
function DeviceForm({
  onSave,
  busy,
  sequence,
}: {
  sequence?: number;
  onSave: (b: unknown) => void;
  busy: boolean;
}) {
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        onSave(Object.fromEntries(new FormData(e.currentTarget)));
      }}
    >
      <div className="modal-body">
        <div className="notice">
          <PlugZap size={18} />
          <p>
            {sequence ? "예제 장비를 등록하고 장비 연결에서 모의 수집을 실행하세요. 실장비 정보나 비밀번호는 입력하지 마세요." : "등록 후 장비별 연결 파일을 발급하세요. 계정과 비밀번호는 관리 PC의 연결 프로그램에만 입력합니다. F5는 BIG-IP 테넌트의 관리 IP를 사용하세요. F5OS 플랫폼 관리 IP는 별도로 관리합니다."}
          </p>
        </div>
        <div className="form-grid">
          {[
            ["name", "장비 이름", "SEOUL-L4-03"],
            ["mgmtIp", "관리 IP 또는 DNS 이름", "adc01.example.com"],
          ].map(([name, label, placeholder]) => (
            <label key={name}>
              {label}
              <input
                name={name}
                required
                maxLength={80}
                placeholder={placeholder}
                defaultValue={sequence ? (name==="name"?"SEOUL-F5-"+sequence:"192.0.2."+sequence) : ""}
              />
            </label>
          ))}
          <label>
            벤더
            <select name="vendor">
              <option>F5</option>
              <option value="Alteon">{vendorLabel("Alteon")}</option>
              <option value="A10">{vendorLabel("A10")}</option>
              <option>NetScaler</option>
              <option>기타</option>
            </select>
          </label>
          <label>
            모델
            <input name="model" defaultValue={sequence?"r10600":""} required maxLength={80} placeholder="r10600" />
          </label>
          <label>
            설치 위치
            <input name="zone" defaultValue={sequence?"서울 DC":""} required maxLength={80} placeholder="서울 DC" />
          </label>
          <label>
            고객사 / 조직
            <input
              name="organization" defaultValue={sequence?"플랫폼 사업부":""}
              required
              maxLength={80}
              placeholder="플랫폼 사업부"
            />
          </label>
        </div>
      </div>
      <div className="modal-footer">
        <span>장비 등록 후 연결 화면으로 이동합니다.</span>
        <button className="btn primary" disabled={busy}>
          {busy ? "등록 중…" : "장비 등록"}
        </button>
      </div>
    </form>
  );
}

export default function Console({show}: { show?: typeof Show } = {}) {
  const stage=!!show;
  const session=useRef<State|null>(null);
  if (show && !session.current) session.current=show.createShow();

  const [all, setState] = useState<State | null>(null),
    [captureDevice, setCaptureDevice] = useState(""),
    [migrationDevice, setMigrationDevice] = useState(""),
    [page, setPage] = useState<Page>("dashboard"),
    [loading, setLoading] = useState(true),
    [error, setError] = useState(""),
    [authError, setAuthError] = useState(false),
    [search, setSearch] = useState(""),
    [vendor, setVendor] = useState("전체 벤더"),
    [status, setStatus] = useState("전체 상태"),
    [zone, setZone] = useState("전체 위치"),
    [demo, setDemo] = useState(""),
    [mobile, setMobile] = useState(false),
    [modal, setModal] = useState<{ type: string; item?: unknown } | null>(null),
    [busy, setBusy] = useState(false),
    [reason, setReason] = useState(""),
    [toast, setToast] = useState("");
  const [intervalMinutes, setMinutes] = useState(0);
  const [compact, setCompact] = useState(false),
    [dark, setDark] = useState(false),
    [scope, setScope] = useState<"live" | "demo" | null>(null),
    [issue, setIssue] = useState(false);
  useEffect(() => {
    if (!all || busy || loading || modal) return;
    const next = all.devices
      .filter((d) => d.source === "live" && d.checkedAt && !d.stale)
      .map((d) => Date.parse(d.checkedAt!) + 300000);
    if (!next.length) return;
    const timer = setTimeout(
      () =>
        setState((prev) =>
          prev
            ? {
                ...prev,
                devices: prev.devices.map((d) =>
                  d.source === "live" &&
                  d.checkedAt &&
                  Date.parse(d.checkedAt) + 300000 <= Date.now()
                    ? {
                        ...d,
                        stale: true,
                        status: d.error ? "offline" : "stale",
                      }
                    : d,
                ),
              }
            : prev,
        ),
      Math.max(500, Math.min(...next) - Date.now() + 100),
    );
    return () => clearTimeout(timer);
  }, [all, busy, loading, modal]);
  const globalInput = useRef<HTMLInputElement>(null);
  const real = all?.devices.filter((d) => d.source !== "demo") || [];
  const isLive = !stage && (scope ? scope === "live" : real.length > 0);
  const [viewTarget, setViewTarget] = useState("");
  const canFocus = isLive && ["dashboard","devices","services","map","events","config","report","software","migration","audit"].includes(page);
  const focus = canFocus ? viewTarget : "";
  const chosen = scopedLive(real, focus);
  const tenantFocus = focus==="f5" || focus.startsWith("f5/");
  const subset =
    all?.devices.filter((d) =>
      isLive ? chosen.includes(d) : d.source === "demo",
    ) || [];
  const serviceSet =
    all?.services.filter((s) => subset.some((d) => d.id === s.deviceId)) || [];
  const serviceIds = new Set(serviceSet.map((s) => s.id));
  const state = all
    ? {
        ...all,
        devices: subset,
        audits: page === "audit" && focus ? all.audits.filter(a => subset.some(d => d.id === a.deviceId)) : all.audits,
        services: serviceSet,
        members: all.members.filter((m) => serviceIds.has(m.serviceId)),
      }
    : null;
  useEffect(() => {
    try { setDark(stage || localStorage.getItem("l4-mode") === "dark"); } catch { setDark(stage); }
    const key = (e: KeyboardEvent) => {
      if (
        !document.querySelector('[role="dialog"]') &&
        (e.metaKey || e.ctrlKey) &&
        e.key.toLowerCase() === "k"
      ) {
        e.preventDefault();
        globalInput.current?.focus();
      }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  const requestVersion = useRef(0),
    demoRef = useRef("");
  const close = useCallback(() => {
    if (!busy) setModal(null);
  }, [busy]);
  const load = useCallback(async (preview?: string) => {
    if (show) {
      const next=show.viewShow(session.current!, preview ?? demoRef.current);
      const copy={...next,fetchedAt:new Date().toISOString()};
      setState(copy);
      setLoading(false);
      return copy;
    }
    const current = ++requestVersion.current;
    const p = preview === undefined ? demoRef.current : preview;
    setLoading(true);
    try {
      const r = await fetch("/api/state", {
        headers: p ? { "x-demo-account": p } : {},
        cache: "no-store",
      });
      const body = (await r.json()) as State & { error?: string };
      if (current !== requestVersion.current) return;
      if (!r.ok) {
        setAuthError(r.status === 401);
        throw new Error(body.error || "데이터 조회 실패");
      }
      setState(body);
      setError("");
      setAuthError(false);
      return body;
    } catch (e) {
      if (current === requestVersion.current) {
        setError(e instanceof Error ? e.message : "데이터 조회 실패");
        setState(null);
      }
    } finally {
      if (current === requestVersion.current) setLoading(false);
    }
  }, [show]);
  const simulate=useCallback((path:string,body:unknown)=>{
    if(!show || !session.current) throw new Error("발표 화면에서만 사용할 수 있습니다.");
    const actor=show.viewShow(session.current,demoRef.current).account;
    const result=show.changeShow(session.current,path,body,actor);
    session.current=result.next;
    setState(show.viewShow(result.next,demoRef.current));
    return result;
  },[show]);
  useEffect(()=>{
    if (!show) return;
    const log=(event:Event)=>{
      try { simulate("/demo/log",(event as CustomEvent).detail) }
      catch { setIssue(true);setToast("모의 작업을 기록하지 못했습니다."); }
    };
    window.addEventListener("l4-show-log",log);
    return ()=>window.removeEventListener("l4-show-log",log);
  },[show,simulate]);
  useEffect(() => {
    load();
  }, [load]);
  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(""), 4200);
    return () => clearTimeout(timer);
  }, [toast]);
  const navigate = (p: Page) => {
    setPage(p);
    if (p !== "capture") setCaptureDevice("");
    if (p !== "migration") setMigrationDevice("");
    window.scrollTo(0, 0);
    setSearch("");
    setVendor("전체 벤더");
    setStatus("전체 상태");
    setZone("전체 위치");
    setMobile(false);
    setModal(null);
  };
  const preview = (value: string) => {
    setViewTarget("");
    setLabOnly(true);
    demoRef.current = value;
    setMinutes(0);
    setDemo(value);
    setScope(null);
    navigate("dashboard");
    setState(null);
    load(value);
  };
  const act = async (fn: () => Promise<string>, done?: () => void) => {
    if (busy) return;
    setBusy(true);
    setIssue(false);
    setToast("");
    const f5Target = modal?.type === "f5Control" ? modal.item as Member : null;
    let completed = "";
    try {
      const message = await fn();
      setModal(null);
      done?.();
      if (f5Target) {
        completed = message;
        setToast("장비 응답을 받았습니다. 웹 저장본의 멤버 상태를 확인하고 있습니다.");
      } else setToast(message);
    } catch (e) {
      setIssue(true);
      setToast(e instanceof Error ? e.message : "요청을 완료하지 못했습니다.");
      if (modal?.type === "member" && (modal.item as Member).id.includes("/"))
        setModal(null);
    } finally {
      const refreshed = await load();
      if (completed && f5Target) {
        const updated = refreshed?.members.find(m => m.id === f5Target.id);
        const dev = refreshed?.devices.find(d => d.id === f5Target.id.split("/")[0]);
        if (dev?.vendor === "F5" && !dev.error && !dev.stale && updated &&
            updated.revision > f5Target.revision && updated.f5Path === f5Target.f5Path &&
            updated.serviceId === f5Target.serviceId && updated.enabled === 1 - f5Target.enabled) {
          setToast(completed);
        } else {
          setIssue(true);
          setToast("장비 응답 후 웹 저장본 확인이 지연됩니다. 재전송하지 말고 저장된 데이터를 새로고침하세요.");
        }
      }
      setBusy(false);
    }
  };
  const mutate = (path: string, body: unknown) => {
    if (show) {
      try {
        const {next,message}=simulate(path,body);
        setIssue(false);setToast(message);setModal(null);
        if(path==="/api/devices") navigate("integrations");
        if(path==="/api/members"){
          const id=(body as {id:string}).id;
          const sid=next.members.find(m=>m.id===id)?.serviceId;
          const svc=next.services.find(s=>s.id===sid);
          if(svc) setModal({type:"service",item:svc});
        }
      } catch (err) {
        setIssue(true);setToast(err instanceof Error?err.message:"모의 작업을 적용하지 못했습니다.");
      }
      return;
    }
    return act(
      async () => {
        const r = await jsonPost(path, body, demoRef.current);
        return r.message || "변경 사항을 저장했습니다.";
      },
      () => {
        if (path === "/api/devices") {
          setScope("live");
          navigate("integrations");
        }
      },
    );
  };
  const paused = useRef(new Set<string>());
  const [labOnly, setLabOnly] = useState(true);
  const track = (id: string, ok: boolean) => {
    if (ok) paused.current.delete(id);
    else paused.current.add(id);
  };
  const sync = (d: Device) => act(async () => {
    try {
      const message = await runRelay(d);
      track(d.id, true);
      return message;
    } catch (e) {
      track(d.id, false);
      throw e;
    }
  });
  const paired = chosen.filter((d) => d.paired);
  // Losing the last paired Alteon must never widen a timer to other vendors.
  const useLab = labOnly || !!focus;
  const collectAll = async (automatic = false) => {
    if (stage) { mutate("/demo/collect", {}); return; }
    if (busy || loading || modal || all?.account.role !== "owner" || !isLive)
      return;
    if (tenantFocus) {
      if (!automatic) navigate("integrations");
      return;
    }
    const targets = (useLab ? alteonCandidates(paired) : paired).filter(
      (d) => !d.busy && !(automatic && (paused.current.has(d.id) || d.error)),
    );
    if (!targets.length) {
      if (automatic) setMinutes(0);
      setToast("수집할 장비가 없습니다. 연결 상태를 확인한 뒤 직접 수집하세요.");
      await load();
      return;
    }
    setBusy(true);
    const failures: string[] = [];
    try {
      if (useLab) {
        const results = await collectAlteon(targets, labMode, (d) => runRelay(d));
        for (const r of results) {
          track(r.id, r.ok);
          if (!r.ok) failures.push(targets.find((d) => d.id === r.id)?.name + " · " + r.message);
        }
      } else for (const d of targets) {
        try {
          await runRelay(d);
          track(d.id, true);
        } catch (e) {
          track(d.id, false);
          failures.push(
            d.name + " · " + (e instanceof Error ? e.message : "수집 실패"),
          );
        }
      }
      setIssue(!!failures.length);
      setToast(
        failures.length
          ? "수집 실패 " + failures.length + "대 · " + failures[0]
          : targets.length + "대의 장비 구성을 수집했습니다.",
      );
      if (failures.length === targets.length) setMinutes(0);
      await load();
    } finally {
      setBusy(false);
    }
  };
  const onTimer = useRef(collectAll);
  useEffect(() => {
    onTimer.current = collectAll;
  });
  useEffect(() => {
    if (
      !intervalMinutes ||
      !isLive ||
      !["dashboard", "events", "report", "map"].includes(page) ||
      demo
    )
      return;
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void onTimer.current(true);
    }, intervalMinutes * 60000);
    return () => clearInterval(timer);
  }, [intervalMinutes, isLive, page, demo]);

  const sourceSwitch = (live: boolean) => {
    if (stage) return;
    setViewTarget("");
    setLabOnly(true);
    setMinutes(0);
    setScope(live ? "live" : "demo");
    setSearch("");
    setVendor("전체 벤더");
    setStatus("전체 상태");
    setZone("전체 위치");
  };
  const download = (type: "devices" | "services" | "audit") => {
    if (!state) return;
    let rows: unknown[][] = [];
    if (type === "devices")
      rows = [
        ["장비명", "벤더", "모델", "관리 IP", "위치", "조직", "상태", "데이터"],
        ...filteredDevices.map((d) => [
          d.name,
          d.vendor,
          d.model,
          d.mgmtIp,
          d.zone,
          d.organization,
          d.status,
          d.source,
        ]),
      ];
    if (type === "services") {
      const devices = new Map(state.devices.map(d => [d.id, d]));
      const includeAlteon = filteredServices.some(s => liveAlteon(devices.get(s.deviceId)));
      const includeF5 = filteredServices.some(s=>!!devices.get(s.deviceId)?.f5);
      rows = [
        [
          "장비명",
          "벤더",
          "서비스",
          "VIP",
          "VPort",
          "서버 그룹",
          "서버명",
          "Real IP",
          "Real Port",
          includeAlteon ? "관리 상태 (Alteon 그룹 관리)" : "관리 상태",
          "Health",
          "데이터",
          ...(includeF5 ? ["호스트명", "Pool 멤버 경로","F5 session","F5 state","Pool 모니터","Pool 멤버 수","F5 수집 시각 (UTC)"] : []),
          ...(includeAlteon ? ["Real 운영", "Real 후보 설정", "그룹 동작", "수집 상태", "수집 시각 (UTC)"] : []),
        ],
        ...filteredServices.flatMap((s) => {
          const d = devices.get(s.deviceId);
          return (byService.get(s.id) || []).map((m) => {
            const row = [
              d?.name, d?.vendor, s.name, s.vip, s.port, s.group || "",
              m.name, m.ip, m.port, groupAdmin(m.enabled), m.health, d?.source,
              ...(includeF5 ? d?.f5 ? [d.f5.hostname,m.f5Path??"미수집",m.f5Session??"미수집",
                m.f5State??"미수집",s.f5Monitor??"미수집",s.f5PoolSize??"미수집",d.checkedAt??""] :
                ["","","","","","",""] : []),
            ];
            if (!includeAlteon) return row;
            if (!d || !liveAlteon(d)) return [...row, "", "", "", "", ""];
            return [
              ...row, realOperation(m.operReal), m.realAdmin ?? "미수집", m.groupRuntime ?? "미수집",
              recentSnapshot(d) ? "최근 수집본" : "이전 수집본", d.checkedAt ?? "",
            ];
          });
        }),
      ];
    }
    if (type === "audit")
      rows = [
        [
          "시간(KST)",
          "작업자",
          "작업",
          "대상",
          "변경 전",
          "변경 후",
          "작업 사유",
          "결과",
        ],
        ...filteredAudits.map((a) => [
          date(a.at),
          a.actor,
          a.action,
          a.target,
          a.before,
          a.after,
          a.reason,
          a.result,
        ]),
      ];
    const csv =
      "\ufeff" +
      rows
        .map((r) =>
          r
            .map((v) => {
              let s = String(v ?? "");
              if (/^[\s]*[=+\-@]/.test(s)) s = "'" + s;
              return '"' + s.replaceAll('"', '""') + '"';
            })
            .join(","),
        )
        .join("\r\n");
    const url = URL.createObjectURL(
      new Blob([csv], { type: "text/csv;charset=utf-8;" }),
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = `L4_Unify_${type}_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    setIssue(false);
    setToast("CSV 파일을 내보냈습니다.");
  };
  const q = search.toLowerCase().trim();
  const filteredDevices = (state?.devices || []).filter(
    (d) =>
      (vendor === "전체 벤더" || d.vendor === vendor) &&
      (status === "전체 상태" || d.status === status) &&
      (zone === "전체 위치" || d.zone === zone) &&
      `${d.name} ${d.alteon?.hostname || d.f5?.hostname || ""} ${d.mgmtIp} ${vendorLabel(d.vendor)} ${d.organization}`
        .toLowerCase()
        .includes(q),
  );
  const byService = new Map<string, Member[]>();
  for (const m of state?.members || []) {
    const group = byService.get(m.serviceId) || [];
    group.push(m);
    byService.set(m.serviceId, group);
  }
  const serviceStatus = (s: Service) => {
    const d = state?.devices.find(d => d.id === s.deviceId);
    const ms = byService.get(s.id) || [];
    if (d && liveAlteon(d)) return recentSnapshot(d) ? alteonServiceStatus(ms) : "unknown";
    if (d?.f5 && (d.f5.incomplete || (s.f5PoolSize!=null && s.f5PoolSize!==ms.length))) return "unknown";
    if (d && d.source !== "demo" && d.status !== "healthy") return "unknown";
    if (
      !ms.length ||
      ms.every((m) => m.health === "unknown" || m.enabled === -1)
    )
      return "unknown";
    return ms.some((m) => m.enabled === 1 && m.health === "up")
      ? ms.some((m) => m.enabled === 1 && m.health !== "up")
        ? "warning"
        : "healthy"
      : "offline";
  };
  const filteredServices = (state?.services || []).filter((s) => {
    const d = state?.devices.find((d) => d.id === s.deviceId);
    return (
      (vendor === "전체 벤더" || d?.vendor === vendor) &&
      (status === "전체 상태" || serviceStatus(s) === status) &&
      (zone === "전체 위치" || d?.zone === zone) &&
      `${s.name} ${s.vip}:${s.port} ${s.group || ""} ${d?.name} ${d?.f5?.hostname ?? ""} ${vendorLabel(d?.vendor ?? "")} ${(
        byService.get(s.id) || []
      )
        .map((m) => `${m.name} ${m.ip}:${m.port}`)
        .join(" ")}`
        .toLowerCase()
        .includes(q)
    );
  });
  const filteredAudits = (state?.audits || []).filter((a) =>
    `${a.actor} ${a.action} ${a.target} ${a.reason}`.toLowerCase().includes(q),
  );
  const vendors = [...new Set(state?.devices.map((d) => d.vendor))],
    zones = [...new Set(state?.devices.map((d) => d.zone))];
  const deviceTable = (items: Device[]) => (
    <div className="table-scroll">
      <table>
        <thead>
          <tr>
            <th>장비명</th>
            <th>벤더</th>
            <th>관리 주소</th>
            <th>상태</th>
            <th>HA 역할</th>
            <th>위치</th>
            <th>{isLive ? "마지막 수집" : "CPU 사용률"}</th>
            <th>{isLive ? "서비스" : "세션"}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {items.map((d) => (
            <tr
              key={d.id}
              onClick={() => setModal({ type: "device", item: d })}
              className="click-row"
            >
              <td>
                <button
                  className="name-link"
                  onClick={() => setModal({ type: "device", item: d })}
                >
                  <span className="table-device-icon">
                    <Server size={18} />
                  </span>
                  <span>
                    <strong>{d.name}</strong>
                    {d.f5 && <small>{d.f5.hostname}</small>}
                    <small>{d.alteon?.model || d.model}</small>
                  </span>
                </button>
              </td>
              <td>
                <Vendor name={d.vendor} full />
              </td>
              <td className="mono">{d.mgmtIp}</td>
              <td>
                <DeviceBadge device={d} />
              </td>
              <td>
                <span
                  className={"ha " + (roleLabel(d) === "Active" ? "active" : "")}
                >
                  {roleLabel(d)}
                </span>
              </td>
              <td>{d.zone}</td>
              <td>
                {isLive ? (
                  d.checkedAt ? (
                    date(d.checkedAt)
                  ) : (
                    "—"
                  )
                ) : d.cpu === null || d.status === "offline" ? (
                  "—"
                ) : (
                  <div className="cpu-meter">
                    <i>
                      <b
                        style={{
                          width: d.cpu + "%",
                          background: d.cpu > 70 ? "#f5a127" : undefined,
                        }}
                      />
                    </i>
                    <span>{d.cpu}%</span>
                  </div>
                )}
              </td>
              <td className="mono">
                {isLive
                  ? state?.services.filter((s) => s.deviceId === d.id).length
                  : d.restricted || d.status === "offline"
                    ? "—"
                    : num(d.connections)}
              </td>
              <td>
                <ChevronRight size={16} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {!items.length && (
        <Empty
          title={
            state?.devices.length
              ? "검색 결과가 없습니다"
              : "등록된 장비가 없습니다"
          }
          text={
            state?.devices.length
              ? "검색어나 필터를 변경해 보세요."
              : "장비 연결 메뉴에서 관리할 장비를 추가하세요."
          }
        />
      )}
    </div>
  );
  const filters = (type: "devices" | "services") => (
    <div className="filters">
      <div className="filter-search">
        <Search size={17} />
        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder={
            type === "devices"
              ? "장비명, 관리 IP 검색"
              : "서비스명, VIP, 서버 IP 검색"
          }
          aria-label="목록 검색"
        />
        {search && (
          <button
            className="icon-btn small"
            onClick={() => setSearch("")}
            aria-label="검색 초기화"
          >
            <X size={15} />
          </button>
        )}
      </div>
      <select
        aria-label="벤더 필터"
        value={vendor}
        onChange={(e) => setVendor(e.target.value)}
      >
        <option>전체 벤더</option>
        {vendors.map((v) => (
          <option key={v} value={v}>
            {vendorLabel(v)}
          </option>
        ))}
      </select>
      <select
        aria-label="상태 필터"
        value={status}
        onChange={(e) => setStatus(e.target.value)}
      >
        <option>전체 상태</option>
        <option value="healthy">정상</option>
        <option value="warning">주의</option>
        {type === "services" && state?.devices.some(liveAlteon) && (
          <option value="disabled">비활성</option>
        )}
        <option value="unknown">미확인</option>
        <option value="offline">{type==="services" ? "정상 활성 없음" : "연결 끊김 / 중단"}</option>
        {type === "devices" && (
          <>
            <option value="pending">연결 대기</option>
            <option value="stale">수집 지연</option>
          </>
        )}
      </select>
      <select
        aria-label="위치 필터"
        value={zone}
        onChange={(e) => setZone(e.target.value)}
      >
        <option>전체 위치</option>
        {zones.map((z) => (
          <option key={z}>{z}</option>
        ))}
      </select>
      <button
        className="icon-btn"
        title="필터 초기화"
        aria-label="필터 초기화"
        onClick={() => {
          setSearch("");
          setVendor("전체 벤더");
          setStatus("전체 상태");
          setZone("전체 위치");
        }}
      >
        <SlidersHorizontal size={18} />
      </button>
    </div>
  );
  const owner = state?.account.role === "owner";
  const monitor = [
    "dashboard",
    "devices",
    "services",
    "map",
    "events",
    "report",
  ].includes(page);
  const watch = useWatch(state, isLive, !!focus);
  const [mapService, setMapService] = useState("");
  useEffect(()=>{
    if(!stage) return;
    const active=document.querySelector(".stage-mode .sidebar nav button.active");
    if(active) active.scrollIntoView({block:"nearest"});
  },[stage,page]);

  const goMap = (s: Service) => {
    setMapService(s.id);
    navigate("map");
  };
  return (
    <LabNotes state={all}>
    <div
      className={
        "app-shell" + (stage?" stage-mode":"") + (compact ? " collapsed" : "") + (dark ? " dark" : "")
      }
    >
      {mobile && (
        <div className="mobile-scrim" onClick={() => setMobile(false)} />
      )}
      <aside className={"sidebar " + (mobile ? "open" : "")}>
        <button
          className="brand"
          aria-label="L4 Unify 홈"
          onClick={() => navigate("dashboard")}
        >
          <Logo />
          <span>L4 Unify</span>
        </button>
        <nav>
          {nav.map((n, i) => (
            <div key={n.id}>
              {(i === 0 || n.id === "config") && (
                <div className="nav-label">{i === 0 ? "모니터링" : "관리"}</div>
              )}
              <button
                title={n.label}
                className={page === n.id ? "active" : ""}
                onClick={() => navigate(n.id)}
              >
                <n.icon size={19} />
                <span>{n.label}</span>
                {i === 1 && state && <b>{state.devices.length}</b>}
                {n.id === "events" && watch.count > 0 && (
                  <b className="event-count">{watch.count}</b>
                )}
                {n.id === "accounts" && !owner && <LockKeyhole size={14} />}
              </button>
            </div>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <button
            className="help-link"
            title="사용 가이드"
            onClick={() => {
              setMobile(false);
              setModal({ type: "guide" });
            }}
          >
            <CircleHelp size={18} />
            <span>사용 가이드</span>
          </button>
          <div className="sidebar-user">
            <span className="avatar">
              {(all?.actualName || "관리자").slice(0, 1)}
            </span>
            <span>
              <strong>{state?.actualName || "관리자"}</strong>
              <small>{roleName[state?.account.role || "owner"]}</small>
            </span>
            {!stage && <a
              className="icon-btn"
              title="로그아웃"
              href="/signout-with-chatgpt?return_to=%2F"
              target="_top"
              aria-label="로그아웃"
            >
              <LogOut size={17} />
            </a>}
          </div>
        </div>
      </aside>
      <div className="main-shell">
        <header className="topbar">
          <div className="breadcrumb">
            <button
              className="icon-btn mobile-menu"
              aria-label="메뉴 열기"
              onClick={() => setMobile(true)}
            >
              <Menu size={22} />
            </button>
            <button
              className="icon-btn collapse-btn"
              aria-label="사이드바 접기 또는 펴기"
              onClick={() => setCompact(!compact)}
            >
              <PanelLeft size={19} />
            </button>
            <i />
            <span>{monitor || page === "capture" ? "모니터링" : "관리"}</span>
            <ChevronRight size={15} />
            <strong>{titles[page]}</strong>
          </div>
          <div className="topbar-right">
            <form
              className="global-search"
              onSubmit={(e) => {
                e.preventDefault();
                setPage("services");
                setVendor("전체 벤더");
                setStatus("전체 상태");
                setZone("전체 위치");
              }}
            >
              <Search size={17} />
              <input
                ref={globalInput}
                aria-label="통합 검색"
                placeholder="VIP, 서버 IP, 서비스 검색"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <kbd>Ctrl K</kbd>
            </form>
            <button
              className="icon-btn"
              onClick={() => {
                setDark(!dark);
                if (!stage) {try { localStorage.setItem("l4-mode", !dark ? "dark" : "light"); } catch { /* optional preference */ }}
              }}
              aria-label="색상 모드 전환"
            >
              {dark ? <Sun size={19} /> : <Moon size={19} />}
            </button>
            <button
              className="notification icon-btn"
              aria-label="알림 확인"
              onClick={() => navigate("events")}
            >
              <Bell size={20} />
              {watch.count > 0 && <i />}
            </button>
            {state?.isOwner ? (
              <select
                disabled={busy}
                className="preview-select"
                aria-label="권한 미리보기"
                value={demo}
                onChange={(e) => preview(e.target.value)}
              >
                <option value="">총괄 관리자</option>
                {state.previewOptions.map((a) => (
                  <option value={a.id} key={a.id}>
                    {a.name} 미리보기
                  </option>
                ))}
              </select>
            ) : (
              <span className="subtle">
                {state && roleName[state.account.role]}
              </span>
            )}
          </div>
        </header>
        <main>
          {stage && <ShowControls page={page} nav={nav} go={id=>navigate(id as Page)}
            busy={busy||loading||!!modal} reset={()=>window.location.reload()}/>}
          {state?.preview && (
            <div className="preview-banner">
              <Eye size={17} />
              <span>
                <strong>{state.account.name}</strong> 권한 미리보기 · 데모 전용
              </span>
              <button onClick={() => preview("")}>관리자로 돌아가기</button>
            </div>
          )}
          <div className="page-heading">
            <div className="title-row">
              <h1>{titles[page]}</h1>
              {!stage && !state?.preview && page==="dashboard" && <a className="show-entry" href="/demo.html" target="_blank" rel="noopener noreferrer"><MonitorPlay size={17}/>발표 데모</a>}
              {canFocus && (viewTarget || real.some(d => d.vendor === "Alteon" || d.f5)) && (
                <select className="source-select live l4-device-scope" aria-label="조회 장비 범위"
                  value={viewTarget} disabled={busy || loading} onChange={e => {
                    setViewTarget(e.target.value); setMinutes(0); setLabOnly(true);
                    setSearch("");setVendor("전체 벤더");setZone("전체 위치");setStatus("전체 상태");setMapService("");
                  }}>
                  <option value="">전체 실장비</option>
                  {real.some(d=>d.f5) && <option value="f5">BIG-IP 테넌트 전체</option>}
                  {real.filter(d=>d.f5).map(d=>
                    <option key={d.id} value={"f5/"+d.id}>{d.f5?.hostname} · {d.mgmtIp}</option>)}
                  {real.some(d=>d.vendor==="Alteon") && <option value="alteon">Alteon 전체</option>}
                  {real.filter(d => d.vendor==="Alteon").map(d=>
                    <option key={d.id} value={"device/"+d.id}>{d.alteon?.hostname || d.name} · {d.mgmtIp}</option>)}
                  {viewTarget && !chosen.length && <option value={viewTarget}>대상 없음</option>}
                </select>
              )}
              {!stage && state &&
                (monitor ||
                  page === "config" ||
                  page === "migration" ||
                  page === "software" ||
                  page === "capture" ||
                  page === "backups") && (
                  <select
                    className={"source-select " + (isLive ? "live" : "")}
                    aria-label="데이터 환경"
                    value={isLive ? "live" : "demo"}
                    onChange={e => {
                      if(e.target.value==="show") {window.open("/demo.html","_blank","noopener,noreferrer");return;}
                      sourceSwitch(e.target.value==="live");
                    }}
                  >
                    <option value="demo">데모</option>
                    <option value="show">발표 데모 열기</option>
                    {!state.preview && <option value="live">실장비</option>}
                  </select>
                )}
            </div>
            <div className="heading-actions">
              {state && (
                <span className="updated">
                  조회{" "}
                  {new Date(state.fetchedAt).toLocaleTimeString("ko-KR", {
                    timeZone: "Asia/Seoul",
                    hour12: false,
                  })}
                </span>
              )}
              <button
                className="btn refresh"
                aria-label="저장된 데이터 새로고침"
                title="저장된 데이터 새로고침"
                onClick={() => load()}
                disabled={loading || busy}
              >
                <RefreshCw size={16} className={loading ? "spin" : ""} />
                <span>새로고침</span>
              </button>
              {owner && (page === "dashboard" || page === "devices") && (
                <button
                  className="btn primary"
                  onClick={() =>
                    page === "dashboard"
                      ? navigate("integrations")
                      : setModal({ type: "device-new" })
                  }
                >
                  {page === "dashboard" ? (
                    <PlugZap size={17} />
                  ) : (
                    <Plus size={17} />
                  )}
                  {page === "dashboard" ? (stage?"장비 연결":"실장비 연결") : "장비 등록"}
                </button>
              )}
              {owner && page === "accounts" && (
                <button
                  className="btn primary"
                  onClick={() => setModal({ type: "account" })}
                >
                  <Plus size={16} />
                  계정 추가
                </button>
              )}
              {(page === "services" || page === "audit") && (
                <button className="btn primary" onClick={() => download(page)}>
                  <Download size={16} />
                  CSV 내보내기
                </button>
              )}
            </div>
          </div>

          {!state ? (
            <div className="panel initial-state">
              {loading ? (
                <>
                  <div className="loader" />
                  <h2>워크스페이스를 불러오는 중입니다</h2>
                  <p>장비, 서비스, 접근 권한을 확인하고 있어요.</p>
                </>
              ) : (
                <>
                  <ShieldCheck size={40} />
                  <h2>
                    {authError
                      ? "로그인이 필요합니다"
                      : "콘솔을 불러올 수 없습니다"}
                  </h2>
                  <p>{error}</p>
                  {authError ? (
                    <a
                      className="btn primary"
                      href="/signin-with-chatgpt?return_to=%2F"
                      target="_top"
                    >
                      ChatGPT로 로그인
                    </a>
                  ) : (
                    <button className="btn" onClick={() => load()}>
                      다시 시도
                    </button>
                  )}
                </>
              )}
            </div>
          ) : (
            <>
              {watch.notice && (
                <button
                  role="alert"
                  className="op-banner"
                  onClick={() => navigate("events")}
                >
                  <BellRing size={16} />
                  {watch.notice} · 이벤트 확인
                </button>
              )}
              {["dashboard", "events", "report", "map"].includes(page) &&
                isLive &&
                owner &&
                !tenantFocus && paired.length > 0 && (
                  <section className="panel timer-panel">
                    <div>
                      <strong>실장비 수집 · {useLab ? "Alteon 조회 전용" : "전체 벤더"}</strong>
                      <p>
                        관리 PC에서 연결 프로그램을 실행하세요. 자동 수집은
                        대시보드, 서비스 맵, 이벤트 센터, 운영 리포트 탭이 보일
                        때 동작합니다. 실패한 장비는 직접 수집에 성공할 때까지 자동 조회를 중지합니다.
                      </p>
                    </div>
                    <div className="connbuttons">
                      {!focus && (
                        <select aria-label="수집 범위" disabled={busy}
                          value={useLab ? "lab" : "all"}
                          onChange={(e) => { setMinutes(0); setLabOnly(e.target.value === "lab"); }}>
                          <option value="lab">Alteon · 읽기 전용</option>
                          <option value="all">전체 벤더 · 기존 중계</option>
                        </select>
                      )}
                      <select
                        aria-label="자동 수집 간격"
                        value={intervalMinutes}
                        disabled={busy}
                        onChange={(e) => setMinutes(Number(e.target.value))}
                      >
                        <option value={0}>자동 수집 끔</option>
                        <option value={1}>1분 간격</option>
                        <option value={3}>3분 간격</option>
                        <option value={5}>5분 간격</option>
                      </select>
                      <button
                        className="btn primary"
                        disabled={busy || loading || (useLab && !alteonCandidates(paired).length)}
                        onClick={() => collectAll()}
                      >
                        <RefreshCw size={16} className={busy ? "spin" : ""} />
                        {busy ? "처리 중" : useLab ? "Alteon 수집" : "전체 수집"}
                      </button>
                    </div>
                  </section>
                )}
              {isLive && page==="events" && <EventContext state={state} />}
              {isLive && page==="config" && <F5NetworkCompare state={state} />}
              {isLive && ["dashboard","devices","services"].includes(page) &&
                <F5TenantPanel state={state} open={item=>setModal({type:"device",item})}
                  connect={()=>navigate("integrations")} />}
              {isLive && ["dashboard","devices","services","report","config"].includes(page) && (
                <AlteonPanel key={page+focus+state.account.id} state={state} page={page}
                  openDevice={item => setModal({type:"device",item})}
                  openService={item => setModal({type:"service",item})}
                  goMap={goMap} connect={()=>navigate("integrations")} />
              )}
              {isLive && page==="devices" && <CoveragePanel state={state} goMap={goMap}/>}
              {page === "dashboard" && (
                <Overview
                  key={isLive ? "live" : "demo"}
                  state={state}
                  live={isLive}
                  status={serviceStatus}
                  table={deviceTable}
                  devices={(v, f) => {
                    navigate("devices");
                    if (v) setVendor(v);
                    if (f) setStatus(f);
                  }}
                  services={() => navigate("services")}
                />
              )}
              {page === "capture" && (
                <CapturePanel
                  state={state}
                  key={state.account.id + String(isLive)}
                  live={isLive}
                  initial={captureDevice}
                  connect={() => navigate("integrations")}
                />
              )}
              {page === "backups" && (
                <Backups
                  state={state}
                  key={state.account.id + String(isLive)}
                  live={isLive}
                  connect={() => navigate("integrations")}
                />
              )}
              {page === "software" && (
                <Software
                  state={state}
                  key={state.account.id + String(isLive)}
                  live={isLive}
                  busy={busy || loading}
                  refresh={async () => { await load(); }}
                  collect={collectAll}
                  collectLabel={tenantFocus ? "BIG-IP 선택 조회" : useLab ? "Alteon 수집" : "전체 수집"}
                  connect={() => navigate("integrations")}
                />
              )}
              {page === "migration" && (
                <Migration
                  key={state.account.id + String(isLive)}
                  state={state}
                  initial={migrationDevice}
                  live={isLive}
                />
              )}
              {(page === "map" ||
                page === "events" ||
                page === "config" ||
                page === "report") && (
                <Operations
                  key={page + state.account.id + String(isLive) + focus}
                  page={page}
                  state={state}
                  live={isLive}
                  busy={busy || loading}
                  openService={(s) => setModal({ type: "service", item: s })}
                  openDevice={(d) => setModal({ type: "device", item: d })}
                  goMap={goMap}
                  selected={mapService}
                  watch={watch}
                  save={async (payload) => { await mutate("/api/baseline", payload); }}
                />
              )}
              {page === "devices" && (
                <section className="panel list-panel">
                  <div className="list-toolbar">
                    <div className="inline-heading">
                      <h2>전체 장비</h2>
                      <span className="count-pill">{state.devices.length}</span>
                    </div>
                    <button
                      className="btn compact"
                      onClick={() => download("devices")}
                    >
                      <Download size={15} />
                      CSV 내보내기
                    </button>
                  </div>
                  {filters("devices")}
                  {deviceTable(filteredDevices)}
                  <div className="table-footer">
                    <span>
                      전체 {state.devices.length}대 중 {filteredDevices.length}
                      대 표시
                    </span>
                    <span>장비를 선택하면 상세 정보를 확인할 수 있습니다.</span>
                  </div>
                </section>
              )}
              {page === "services" && (
                <section className="panel list-panel">
                  <div className="list-toolbar">
                    <div className="inline-heading">
                      <h2>전체 서비스</h2>
                      <span className="count-pill">
                        {state.services.length}
                      </span>
                    </div>
                    <span className="toolbar-note">
                      <ShieldCheck size={15} />
                      {state.account.role === "viewer"
                        ? "조회 전용 계정"
                        : "할당된 서비스의 서버만 변경 가능"}
                    </span>
                  </div>
                  {filters("services")}
                  <div className="table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>서비스</th>
                          <th>VIP : Port</th>
                          <th>장비 / 벤더</th>
                          <th>상태</th>
                          <th>서버 구성</th>
                          <th>세션</th>
                          <th />
                        </tr>
                      </thead>
                      <tbody>
                        {filteredServices.map((s) => {
                          const d = state.devices.find(
                            (d) => d.id === s.deviceId,
                          )!;
                          const ms = byService.get(s.id) || [];
                          return (
                            <tr key={s.id}>
                              <td>
                                <button
                                  className="name-link"
                                  onClick={() =>
                                    setModal({ type: "service", item: s })
                                  }
                                >
                                  <span className="table-device-icon">
                                    <Layers3 size={19} />
                                  </span>
                                  <span>
                                    <strong>{s.name}</strong>
                                    <small>
                                      {s.protocol} · {s.algorithm}
                                    </small>
                                  </span>
                                </button>
                              </td>
                              <td className="mono">
                                {s.vip}
                                <span className="muted">:{s.port}</span>
                              </td>
                              <td>
                                <div className="device-cell">
                                  <Vendor name={d.vendor} />
                                  <span>
                                    {d.name}
                                    <small>{d.zone}</small>
                                  </span>
                                </div>
                              </td>
                              <td>
                                <Badge status={(liveAlteon(d) || d.f5) && serviceStatus(s)==="offline" ? "serviceDown" : serviceStatus(s)} />
                              </td>
                              <td>
                                {liveAlteon(d) ? (
                                  <AlteonMembers device={d} members={ms} />
                                ) : (
                                  <>
                                    <div className="server-bars">
                                      {ms.map((m) => (
                                        <i
                                          key={m.id}
                                          title={`${m.name}: ${m.enabled === -1 ? "미확인" : m.enabled ? "ENA" : "DIS"} / ${m.health}`}
                                          className={
                                            m.enabled === -1 ||
                                            m.health === "unknown"
                                              ? "unknown"
                                              : !m.enabled
                                                ? "disabled"
                                                : m.health === "down"
                                                  ? "down"
                                                  : ""
                                          }
                                        />
                                      ))}
                                    </div>
                                    <small className="muted">
                                      {
                                        ms.filter(
                                          (m) =>
                                            m.enabled === 1 && m.health === "up",
                                        ).length
                                      }{" "}
                                      / {ms.length} 정상 활성
                                    </small>
                                  </>
                                )}
                              </td>
                              <td className="mono">
                                {ms.every((m) => m.sessions === null)
                                  ? "—"
                                  : num(
                                      ms.reduce(
                                        (n, m) => n + (m.sessions || 0),
                                        0,
                                      ),
                                    )}
                              </td>
                              <td>
                                <button
                                  className="btn compact"
                                  onClick={() =>
                                    setModal({ type: "service", item: s })
                                  }
                                >
                                  상세 보기
                                </button>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                    {!filteredServices.length && <Empty />}
                  </div>
                  <div className="table-footer">
                    <span>
                      {filteredServices.length}개 서비스 · {tenantFocus ? "상세 보기에서 Pool 멤버 ENA/DIS와 공유 영향을 확인하세요." : "상세 보기에서 서버 상태와 제어 가능 여부를 확인하세요."}
                    </span>
                  </div>
                </section>
              )}
              {page === "accounts" &&
                (owner ? (
                  <>
                    <div className="permission-summary">
                      <ShieldCheck size={23} />
                      <div>
                        <strong>작업 권한과 관리 범위를 함께 설정하세요</strong>
                        <p>
                          운영자는 할당된 서버의 ena/dis가 가능하며, 조회자는
                          구성과 상태만 확인할 수 있습니다.
                        </p>
                      </div>
                      <span className="tiny-tag">{stage?"모의 권한 적용":"서버에서 권한 검증"}</span>
                    </div>
                    <section className="panel">
                      <div className="list-toolbar">
                        <div className="inline-heading">
                          <h2>워크스페이스 계정</h2>
                          <span className="count-pill">
                            {state.accounts.length}
                          </span>
                        </div>
                        <span className="toolbar-note">
                          데모 계정으로 역할별 화면을 미리 볼 수 있습니다.
                        </span>
                      </div>
                      <div className="table-scroll">
                        <table>
                          <thead>
                            <tr>
                              <th>계정</th>
                              <th>역할</th>
                              <th>관리 범위</th>
                              <th>상태</th>
                              <th>접근 유형</th>
                              <th />
                            </tr>
                          </thead>
                          <tbody>
                            {state.accounts
                              .filter((a) =>
                                `${a.name} ${a.email}`
                                  .toLowerCase()
                                  .includes(q),
                              )
                              .map((a) => (
                                <tr key={a.id}>
                                  <td>
                                    <div className="account-cell">
                                      <span
                                        className={`avatar ${a.role === "viewer" ? "lavender" : ""}`}
                                      >
                                        {a.name[0]}
                                      </span>
                                      <span>
                                        <strong>{a.name}</strong>
                                        <small>{a.email}</small>
                                      </span>
                                    </div>
                                  </td>
                                  <td>
                                    <span className={`role-chip ${a.role}`}>
                                      {a.role === "owner" ? (
                                        <ShieldCheck size={14} />
                                      ) : a.role === "operator" ? (
                                        <Power size={14} />
                                      ) : (
                                        <Eye size={14} />
                                      )}{" "}
                                      {roleName[a.role]}
                                    </span>
                                  </td>
                                  <td>
                                    {a.scope.all ? (
                                      "전체 장비 및 서비스"
                                    ) : (
                                      <span>
                                        {a.scope.devices.length > 0 &&
                                          `장비 ${a.scope.devices.length}대`}
                                        {a.scope.devices.length > 0 &&
                                        a.scope.services.length > 0
                                          ? " · "
                                          : ""}
                                        {a.scope.services.length > 0 &&
                                          `서비스 ${a.scope.services.length}개`}
                                      </span>
                                    )}
                                  </td>
                                  <td>
                                    <Badge
                                      status={a.active ? "enabled" : "disabled"}
                                    />
                                  </td>
                                  <td>
                                    <span className="muted">
                                      {(stage || a.demo)
                                        ? "데모 계정"
                                        : a.linked
                                          ? "로그인 연결됨"
                                          : "첫 로그인 대기"}
                                    </span>
                                  </td>
                                  <td>
                                    {a.role !== "owner" ? (
                                      <button
                                        className="btn compact"
                                        onClick={() =>
                                          setModal({ type: "account", item: a })
                                        }
                                      >
                                        권한 설정
                                      </button>
                                    ) : (
                                      <span className="owner-lock">
                                        <LockKeyhole size={14} />
                                        보호됨
                                      </span>
                                    )}
                                  </td>
                                </tr>
                              ))}
                          </tbody>
                        </table>
                      </div>
                    </section>
                    <div className="role-guide">
                      {[
                        {
                          role: "총괄 관리자",
                          text: "전체 조회, 서버 제어, 계정·권한 및 장비 관리",
                          icon: ShieldCheck,
                        },
                        {
                          role: "운영자",
                          text: "할당된 장비·서비스 조회 및 서버 ena/dis",
                          icon: Power,
                        },
                        {
                          role: "조회자",
                          text: "할당된 범위의 구성·상태·변경 이력 조회",
                          icon: Eye,
                        },
                      ].map((r) => (
                        <div key={r.role}>
                          <r.icon size={21} />
                          <strong>{r.role}</strong>
                          <p>{r.text}</p>
                        </div>
                      ))}
                    </div>
                  </>
                ) : (
                  <section className="panel">
                    <Empty
                      title="계정 관리 권한이 없습니다"
                      text="총괄 관리자만 계정을 등록하고 접근 범위를 변경할 수 있습니다."
                    />
                    {state.isOwner && (
                      <div className="center-action">
                        <button
                          className="btn primary"
                          onClick={() => preview("")}
                        >
                          총괄 관리자로 돌아가기
                        </button>
                      </div>
                    )}
                  </section>
                ))}
              {page === "audit" && (
                <section className="panel">
                  <div className="list-toolbar">
                    <div className="inline-heading">
                      <h2>작업 로그</h2>
                      <span className="count-pill">{state.audits.length}</span>
                    </div>
                    <span className="toolbar-note">
                      최근 500건 · 한국 표준시 (KST)
                    </span>
                  </div>
                  <div className="filters">
                    <div className="filter-search wide">
                      <Search size={17} />
                      <input
                        aria-label="이력 검색"
                        placeholder="작업자, 대상 서버, 작업 사유 검색"
                        value={search}
                        onChange={(e) => setSearch(e.target.value)}
                      />
                    </div>
                  </div>
                  <div className="table-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>시간</th>
                          <th>작업자</th>
                          <th>작업</th>
                          <th>대상</th>
                          <th>변경 요청</th>
                          <th>작업 사유</th>
                          <th>결과</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredAudits.map((a) => (
                          <tr key={a.id}>
                            <td className="mono nowrap">{date(a.at)}</td>
                            <td>{a.actor}</td>
                            <td>
                              <span
                                className={`action-chip ${a.action.includes("DIS") ? "amber" : ""}`}
                              >
                                {a.action}
                              </span>
                            </td>
                            <td className="audit-target">{a.target}</td>
                            <td>
                              {a.memberId ? (
                                <span className="change-value">
                                  {a.before}
                                  <ChevronRight size={14} />
                                  <strong>{a.after}</strong>
                                </span>
                              ) : (
                                <button
                                  className="text-btn"
                                  onClick={() =>
                                    setModal({ type: "audit-detail", item: a })
                                  }
                                >
                                  변경 상세
                                </button>
                              )}
                            </td>
                            <td className="reason-cell">{a.reason}</td>
                            <td>
                              <span className={"audit-status " + a.result}>
                                {(
                                  {
                                    success: "성공",
                                    waiting: "진행 중",
                                    failed: "실패",
                                    unknown: "미확인",
                                  } as Record<string, string>
                                )[a.result] || a.result}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    {!filteredAudits.length && (
                      <Empty
                        title="아직 기록된 작업이 없습니다"
                        text="서버 상태나 계정 권한을 변경하면 이곳에 작업 이력이 남습니다."
                      />
                    )}
                  </div>
                </section>
              )}
              {page === "integrations" && stage && <ShowConnections state={state}
                key={state.account.id+"-"+state.devices.length}
                open={()=>setModal({type:"device-new"})}
                detail={d=>setModal({type:"device",item:d})}
                collect={(ids,test)=>{
                  try {
                    const selected=state.devices.filter(d=>ids.includes(d.id));
                    if(test) simulate("/demo/log",{action:"모의 연결 테스트",target:selected.map(d=>d.name).join(", "),reason:"관리 연결 확인"});
                    else if (ids.length===state.devices.length) simulate("/demo/collect",{});
                    else for(const id of ids) simulate("/demo/collect",{deviceId:id});
                    setIssue(false);setToast((test?"모의 연결 확인":"모의 수집")+" 완료 · "+selected.length+"대");
                  }catch(err){setIssue(true);setToast(err instanceof Error?err.message:"선택 항목을 확인하세요.");}
                }}/>}
              {page === "integrations" && !stage && (
                <RelayPanel
                  owner={owner}
                  devices={real}
                  track={track}
                  busy={busy}
                  sync={sync}
                  act={act}
                  show={(d) => {
                    setScope("live");
                    setModal({ type: "device", item: d });
                  }}
                  open={() => setModal({ type: "device-new" })}
                />
              )}
              {!stage && page==="integrations" && all && <CoveragePanel state={all} />}
              <footer className="page-footer">
                <span>L4 Unify · v2.8</span>
                <span>
                  {stage ? "발표 전용 · 모든 작업은 이 화면에서만 처리됩니다." : page === "integrations"
                    ? "장비 연결은 관리 PC에서 실행됩니다."
                    : page === "migration"
                      ? "검토 전용 · 백업 파일은 이 브라우저에서만 처리합니다."
                      : page === "accounts" || page === "audit"
                        ? "비공개 워크스페이스"
                        : isLive
                          ? "마지막으로 수집된 구성과 상태입니다."
                          : "데모 데이터 · 실제 장비에 적용되지 않습니다."}
                </span>
              </footer>
            </>
          )}
        </main>
      </div>
      {toast && (
        <div className={issue ? "toast error-toast" : "toast"} role="status">
          {issue ? <AlertCircle size={19} /> : <CheckCircle2 size={19} />}
          <span>{toast}</span>
          <button aria-label="알림 닫기" onClick={() => setToast("")}>
            <X size={16} />
          </button>
        </div>
      )}
      {modal && state && (
        <Modal
          title={
            modal.type === "service"
              ? (modal.item as Service).name
              : modal.type === "device"
                ? (modal.item as Device).name
                : modal.type === "f5Control" ? "F5 Pool 멤버 ENA/DIS"
                : modal.type === "alteonControl"
                  ? "Alteon 서버 ENA/DIS 영향 확인"
                : modal.type === "member"
                  ? `서버 ${(modal.item as Member).enabled ? "비활성화 (DIS)" : "활성화 (ENA)"}`
                  : modal.type === "account"
                    ? modal.item
                      ? "계정 권한 설정"
                      : "새 계정 추가"
                    : modal.type === "device-new"
                      ? "장비 등록"
                      : modal.type === "audit-detail"
                        ? "변경 상세"
                        : "L4 Unify 사용 가이드"
          }
          subtitle={
            modal.type === "service"
              ? "서비스 구성 및 백엔드 서버 관리"
              : modal.type === "account"
                ? "역할과 관리할 장비·서비스를 선택하세요."
                : undefined
          }
          onClose={close}
          drawer={["service", "device"].includes(modal.type)}
        >
          {modal.type === "account" && (
            <AccountForm
              account={modal.item as Account | undefined}
              state={all!}
              busy={busy}
              onSave={(b) => mutate("/api/accounts", b)}
            />
          )}
          {modal.type === "device-new" && (
            <DeviceForm sequence={stage?state.devices.length+1:undefined} busy={busy} onSave={(b) => mutate("/api/devices", b)} />
          )}
          {modal.type === "service" &&
            (() => {
              const s = modal.item as Service,
                d = state.devices.find((d) => d.id === s.deviceId)!,
                ms = state.members.filter((m) => m.serviceId === s.id);
              return (
                <div className="modal-body service-detail">
                  <div className="service-summary">
                    <div className="detail-icon">
                      <Layers3 size={26} />
                    </div>
                    <div>
                      <span className="field-label">VIRTUAL SERVICE</span>
                      <strong className="mono">
                        {s.vip}:{s.port}
                      </strong>
                    </div>
                    <Badge status={(liveAlteon(d) || d.f5) && serviceStatus(s)==="offline" ? "serviceDown" : serviceStatus(s)} />
                  </div>{" "}
                  {s.group && (
                    <div className="group-line">
                      서버 그룹 <strong>{s.group}</strong>
                    </div>
                  )}
                  <div className="detail-grid">
                    <div>
                      <span>장비</span>
                      <strong>{d.name}</strong>
                    </div>
                    <div>
                      <span>벤더 / 위치</span>
                      <strong>
                        {d.vendor} · {d.zone}
                      </strong>
                    </div>
                    <div>
                      <span>프로토콜</span>
                      <strong>{s.protocol}</strong>
                    </div>
                    <div>
                      <span>분배 방식</span>
                      <strong>{s.algorithm}</strong>
                    </div>
                    <div>
                      <span>Persistence</span>
                      <strong>{s.persistence}</strong>
                    </div>
                    <div>
                      <span>SNAT</span>
                      <strong>{s.snat}</strong>
                    </div>
                  </div>
                  {page !== "map" && (
                    <button className="btn compact" onClick={() => goMap(s)}>
                      <GitFork size={15} />
                      서비스 맵에서 열기
                    </button>
                  )}
                  <div className="section-heading">
                    <h3>
                      백엔드 서버{" "}
                      <span className="count-pill">{ms.length}</span>
                    </h3>
                    <span className="muted">
                      {d.source === "demo"
                        ? "데모 제어"
                        : d.writable
                          ? d.vendor === "Alteon" || d.f5 ? "PC 승인 필요" : "실장비 제어"
                          : "조회 전용"}
                    </span>
                  </div>
                  {!canOperate(state.account, s) && (
                    <div className="notice">
                      <LockKeyhole size={16} />
                      <p>이 계정은 서버 상태를 변경할 수 없습니다.</p>
                    </div>
                  )}
                  <div className="member-list">
                    {ms.map((m) => (
                      <div className="member-card" key={m.id}>
                        <div className="member-card-head">
                          <span className="table-device-icon">
                            <Server size={20} />
                          </span>
                          <div>
                            <strong>{m.name}</strong>
                            <span className="mono">
                              {m.ip}:{m.port}
                            </span>
                          </div>
                          <Badge status={m.health} />
                        </div>
                        {(d.f5 || (stage && d.vendor==="F5")) ? (
                          <p className="block-note">Pool {s.group} · 모니터 {s.f5Monitor ?? "미수집"}<br/>
                            session {m.f5Session ?? "미수집"} · state {m.f5State ?? "미수집"}
                            {!stage && !recentSnapshot(d) && " · 이전 수집본"}</p>
                        ) : liveAlteon(d) ? (
                          <p className="block-note">
                            그룹 관리 {groupAdmin(m.enabled)} · Real 운영 {realOperation(m.operReal)} · Real 후보 설정 {m.realAdmin ?? "미수집"}<br />
                            그룹 동작 {m.groupRuntime ?? "미수집"} · 검사 설정 {m.check || "—"} · 운영 검사 {m.runtimeCheck || "—"}
                            {!stage && !recentSnapshot(d) && " · 이전 수집본"}
                          </p>
                        ) : m.realAdmin && (
                          <p className="block-note">Real 설정 {m.realAdmin} · Real 운영 {m.operReal || "미확인"} · 그룹 관리 {m.enabled === -1 ? "미확인" : m.enabled ? "ENA" : "DIS"} · 검사 설정 {m.check || "—"} · 운영 검사 {m.runtimeCheck || "—"}</p>
                        )}
                        <div className="member-card-bottom">
                          <span>
                            세션 <strong>{num(m.sessions)}</strong>
                          </span>
                          <div className="member-control">
                            <span
                              className={`ena-label ${m.enabled === 1 ? "on" : ""}`}
                            >
                              {m.enabled === -1
                                ? "미확인"
                                : m.enabled
                                  ? "ENA"
                                  : "DIS"}
                            </span>
                            {stage ? <button className="btn compact" disabled={busy||loading||!canOperate(state.account,s)}
                              aria-label={m.name+" "+(m.enabled?"DIS":"ENA")} onClick={()=>{
                                setReason(m.enabled?"정기 점검을 위한 트래픽 제외":"정기 점검 종료 후 서비스 복귀");
                                setModal({type:"member",item:m});
                              }}>{d.vendor==="F5"?"Pool 멤버 ":d.vendor==="Alteon"?"그룹 멤버 ":""}{m.enabled?"DIS":"ENA"}</button> :
                            d.f5 ? <button className="btn compact" disabled={busy || loading}
                              onClick={()=>setModal({type:"f5Control",item:m})}>Pool 멤버 ENA/DIS</button> :
                            d.vendor === "Alteon" && d.source === "live" ?
                              <button className="btn compact" disabled={busy || loading}
                                onClick={() => setModal({type:"alteonControl",item:m})}>
                                ENA/DIS 영향 확인
                              </button> : <button
                              className={`switch ${m.enabled === 1 ? "on" : ""}`}
                              role="switch"
                              aria-checked={m.enabled === 1}
                              aria-label={`${m.name} 활성화 상태 변경`}
                              title={blockChange(d, m, ms)}
                              disabled={
                                !canOperate(state.account, s) ||
                                loading ||
                                busy ||
                                !!blockChange(d, m, ms)
                              }
                              onClick={() => {
                                setReason("");
                                setModal({ type: "member", item: m });
                              }}
                            >
                              <i />
                            </button>}
                          </div>
                        </div>
                        {!d.f5 && d.vendor !== "Alteon" && blockChange(d, m, ms) && (
                          <p className="block-note">{blockChange(d, m, ms)}</p>
                        )}
                      </div>
                    ))}
                  </div>
                  <p className="form-note">
                    {d.source === "demo"
                      ? "데모에서는 관리 상태만 변경합니다. Health와 세션은 예시입니다."
                      : "실장비에서 확인한 마지막 상태입니다. 제어 전에 장비와 서비스 그룹을 확인하세요."}
                  </p>
                </div>
              );
            })()}
          {modal.type === "f5Control" && (()=>{
            const prior=modal.item as Member;
            const m=state.members.find(x=>x.id===prior.id);
            const s=state.services.find(x=>x.id===m?.serviceId);
            const d=state.devices.find(x=>x.id===s?.deviceId);
            if (!m || !s || !d?.f5 || d.source!=="live" || m.revision!==prior.revision)
              return <p className="modal-body">수집본이 바뀌었습니다. Pool 멤버를 다시 확인하세요.</p>;
            return <F5ControlPanel state={state} device={d} service={s} member={m} busy={busy||loading}
              onCancel={()=>setModal({type:"service",item:s})}
              onRequest={reason=>void act(()=>runRelay(d,{member:m.id,revision:m.revision,enabled:m.enabled===0,reason}))}/>;
          })()}
          {modal.type === "alteonControl" && (() => {
            const selected = modal.item as Member;
            const m = state.members.find(x => x.id === selected.id);
            const s = state.services.find(x => x.id === m?.serviceId);
            const d = state.devices.find(x => x.id === s?.deviceId);
            if (!m || !s || !d || m.revision !== selected.revision || d.vendor !== "Alteon" || d.source !== "live")
              return <p className="modal-body">수집본이 바뀌었습니다. 서비스에서 영향 범위를 다시 확인하세요.</p>;
            return <AlteonControlPanel state={state} device={d} service={s} member={m} busy={busy || loading}
              onCancel={() => setModal({type:"service",item:s})}
              onRequest={(scope,reason) => void act(() => runRelay(d,{
                member:m.id, revision:m.revision, reason, scope,
                enabled:scope === "real" ? m.operReal === "DIS" : m.enabled === 0,
              }))} />;
          })()}
          {modal.type === "member" &&
            (() => {
              const m = modal.item as Member,
                s = state.services.find((s) => s.id === m.serviceId)!,
                d = state.devices.find((d) => d.id === s.deviceId)!;
              const remaining = state.members.filter(
                (x) =>
                  x.serviceId === s.id &&
                  x.id !== m.id &&
                    x.enabled === 1 &&
                  x.health === "up",
              ).length;
              return (
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (d.source === "demo")
                      mutate("/api/members", {
                        id: m.id,
                        enabled: !m.enabled,
                        revision: m.revision,
                        reason,
                      });
                    else
                      void act(() =>
                        runRelay(d, {
                          member: m.id,
                          revision: m.revision,
                          reason,
                          enabled: !m.enabled,
                        }),
                      );
                  }}
                >
                  <div className="modal-body">
                    <div
                      className={`operation-banner ${m.enabled ? "amber" : ""}`}
                    >
                      <Power size={23} />
                      <div>
                        <strong>
                          {m.name} 서버를 {m.enabled ? "비활성화" : "활성화"}
                          합니다.
                        </strong>
                        <p>
                          해당 서비스에 연결된 서버의 관리 상태를 변경합니다.
                        </p>
                      </div>
                    </div>
                    <div className="review-list">
                      <div>
                        <span>장비</span>
                        <strong>
                          {d.name} · {d.source === "demo" ? "데모" : "실장비"}
                        </strong>
                      </div>
                      {s.group && (
                        <div>
                          <span>서버 그룹</span>
                          <strong>{s.group}</strong>
                        </div>
                      )}
                      <div>
                        <span>대상 서비스</span>
                        <strong>
                          {s.name} · {s.vip}:{s.port}
                        </strong>
                      </div>
                      <div>
                        <span>대상 서버</span>
                        <strong className="mono">
                          {m.ip}:{m.port}
                        </strong>
                      </div>
                      <div>
                        <span>상태 변경</span>
                        <strong className="change-value">
                          {m.enabled ? "ENA" : "DIS"}
                          <ChevronRight size={15} />
                          {m.enabled ? "DIS" : "ENA"}
                        </strong>
                      </div>
                    </div>
                    {stage && <p className="show-pool"><strong>변경 후 정상 활성 멤버</strong> {remaining + (!m.enabled && m.health==="up" ? 1:0)}대 · 관리 설정만 변경하며 Health는 유지됩니다.</p>}
                    {!!m.enabled && remaining === 0 && (
                      <div className="notice warning">
                        <TriangleAlert size={18} />
                        <p>
                          이 서버를 비활성화하면 해당 서비스에 정상 활성 서버가
                          남지 않습니다.
                        </p>
                      </div>
                    )}
                    <label>
                      작업 사유 <span className="required">*</span>
                      <textarea
                        autoFocus
                        required
                        minLength={2}
                        maxLength={300}
                        value={reason}
                        onChange={(e) => setReason(e.target.value)}
                        placeholder="예: 정기 점검을 위한 서버 제외"
                        rows={3}
                      />
                    </label>
                    <p className="form-note">
                      {d.source === "demo"
                        ? "이 작업은 데모 데이터에만 적용되며 변경 이력에 기록됩니다."
                        : "실제 장비의 그룹 멤버 설정이 변경됩니다. 기존 세션의 처리 방식은 벤더와 설정에 따라 다릅니다. 변경 후 장비에서 상태를 다시 읽습니다."}
                    </p>
                  </div>
                  <div className="modal-footer">
                    <button
                      type="button"
                      className="btn"
                      disabled={busy}
                      onClick={() => setModal({ type: "service", item: s })}
                    >
                      취소
                    </button>
                    <button
                      className={`btn ${m.enabled ? "danger" : "primary"}`}
                      disabled={busy || reason.trim().length < 2 || (stage && !!m.enabled && remaining===0)}
                    >
                      {busy
                        ? "적용 중…"
                        : m.enabled
                          ? "비활성화 적용"
                          : "활성화 적용"}
                    </button>
                  </div>
                </form>
              );
            })()}
          {modal.type === "device" &&
            (() => {
              const d = state.devices.find(
                (item) => item.id === (modal.item as Device).id,
              );
              if (!d)
                return (
                  <Empty
                    title="장비 정보를 찾을 수 없습니다"
                    text="장비 목록을 새로고침하세요."
                  />
                );
              return (
                <div className="modal-body">
                  <div className="device-detail-title">
                    <Vendor name={d.vendor} />
                    <div>
                      <h3>{d.alteon?.model || d.model}</h3>
                      {d.f5 && <p>호스트명 {d.f5.hostname} · BIG-IP 테넌트 · {d.writable?"PC 1회 승인 필요":"조회 전용"}</p>}
                      <p>{d.version}</p>
                    </div>
                    <DeviceBadge device={d} />
                  </div>
                  <DeviceHealth key={d.id} device={d}
                    stamp={d.checkedAt ? date(d.checkedAt) : d.source === "demo" ? date(d.lastSeen) : ""} />
                  {!stage && <DeviceAccess
                    key={d.id + "/" + (d.port ?? 443)}
                    device={d}
                    account={state.account}
                    preview={state.preview}
                  />}
                  {owner && isTarget(d) && !state.preview && (
                    <button
                      className="btn"
                      onClick={() => {
                        setCaptureDevice(d.id);
                        navigate("capture");
                      }}
                    >
                      <Radio size={16} />
                      패킷 캡처
                    </button>
                  )}
                  <div className="detail-grid">
                    {[
                      ["관리 주소", d.mgmtIp],
                      ["설치 위치", d.zone],
                      ["고객사 / 조직", d.organization],
                      ["HA 역할", roleLabel(d)],
                      [
                        d.source === "demo" ? "세션" : "수집한 VIP 연결 합계",
                        d.restricted
                          ? "—"
                          : d.source === "demo"
                            ? num(d.connections)
                            : num(d.history?.at(-1)?.sessions ?? null),
                      ],
                      [
                        "데이터",
                        d.source === "demo"
                          ? "데모 데이터"
                          : d.source === "live"
                            ? "실장비 수집본"
                            : "연결 대기",
                      ],
                      [
                        d.checkedAt ? "마지막 수집" : "등록 시각",
                        date(d.lastSeen),
                      ],
                    ].map(([a, b]) => (
                      <div key={a}>
                        <span>{a}</span>
                        <strong>{b}</strong>
                      </div>
                    ))}
                  </div>{" "}
                  {d.f5 && !d.restricted && !state.preview && <F5NetworkDetails device={d} preview={state.preview} />}
                  {d.alteon && !d.restricted && <>
                    <AlteonDetails facts={d.alteon} />
                    <AlteonNetwork facts={d.alteon} />
                  </>}
                  {stage && owner && <div className="detail-actions">
                    <button className="btn" onClick={()=>navigate("integrations")}>연결 관리</button>
                    <button className="btn primary" onClick={()=>mutate("/demo/collect",{deviceId:d.id})}>지금 수집</button>
                  </div>}
                  {d.source !== "demo" && (
                    <div className="detail-actions">
                      {d.error && <p className="warn-text">{d.error}</p>}
                      {owner && (
                        <button
                          className="btn"
                          onClick={() => navigate("integrations")}
                        >
                          연결 관리
                        </button>
                      )}
                      {owner && d.paired && (
                        <button
                          className="btn primary"
                          disabled={busy || d.busy}
                          onClick={() => sync(d)}
                        >
                          {busy ? "수집 중…" : "지금 수집"}
                        </button>
                      )}
                    </div>
                  )}
                  <div className="section-heading">
                    <h3>연결된 서비스</h3>
                    {owner && !state.preview && !d.restricted && (
                      <button
                        className="btn"
                        onClick={() => {
                          setMigrationDevice(d.id);
                          navigate("migration");
                        }}
                      >
                        <ArrowRightLeft size={15} />
                        마이그레이션
                      </button>
                    )}
                  </div>
                  {state.services
                    .filter((s) => s.deviceId === d.id)
                    .map((s) => (
                      <button
                        className="service-item"
                        key={s.id}
                        onClick={() => setModal({ type: "service", item: s })}
                      >
                        <Layers3 size={19} />
                        <span>
                          <strong>{s.name}</strong>
                          <small className="mono">
                            {s.vip}:{s.port}
                          </small>
                        </span>
                        <Badge status={(liveAlteon(d) || d.f5) && serviceStatus(s)==="offline" ? "serviceDown" : serviceStatus(s)} />
                        <ChevronRight size={17} />
                      </button>
                    ))}
                  {!state.services.some((s) => s.deviceId === d.id) && (
                    <Empty
                      title="조회 가능한 서비스가 없습니다"
                      text={
                        d.f5 ? "최근 웹 저장본에서 기본 Pool과 연결된 가상 서버가 0개입니다." : d.source === "inventory"
                          ? "실장비 연동 후 서비스 정보를 수집할 수 있습니다."
                          : "대기 장비이거나 할당된 서비스가 없습니다."
                      }
                    />
                  )}
                </div>
              );
            })()}
          {modal.type === "audit-detail" &&
            (() => {
              const a = modal.item as Audit;
              return (
                <div className="modal-body">
                  <p>
                    {a.target} · {a.action}
                  </p>
                  <label className="field-label">변경 전</label>
                  <pre>
                    {a.before
                      ? JSON.stringify(safeJson(a.before), null, 2)
                      : "없음"}
                  </pre>
                  <label className="field-label">변경 후</label>
                  <pre>
                    {a.after
                      ? JSON.stringify(safeJson(a.after), null, 2)
                      : "없음"}
                  </pre>
                  <p className="muted">
                    {date(a.at)} · {a.actor}
                  </p>
                </div>
              );
            })()}
          {stage && modal.type === "guide" && <div className="modal-body guide">
            <h3>발표 데모 사용법</h3>
            <p>왼쪽 14개 메뉴를 자유롭게 선택하거나 Shift + ← / → 로 이동하세요. 상단 시연 가이드에서 각 화면의 설명을 볼 수 있습니다.</p>
            <h3>첫 시연</h3><p>서비스 · 서버에서 고객 포털의 상세 보기를 열고 첫 멤버의 DIS를 적용합니다. 같은 멤버의 ENA로 복구한 뒤 변경 이력에서 사유와 결과를 확인하세요.</p>
            <h3>데이터 초기화</h3><p>이 화면에서는 장비나 운영 서버에 연결하지 않습니다. 브라우저를 다시 로드하거나 상단 초기화를 누르면 모의 데이터가 처음 상태로 돌아옵니다.</p></div>}
          {!stage && modal.type === "guide" && (
            <div className="modal-body guide">
              <div className="notice">
                <CircleHelp size={20} />
                <p>
                  대시보드에서 데모와 실장비를 전환하세요. 장비 연결에서 수집한
                  정보는 실장비 화면에서 표시됩니다.
                </p>
              </div>
              <h3>서비스 조회와 서버 제어</h3>
              <p>
                ‘서비스 맵’에서 VIP, 그룹, 멤버와 동일 IP를 사용하는 서비스를
                확인합니다. ‘이벤트 센터’의 임계치와 확인 기록은 현재 브라우저에
                저장됩니다. ‘구성 비교’에서는 총괄 관리자가 장비별 기준을
                저장하고 전체 장비 조회 권한이 있는 사용자가 차이를 확인할 수
                있습니다. ‘운영 리포트’에서 서비스별 성능과 연동 파일을
                확인합니다.
              </p>
              <p>
                ‘서비스 · 서버’에서 서비스 상세를 열고 Alteon 서버의 ‘ENA/DIS 영향 확인’을 선택하세요.
                ‘이 그룹에서만’과 ‘서버 전체’의 영향 서비스와 정상 대체 서버를 비교하세요.
                실행하려면 장비 전체 권한, 최근 수집, HA 확인, 작업 사유와 관리 PC의 1회 승인이 필요합니다.
                결과가 미확인이면 재전송하지 말고 다시 수집하세요.
              </p>
              <h3>BIG-IP Pool 멤버</h3>
              <p>장비 연결에서 F5 도우미 2.6을 받으세요. 일반 실행은 조회 전용이며 장비 관리의 네트워크와 인증서, 서비스 맵의 모니터와 세션 정보를 확인할 수 있습니다.</p>
              <p>서비스 · 서버에서 상세 보기 → Pool 멤버 ENA/DIS를 선택하면 같은 Pool을 사용하는 가상 서버가 표시됩니다.
                실제 요청은 대상별 1회 승인과 정상 대체 서버 확인이 필요합니다. DIS 후에도 기존 연결과 지속성 세션은 유지될 수 있습니다.</p>
              <h3>장비 바로 접속</h3>
              <p>
                ‘장비 관리’에서 실장비를 선택하면 HTTPS는 새 탭에서 관리 화면을
                열고 SSH는 PC에 연결된 SSH 앱을 실행합니다. 관리망에 접속한 총괄
                관리자와 장비 전체를 할당받은 운영자가 사용할 수 있습니다.
                장비에는 별도로 로그인하세요.
              </p>
              <p>
                HTTPS는 등록한 관리 포트(기본 443), SSH는 22를 사용합니다. ‘접속
                옵션’에서 현재 창에 한해 포트와 SSH 사용자명을 바꿀 수 있습니다.
                SSH 앱이 열리지 않으면 명령을 복사해 Windows 터미널에서
                실행하거나 운영체제의 SSH 링크 기본 앱을 설정하세요.
              </p>
              <h3>패킷 캡처</h3>
              <p>
                총괄 관리자는 BIG-IP TMOS와 Alteon ADC에서 Start-Capture.cmd로
                허용한 대상의 트래픽을 수집할 수 있습니다. 지정한 호스트와 시간,
                패킷 수를 확인하세요. Alteon은 장비 버퍼에 기록하며 SCP 자동
                반출 또는 수동 파일 열기를 지원합니다. 수신한 원본은 연결
                프로그램 메모리에 종료 후 최대 15분간 남습니다. 파일 열기로 PCAP
                또는 PCAPNG를 로컬에서 분석할 수 있습니다.
              </p>
              <h3>구성 자동 백업</h3>
              <p>
                총괄 관리자가 F5 BIG-IP와 Radware Alteon의 즉시 백업, 매일·매주
                예약과 최신 파일 재검증을 실행합니다. 관리 PC에서
                Start-Backup.cmd를 실행한 뒤 ‘상태 불러오기’를 누르세요. 예약은
                한국 시각 기준으로 관리 PC에 저장됩니다. 브라우저를 닫아도
                프로그램은 계속 실행되어야 합니다. 연결 해제 전 해당 PC에서
                예약을 끄고 프로그램을 종료하세요.
              </p>
              <p>
                Alteon은 SSH로 /c/dump를 실행하고 보호된 폴더에 평문 CFG로
                보관합니다. 인증서와 개인키는 별도 관리하세요. 백업 파일과
                비밀번호는 웹으로 전송하지 않습니다. F5 UCS 복구 암호는 별도로
                안전하게 보관하세요. r10600은 테넌트별 백업이 필요하며 F5OS
                플랫폼 백업은 별도로 관리하세요. SHA-256 일치는 복원 가능성을
                보장하지 않습니다.
              </p>
              <h3>OS 통합 관리</h3>
              <p>
                ‘전체 수집’으로 장비별 실행 버전을 확인하세요. ‘데모’에서는 예제
                장비로 점검과 모의 전송을 연습할 수 있습니다. 실장비 작업은 총괄
                관리자만 시작할 수 있습니다.
              </p>
              <p>
                최신 연결 프로그램에 기존 연결 파일과 CA를 복사하세요. images
                폴더에 검증한 BIG-IP 기본 ISO를 넣고 Start-OS.cmd를 실행한 뒤
                허용할 장비마다 UPLOAD를 입력하세요. ‘저장소 불러오기’에서
                이미지를 선택하고 전송 전 점검 후 작업 사유를 입력합니다.
                장비에서 이미지 검증을 마칠 때까지 프로그램을 유지하세요. 설치
                및 재부팅은 수행하지 않습니다.
              </p>
              <h3>마이그레이션</h3>
              <p>
                총괄 관리자는 ‘마이그레이션’에서 ‘백업 파일 · 예제’를 선택하고
                Alteon과 F5 예제로 변환을 연습할 수 있습니다. 장비 장애에 대비해
                정상 수집 후 ‘구성 비교’에서 기준을 저장하고 장비의 전체 구성
                백업도 별도로 보관하세요.
              </p>
              <p>
                ‘긴급 대체 (HALT)’에서는 장애 전 수집본, 저장된 기준 또는 백업
                파일을 사용하세요. ‘계획 교체’에서는 대상 장비도 수집한 뒤
                비교하세요. 매핑 결과의 각 행에서 보류 사유를 확인하고 ‘전환
                점검’에서 확인한 내용을 검토 보고서로 저장하세요. 입력 파일과
                체크 상태는 페이지를 벗어나면 사라집니다. 초안은 장비에 자동
                적용되지 않습니다.
              </p>
              <h3>계정별 권한 확인</h3>
              <p>
                상단 계정 선택에서 서울 DC 운영자, 고객 포털 담당자, 조회자
                화면을 미리 볼 수 있습니다. 조회자는 ena/dis를 실행할 수 없으며,
                운영자는 할당된 범위만 조회하고 제어합니다.
              </p>
              <h3>실제 장비 연결</h3>
              <p>
                장비 연결에서 관리 PC용 프로그램과 장비별 연결 파일을 받으세요.
                Start.cmd로 실행하면 조회만 가능합니다. 제어는
                Start-Control.cmd로 실행하고 권한을 허용한 뒤 다시 수집하세요.
                새로고침은 저장된 데이터를 조회합니다. 장비에서 최신 설정을
                읽으려면 지금 수집을 선택하세요.
              </p>
              <h3>데이터 보관</h3>
              <p>
                계정, 등록 장비, 서버 관리 상태와 작업 이력은 서버에 저장됩니다.
                실장비 화면에는 수집한 데이터만 표시합니다. 서버 상태 추이는
                수집 시점별 통계입니다.
              </p>
            </div>
          )}
        </Modal>
      )}
    </div>
    </LabNotes>
  );
}
function safeJson(s: string) {
  try {
    return JSON.parse(s);
  } catch {
    return s;
  }
}
