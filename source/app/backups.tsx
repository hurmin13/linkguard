"use client";
import { useEffect, useRef, useState } from "react";
import {
  Archive,
  CalendarDays,
  CheckCircle2,
  Clock3,
  Download,
  FileCheck2,
  FolderLock,
  Info,
  LockKeyhole,
  RefreshCw,
  ShieldCheck,
  X,
} from "lucide-react";
import type { Device, State } from "@/lib/types";
import {
  backupTarget,
  backupFormat,
  fileSize as size,
  defaultPlan,
  days,
  demoNext,
  planLabel,
  validPlan,
  type BackupState,
  type BackupAction,
  type BackupRecord,
  type Plan,
} from "@/lib/backup";
import { jsonPost, local } from "./relay";
import { Mark } from "./overview";

type Props = { state: State; live: boolean; connect: () => void };
type Reports = Record<string, BackupState>;
const labels = {
  manual: "즉시 백업",
  scheduled: "예약 백업",
  verify: "파일 재검증",
  plan: "예약 설정",
  status: "상태 불러오기",
};
const phases: Record<string, string> = {
  ssh: "SSH 연결 중",
  dump: "/c/dump 수신 중",
  queued: "작업 대기",
  connect: "SFTP 확인",
  create: "UCS 생성 중",
  transfer: "수신 중",
  check: "해시 대조 중",
  cleanup: "임시 파일 정리",
  storage: "저장소 확인 필요",
};
const statuses = {
  success: "검증 완료",
  failed: "실패",
  warning: "정리 필요",
  skipped: "건너뜀",
};
const date = (s?: string | null) =>
  s
    ? new Date(s).toLocaleString("ko-KR", {
        timeZone: "Asia/Seoul",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      })
    : "—";

const message = (e: unknown) =>
  e instanceof Error ? e.message : "관리 PC의 백업 프로그램을 확인하세요.";
const fake = (
  d: Device,
  op: BackupAction,
  prior?: BackupState,
  plan?: Plan,
): BackupState => {
  const at = new Date().toISOString();
  const current = prior || {
    plan: defaultPlan,
    latest: null,
    nextAt: null,
    history: [],
    phase: "idle",
    total: 0,
    received: 0,
    folder: "데모",
    reportedAt: at,
  };
  if (op === "plan" && plan)
    return { ...current, plan, nextAt: demoNext(plan), reportedAt: at };
  if (op === "manual" || op === "verify") {
    const event: BackupRecord = {
      trigger: op,
      id: crypto.randomUUID(),
      at,
      startedAt: at,
      status: "success",
      name:
        op === "verify"
          ? current.latest?.name
          : d.name +
            "_example_" +
            Date.now() +
            "." +
            backupFormat(d.vendor).toLowerCase(),
      size: d.vendor === "Alteon" ? 82331 : 24117248,
      message:
        op === "verify"
          ? "모의 파일 재검증 완료"
          : "모의 백업 완료 · 실제 파일 없음",
    };
    return {
      ...current,
      history: [event, ...current.history].slice(0, 30),
      latest: op === "manual" ? event : current.latest,
      reportedAt: at,
    };
  }
  return current;
};

async function command(d: Device, op: BackupAction, plan?: Plan) {
  const deviceId = d.id;
  const challenge = await local("challenge", { deviceId });
  const alt = d.vendor === "Alteon";
  if (alt ? challenge.backupKind !== "alteon-dump" : !challenge.ucs)
    throw Error(
      "관리 PC에서 Start-Backup.cmd를 실행하고 이 장비에 " +
        (alt ? "DUMP" : "UCS") +
        "를 허용하세요.",
    );
  const request = await jsonPost("/api/backups", {
    action: "request",
    deviceId,
    op,
    plan,
    nonce: challenge.nonce,
    confirm: op !== "status",
  });
  const proof = await local("execute", {
    deviceId,
    payload: request.payload,
    signature: request.signature,
  });
  const response = await jsonPost("/api/backups", {
    action: "report",
    deviceId,
    payload: proof.payload,
    signature: proof.signature,
  });
  if (!response.backup) throw Error("상태를 확인하지 못했습니다.");
  return response.backup;
}

export function Backups(props: Props) {
  const { state } = props;
  if (state.preview || state.account.role !== "owner" || !state.isOwner)
    return (
      <section className="panel initial-state">
        <LockKeyhole size={32} />
        <h2>총괄 관리자 전용 메뉴입니다</h2>
        <p>구성 백업과 예약 관리는 장비 전체에 대한 관리 권한이 필요합니다.</p>
      </section>
    );
  return <BackupConsole {...props} />;
}

function BackupConsole({ state, live, connect }: Props) {
  const devices = state.devices.filter(backupTarget);
  const paired = devices.filter((d) => !live || d.paired);
  const [reports, setReports] = useState<Reports>(() =>
    live
      ? {}
      : Object.fromEntries(devices.map((d) => [d.id, fake(d, "status")])),
  );
  const [ready, setReady] = useState<string[]>([]),
    [selected, setSelected] = useState<string[]>([]);
  const [busy, setBusy] = useState(false),
    [notice, setNotice] = useState(""),
    [error, setError] = useState("");
  const [mode, setMode] = useState<BackupAction>(),
    [plan, setPlan] = useState<Plan>({ ...defaultPlan, frequency: "daily" });
  const [filter, setFilter] = useState(""),
    [open, setOpen] = useState("");
  const initial = useRef(false),
    inFlight = useRef(false),
    editor = useRef<HTMLDivElement>(null);
  const [vendor, setVendor] = useState("all");
  const matches = (d: Device) => vendor === "all" || vendor === d.vendor;
  const eligible = paired.filter((d) => (!live || !d.busy) && matches(d));
  const targets = eligible.filter((d) => selected.includes(d.id));
  const all = eligible.length > 0 && targets.length === eligible.length;
  const rows = devices
    .flatMap((d) => (reports[d.id]?.history || []).map((r) => ({ d, r })))
    .sort((a, b) => Date.parse(b.r.at) - Date.parse(a.r.at));
  const history = rows.filter((x) => !filter || x.d.id === filter);
  const running = devices.filter(
    (d) =>
      reports[d.id] &&
      phases[reports[d.id].phase] &&
      reports[d.id].phase !== "storage",
  );
  const active = devices.filter(
    (d) => reports[d.id] && reports[d.id].plan.frequency !== "off",
  );
  const total = devices.filter((d) => reports[d.id]?.latest);
  const working = busy || running.some((d) => selected.includes(d.id));
  const canVerify = targets.every((d) => reports[d.id]?.latest);
  const deviceSignature = paired.map((d) => d.id).join("|");
  useEffect(() => {
    if (!live) return;
    const ctrl = new AbortController();
    (async () => {
      try {
        const res = await fetch("/api/backups", {
          cache: "no-store",
          signal: ctrl.signal,
        });
        if (!res.ok) throw Error("저장된 백업 현황을 불러오지 못했습니다.");
        const body = (await res.json()) as { reports: Reports };
        if (!ctrl.signal.aborted && !initial.current) setReports(body.reports);
      } catch (e) {
        if (!ctrl.signal.aborted) setError(message(e));
      }
    })();
    return () => ctrl.abort();
  }, [live, deviceSignature]);
  async function act(op: BackupAction, rows: Device[], quiet = false) {
    if (!rows.length || inFlight.current) return;
    inFlight.current = true;
    initial.current = true;
    if (!quiet) {
      setBusy(true);
      setError("");
      setNotice("");
    }
    const errors: string[] = [];
    try {
      for (const d of rows) {
        try {
          const report = live
            ? await command(d, op, op === "plan" ? plan : undefined)
            : fake(d, op, reports[d.id], plan);
          setReports((prev) => ({ ...prev, [d.id]: report }));
          setReady((prev) => (prev.includes(d.id) ? prev : [...prev, d.id]));
        } catch (e) {
          errors.push(d.name + " · " + message(e));
          setReady((prev) => prev.filter((id) => id !== d.id));
        }
      }
      if (errors.length) setError(errors.join(" / "));
      if (!quiet) {
        setMode(undefined);
        const done = rows.length - errors.length;
        if (done)
          setNotice(
            (live ? "" : "모의 ") +
              labels[op] +
              " · " +
              done +
              "대 " +
              (op === "plan"
                ? "저장 완료"
                : op === "status"
                  ? "확인 완료"
                  : live
                    ? "접수 완료 · 아래 이력에서 결과를 확인하세요."
                    : "완료"),
          );
      }
    } finally {
      inFlight.current = false;
      if (!quiet) setBusy(false);
    }
  }
  const poll = useRef<() => void>(() => {});
  useEffect(() => {
    poll.current = () => {
      if (!live || document.visibilityState === "hidden" || inFlight.current)
        return;
      const p = paired.filter(
        (d) =>
          ready.includes(d.id) && (running.includes(d) || active.includes(d)),
      );
      if (p.length) void act("status", p, true);
    };
  });
  useEffect(() => {
    if (!live || !ready.length) return;
    const timer = setInterval(
      () => poll.current(),
      running.length ? 3500 : 60000,
    );
    return () => clearInterval(timer);
  }, [live, ready.length, running.length]);
  function choose(list: string[]) {
    setSelected(list);
    setMode(undefined);
    setNotice("");
    setError("");
  }
  function review(op: BackupAction) {
    if (op === "plan") {
      const old =
        targets.length === 1 ? reports[targets[0].id]?.plan : undefined;
      setPlan(
        old && old.frequency !== "off"
          ? old
          : { ...defaultPlan, frequency: "daily" },
      );
    }
    setMode(op);
    setError("");
    setNotice("");
    requestAnimationFrame(() =>
      editor.current?.scrollIntoView({ block: "nearest" }),
    );
  }
  const targetNames = targets
    .map((d) => d.name + " (" + d.mgmtIp + " · " + backupFormat(d.vendor) + ")")
    .join(", ");
  return (
    <div className="software backups">
      <section className="panel">
        <div className="os-heading">
          <div className="os-line">
            <span className="os-emblem">
              <FolderLock size={22} />
            </span>
            <div>
              <h2>멀티벤더 구성 백업</h2>
              <p>
                {live
                  ? "F5 UCS와 Alteon CFG를 관리 PC 또는 NAS에 보관합니다. 웹에는 작업 정보만 기록됩니다."
                  : "가상 장비로 백업과 예약 설정을 연습합니다. 실제 파일이나 예약은 생성되지 않습니다."}
              </p>
            </div>
          </div>
          {live && (
            <div className="os-actions">
              <a className="btn" href="/L4-Unify-Connector.zip?v=2.8" download>
                <Download size={16} />
                연결 프로그램
              </a>
              <button
                className="btn primary"
                disabled={busy || !paired.length}
                onClick={() => act("status", paired)}
              >
                <RefreshCw size={16} className={busy ? "spin" : ""} />
                상태 불러오기
              </button>
            </div>
          )}
        </div>
        <div className="uc-counts">
          <div>
            <Archive size={18} />
            <span>대상 장비</span>
            <strong>{devices.length}대</strong>
          </div>
          <div>
            <CalendarDays size={18} />
            <span>예약 설정</span>
            <strong>{active.length}대</strong>
          </div>
          <div>
            <ShieldCheck size={18} />
            <span>검증된 파일 보유</span>
            <strong>{total.length}대</strong>
          </div>
          <div>
            <Clock3 size={18} />
            <span>진행 중</span>
            <strong>{running.length}대</strong>
          </div>
        </div>
        {live && (
          <details className="uc-guide" open={!paired.length}>
            <summary>관리 PC 준비 및 예약 실행 조건</summary>
            <ol>
              <li>
                최신 ZIP에 기존 연결 JSON과 CA 파일을 복사하고, 검증한 SSH
                호스트 키를 <code>known_hosts</code>에 등록하세요.
              </li>
              <li>
                압축을 푼 폴더에서{" "}
                <code>py -3 -m pip install -r requirements-backup.txt</code>를
                한 번 실행하세요.
              </li>
              <li>
                <code>Start-Backup.cmd</code>를 실행하고 백업할 장비에만 F5는{" "}
                <code>UCS</code>, Alteon은 <code>DUMP</code>를 입력하세요. UCS
                복구 암호는 별도로 보관하세요.
              </li>
              <li>
                기본 저장 폴더는 <code>L4_Backups</code>입니다. 기존 예약을
                유지하려면 이전 <code>UCS_Backups</code> 폴더 전체를 새 프로그램
                옆에 두거나 기존 저장 경로를 지정하세요. 준비되면 상태
                불러오기를 누르세요.
              </li>
            </ol>
            <p>
              예약은 관리 PC에 저장됩니다. 브라우저를 닫아도 실행되며 관리 PC와
              연결 프로그램은 계속 켜져 있어야 합니다. 연결 해제 전에는 예약을
              먼저 끄세요.
            </p>
          </details>
        )}
        <div className="os-info">
          <Info size={16} />
          <span>
            <b>F5</b> · r10600은 BIG-IP 테넌트 주소를 사용하세요. F5OS는 별도
            백업이 필요합니다.
            <br />
            <b>Alteon</b> · SSH로 /c/dump를 수집합니다. 평문 CFG는 접근을
            제한하고 인증서와 개인키는 별도로 보관하세요.
          </span>
        </div>
      </section>
      <section className="panel">
        <div className="os-heading">
          <div className="os-line">
            <h2>장비별 백업</h2>
            <span className="count-pill">{targets.length}대 선택</span>
          </div>
          <div className="os-actions">
            <button
              className="btn"
              disabled={!targets.length || working || !canVerify}
              onClick={() => review("verify")}
            >
              <FileCheck2 size={16} />
              파일 재검증
            </button>
            <button
              className="btn"
              disabled={!targets.length || busy}
              onClick={() => review("plan")}
            >
              <CalendarDays size={16} />
              예약 설정
            </button>
            <button
              className="btn primary"
              disabled={!targets.length || working}
              onClick={() => review("manual")}
            >
              <Archive size={16} />
              즉시 백업
            </button>
          </div>
        </div>
        {notice && (
          <div className="uc-notice" role="status">
            <CheckCircle2 size={16} />
            {notice}
          </div>
        )}
        {error && (
          <div className="os-alert" role="alert">
            {error}
          </div>
        )}
        {!!devices.length && (
          <div
            className="uc-vendors"
            role="group"
            aria-label="장비별 백업 필터"
          >
            {["all", "F5", "Alteon"].map((v) => {
              const n = devices.filter(
                (d) => v === "all" || d.vendor === v,
              ).length;
              return (
                <button
                  type="button"
                  key={v}
                  aria-pressed={vendor === v}
                  disabled={busy || !n}
                  onClick={() => {
                    if (v !== vendor) {
                      setVendor(v);
                      choose([]);
                    }
                  }}
                >
                  {v === "all" ? "전체" : v + " " + backupFormat(v)}{" "}
                  <span>{n}</span>
                </button>
              );
            })}
          </div>
        )}
        {devices.length ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>
                    <input
                      type="checkbox"
                      aria-label="전체 장비 선택"
                      disabled={busy || !eligible.length}
                      checked={all}
                      onChange={() =>
                        choose(all ? [] : eligible.map((d) => d.id))
                      }
                    />
                  </th>
                  <th>장비 · 관리 주소</th>
                  <th>백업 형식</th>
                  <th>실행 버전</th>
                  <th>백업 상태</th>
                  <th>최근 정상 백업</th>
                  <th>예약 · 한국 시각</th>
                </tr>
              </thead>
              <tbody>
                {devices.filter(matches).map((d) => {
                  const r = reports[d.id],
                    last = r?.history[0],
                    ok = selected.includes(d.id),
                    cached = live && !ready.includes(d.id),
                    phase = r?.phase || "idle";
                  const text =
                    live && !d.paired
                      ? "연결 파일 필요"
                      : d.busy
                        ? "장비 작업 중"
                        : !r
                          ? "상태 미수집"
                          : phases[phase] ||
                            (!last ? "백업 대기" : statuses[last.status]);
                  return (
                    <tr key={d.id} className={ok ? "os-selected" : ""}>
                      <td>
                        <input
                          type="checkbox"
                          disabled={busy || !eligible.includes(d)}
                          aria-label={d.name + " 선택"}
                          checked={ok && eligible.includes(d)}
                          onChange={() =>
                            choose(
                              ok
                                ? selected.filter((k) => k !== d.id)
                                : [...selected, d.id],
                            )
                          }
                        />
                      </td>
                      <td>
                        <div className="os-line">
                          <Mark name={d.vendor} />
                          <div>
                            <b>{d.name}</b>
                            <small>
                              {d.model} · {d.mgmtIp}
                            </small>
                          </div>
                        </div>
                      </td>
                      <td>
                        <span className={"uc-format " + backupFormat(d.vendor)}>
                          {backupFormat(d.vendor)}
                        </span>
                        <small>
                          {d.vendor === "Alteon"
                            ? "SSH · /c/dump"
                            : "iControl · SFTP"}
                        </small>
                      </td>
                      <td>
                        {d.software?.version || d.version}
                        <small>{d.haRole}</small>
                      </td>
                      <td>
                        <span
                          className={
                            "os-chip " +
                            (cached
                              ? "gray"
                              : phase === "storage"
                                ? "bad"
                                : phase !== "idle"
                                  ? ""
                                  : !last
                                    ? "gray"
                                    : last.status === "success"
                                      ? "ok"
                                      : "bad")
                          }
                        >
                          {text}
                        </span>
                        {cached && r ? (
                          <small>저장된 상태 · {date(r.reportedAt)}</small>
                        ) : phase === "transfer" && !!r?.total ? (
                          <small>
                            {Math.floor((100 * r.received) / r.total)}%
                          </small>
                        ) : null}
                      </td>
                      <td>
                        {date(r?.latest?.at)}
                        <small>{size(r?.latest?.size)}</small>
                      </td>
                      <td>
                        {r ? planLabel(r.plan) : "—"}
                        {r?.nextAt && <small>다음 {date(r.nextAt)}</small>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : null}
        {live && !paired.length && (
          <div className="os-setup">
            <Info size={17} />
            <span>먼저 F5 BIG-IP 또는 Alteon 장비를 연결하세요.</span>
            <button className="btn" onClick={connect}>
              장비 연결
            </button>
          </div>
        )}
        {mode && targets.length > 0 ? (
          <div className="os-review" ref={editor}>
            <div className="uc-between">
              <h3>
                {labels[mode]} · {targets.length}대
              </h3>
              <button
                className="icon-btn"
                disabled={busy}
                aria-label="작업 취소"
                onClick={() => setMode(undefined)}
              >
                <X size={17} />
              </button>
            </div>
            <p>{targetNames}</p>
            {mode === "plan" ? (
              <>
                <div className="uc-options">
                  <label>
                    실행 주기
                    <select
                      disabled={busy}
                      value={plan.frequency}
                      onChange={(e) =>
                        setPlan({
                          ...plan,
                          frequency: e.target.value as Plan["frequency"],
                        })
                      }
                    >
                      <option value="daily">매일</option>
                      <option value="weekly">매주</option>
                      <option value="off">예약 끄기</option>
                    </select>
                  </label>
                  {plan.frequency === "weekly" && (
                    <label>
                      요일
                      <select
                        disabled={busy}
                        value={plan.weekday}
                        onChange={(e) =>
                          setPlan({ ...plan, weekday: Number(e.target.value) })
                        }
                      >
                        {days.map((v, i) => (
                          <option key={i} value={i}>
                            {v}요일
                          </option>
                        ))}
                      </select>
                    </label>
                  )}
                  {plan.frequency !== "off" && (
                    <label>
                      실행 시각 (KST)
                      <input
                        disabled={busy}
                        type="time"
                        value={plan.clock}
                        onChange={(e) =>
                          setPlan({ ...plan, clock: e.target.value })
                        }
                      />
                    </label>
                  )}
                </div>
                <p>
                  선택한 장비의 기존 예약을 교체합니다.{" "}
                  {plan.frequency !== "off"
                    ? "관리 PC에서 프로그램이 실행 중이어야 합니다. 15분 넘게 늦으면 해당 회차를 건너뜁니다."
                    : "진행 중인 백업은 완료됩니다."}
                </p>
              </>
            ) : (
              <p>
                {mode === "manual"
                  ? "선택한 장비의 구성을 새 파일로 저장합니다. F5는 UCS 생성 시 암호화를 요청하고 Alteon은 평문 CFG로 보관합니다."
                  : "최신 파일을 다시 읽고 크기와 SHA-256을 대조합니다. 복구 테스트는 별도로 필요합니다."}
              </p>
            )}
            <div className="os-actions">
              <button
                className="btn primary"
                disabled={
                  busy || (mode === "plan" ? !validPlan(plan) : working)
                }
                onClick={() => act(mode, targets)}
              >
                {!live ? "모의 " : ""}
                {mode === "plan"
                  ? "예약 저장"
                  : mode === "verify"
                    ? "재검증 실행"
                    : "백업 실행"}
              </button>
            </div>
          </div>
        ) : (
          <div className="os-foot">
            {live
              ? "웹에는 마지막으로 확인한 상태가 표시됩니다. 같은 관리 PC에서 상태를 불러와 최신 이력을 확인하세요."
              : "장비를 선택한 뒤 즉시 백업 또는 예약 설정을 눌러 보세요."}
          </div>
        )}
      </section>
      <section className="panel">
        <div className="os-heading">
          <div className="os-line">
            <h2>백업 이력</h2>
            <span className="count-pill">{history.length}</span>
          </div>
          <select
            aria-label="백업 이력 장비"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          >
            <option value="">전체 장비</option>
            {devices.map((d) => (
              <option value={d.id} key={d.id}>
                {d.name}
              </option>
            ))}
          </select>
        </div>
        {history.length ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>완료 시각 (KST)</th>
                  <th>장비</th>
                  <th>구분</th>
                  <th>파일 크기</th>
                  <th>결과</th>
                  <th>검증 정보</th>
                </tr>
              </thead>
              <tbody>
                {history.map(({ d, r }) => (
                  <tr key={r.id}>
                    <td>{date(r.at)}</td>
                    <td>
                      {d.name}{" "}
                      <span className={"uc-format " + backupFormat(d.vendor)}>
                        {backupFormat(d.vendor)}
                      </span>
                    </td>
                    <td>
                      {!live ? "모의 " : ""}
                      {labels[r.trigger]}
                    </td>
                    <td>{size(r.size)}</td>
                    <td>
                      <span
                        className={
                          "os-chip " + (r.status === "success" ? "ok" : "bad")
                        }
                      >
                        {statuses[r.status]}
                      </span>
                    </td>
                    <td className="uc-info">
                      <button
                        className="text-btn"
                        aria-expanded={open === r.id}
                        onClick={() => setOpen(open === r.id ? "" : r.id)}
                      >
                        {open === r.id ? "접기" : "상세 보기"}
                      </button>
                      {open === r.id && (
                        <div>
                          <b>{r.message}</b>
                          {r.name && (
                            <small>
                              {reports[d.id].folder}/{r.name}
                            </small>
                          )}
                          {r.sha256 && (
                            <small>
                              SHA-256 · <code>{r.sha256}</code>
                            </small>
                          )}
                          {r.remote && r.status !== "success" && (
                            <small>장비에서 확인할 파일 · {r.remote}</small>
                          )}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="os-empty">
            <Archive size={23} />
            표시할 백업 이력이 없습니다.
          </div>
        )}
        <div className="os-foot">
          장비별 최근 30건을 표시합니다. 관리 PC의 백업 파일은 자동 삭제하지
          않습니다. 복원 가능 여부는 별도의 복구 시험으로 확인하세요.
        </div>
      </section>
    </div>
  );
}
