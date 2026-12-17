"use client";
import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowRight,
  ArrowRightLeft,
  ClipboardList,
  Code2,
  Download,
  FileJson,
  FileUp,
  ShieldCheck,
  ShieldAlert,
  ChevronDown,
  LockKeyhole,
  Search,
  TriangleAlert,
} from "lucide-react";
import type { State } from "@/lib/types";
import { showBaseline } from "./operations";
import { latestShowFile } from "./backups";
import type { Baseline } from "@/lib/operations";
import {
  compile,
  examples,
  fromDevice,
  fromRows,
  names,
  parseBackup,
  renderDraft,
  vendors,
  type Vendor,
  type Source,
  type PlanRow,
} from "@/lib/migration";
import { Mark } from "./overview";
type Props = { state: State; initial: string; live: boolean };
type Input = "latest" | "saved" | "file";
const time = (at: string) =>
  at && Number.isFinite(Date.parse(at))
    ? new Date(at).toLocaleString("ko-KR", {
        timeZone: "Asia/Seoul",
        hour12: false,
      }) + " KST"
    : "시각 미확인";
const saveExport = (name: string, content: string, type = "text/plain") => {
  const a = document.createElement("a");
  a.download = name;
  a.href = URL.createObjectURL(
    new Blob([content], { type: type + ";charset=utf-8" }),
  );
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
};
const fail = (e: unknown) =>
  e instanceof Error ? e.message : "구성을 읽지 못했습니다.";
const formats = {
  F5: "tmsh",
  Alteon: "CLI",
  A10: "aXAPI 객체",
  NetScaler: "NITRO 객체",
};
const status = (p: PlanRow) =>
  p.errors.length ? "보류" : p.flags.length ? "검토 필요" : "기본 매핑";
const adm = (value: number) =>
  value === 1 ? "ENA" : value === 0 ? "DIS" : "미확인";
const suggestion = (v: string): Vendor => (v === "F5" ? "Alteon" : "F5");
export function Migration(props: Props) {
  const { state } = props;
  if (!state.isOwner || state.preview || state.account.role !== "owner")
    return (
      <section className="panel initial-state">
        <LockKeyhole size={32} />
        <h2>총괄 관리자 전용 메뉴입니다</h2>
        <p>
          구성 파일 분석과 변환 초안 내보내기는 총괄 관리자 계정으로 이용할 수
          있습니다.
        </p>
      </section>
    );
  return <Workspace {...props} />;
}
let showDraft: {
  id: string; kind: Input; halt: boolean; to: Vendor; target: string;
  prefix: string; start: string; imported?: Source;
} | undefined;
function Workspace({ state, initial, live }: Props) {
  const show = !live && state.account.id.startsWith("show-") && state.devices.every(d => d.source === "demo");
  const prior = show && showDraft && state.devices.some(d => d.id === showDraft?.id && !d.restricted)
    ? showDraft : undefined;
  const devices = state.devices.filter((x) => !x.restricted);
  const first =
    devices.find((d) => d.id === (prior?.id || initial)) ||
    devices.find((d) => state.services.some((s) => s.deviceId === d.id)) ||
    devices[0];
  const [halt, setHalt] = useState(prior?.halt ?? false),
    [kind, setKind] = useState<Input>(prior?.kind || (first ? "latest" : "file")),
    [id, setId] = useState(first?.id || ""),
    [to, setTo] = useState<Vendor>(prior?.to || suggestion(first?.vendor)),
    [target, setTarget] = useState(prior?.target || ""),
    [prefix, setPrefix] = useState(prior?.prefix ?? "mig"),
    [start, setStart] = useState(prior?.start ?? "100");
  const [imported, setImported] = useState<Source | undefined>(prior?.imported),
    [error, setError] = useState(""),
    [loading, setLoading] = useState(false),
    [revision, setRevision] = useState(0);
  useEffect(() => {
    if (show) showDraft = { halt, id, kind, to, target, prefix, start, imported };
  }, [show, halt, id, kind, to, target, prefix, start, imported]);
  const src = devices.find((d) => d.id === id),
    active = kind === "file" ? undefined : src;
  const targets = devices.filter((d) => d.vendor === to && d.id !== active?.id),
    dst = targets.find((d) => d.id === target);
  const fileRef = useRef<HTMLInputElement>(null),
    seq = useRef(0);
  const [saved, setSaved] = useState<{
    key: string;
    value?: Source;
    message?: string;
  }>();
  const refKey = JSON.stringify([id, state.fetchedAt, revision]);
  function readBaseline() {
    if (kind !== "saved" || !active) return;
    if (!show) return saved?.key === refKey ? saved : undefined;
    try {
      const ref = showBaseline(state, active.id);
      if (!ref) throw Error("구성 비교에서 이 장비의 기준을 저장해 주세요.");
      return {key: refKey, value: fromRows(ref.rows, active.name, active.vendor, ref.at, "demo")};
    } catch (e) {
      return {key: refKey, message: fail(e)};
    }
  }
  const baseline = readBaseline();
  const source =
    kind === "latest"
      ? active
        ? fromDevice(active, state)
        : undefined
      : kind === "saved"
        ? baseline?.value
        : imported;
  const dest = dst ? fromDevice(dst, state) : undefined;
  const message = kind === "saved" ? baseline?.message : error;
  const sourceName = active?.vendor || source?.vendor;
  function reset(next: Input, newId = id) {
    seq.current++;
    setKind(next);
    setId(newId);
    setTarget("");
    setImported(undefined);
    setError("");
    setLoading(false);
    setRevision((r) => r + 1);
    if (next !== "file") setPrefix("mig");
    if (next !== "file")
      setTo(suggestion(devices.find((d) => d.id === newId)?.vendor || ""));
  }
  useEffect(() => {
    if (kind !== "saved" || !active) return;
    if (show) return;
    const ctrl = new AbortController();

    (async () => {
      try {
        const res = await fetch(
          "/api/baseline?device=" + encodeURIComponent(active.id),
          { signal: ctrl.signal, cache: "no-store" },
        );
        const body = (await res.json()) as {
          baseline?: Baseline;
          error?: string;
        };
        if (!res.ok) throw Error(body.error || "기준을 조회하지 못했습니다.");
        if (!body.baseline)
          throw Error(
            "저장된 기준이 없습니다. 마지막 수집본이나 백업 파일을 선택하세요.",
          );
        const { at, rows } = body.baseline;
        if (!ctrl.signal.aborted)
          setSaved({
            key: refKey,
            value: fromRows(
              rows,
              active.name,
              active.vendor,
              at,
              active.source,
            ),
          });
      } catch (e) {
        if (!ctrl.signal.aborted) setSaved({ key: refKey, message: fail(e) });
      }
    })();
    return () => ctrl.abort();
  }, [active, kind, refKey, show]);
  async function readFile(file: File | "Alteon" | "F5") {
    reset("file");
    setLoading(true);
    const request = seq.current;
    try {
      if (typeof file !== "string" && file.size > 5 * 1024 * 1024)
        throw Error("최대 파일 크기는 5MB입니다.");
      const value =
        typeof file === "string"
          ? {
              ...parseBackup(
                examples[file],
                file === "F5" ? "예제 bigip.conf" : "예제 alteon.cfg",
              ),
              data: "sample",
            }
          : parseBackup(await file.text(), file.name);
      if (request === seq.current) {
        setImported(value);
        setPrefix("mig");
        setTo(suggestion(value.vendor));
      }
    } catch (e) {
      if (request === seq.current) setError(fail(e));
    } finally {
      if (request === seq.current) setLoading(false);
    }
  }
  const valid =
    /^[a-z][a-z0-9_]{0,14}$/.test(prefix) && /^[1-9]\d{0,3}$/.test(start);
  const plans =
    source && valid ? compile(source, to, prefix, +start, dest) : [];
  const targetNote = !dst
    ? "대상 미비교 · 기존 VIP와 객체 ID 확인 필요"
    : !dest?.items.length
      ? "대상 수집본이 비어 있어 충돌 확인 불가"
      : (dst.stale || dst.status === "offline" ? "과거 수집본 · " : "") +
        time(dest.at) +
        " · 서비스 " +
        dest.items.length +
        "개 비교 · 객체 ID 별도 확인";
  const guidance =
    to === "Alteon"
      ? "Alteon 6024 OS 30.x 문법과 가용 ID를 별도로 검증하세요."
      : to === "F5"
        ? "r10600은 BIG-IP 테넌트 기준입니다. F5OS 설정은 별도로 구성하세요."
        : "객체별 검토용 JSON입니다. 대상 버전의 API 스키마를 확인하세요.";
  return (
    <div className="mig">
      <section className="panel">
        <div className="mg-head">
          <div className="mg-inline">
            <span className="mg-sign">
              <ArrowRightLeft size={19} />
            </span>
            <div>
              <h2>벤더 간 구성 변환</h2>
              <p>
                VIP와 서버 연결을 옮길 수 있는지 확인하고 검토용 초안을
                만듭니다.
              </p>
            </div>
          </div>
          <div className="mg-switch">
            {["계획 교체", "긴급 대체 (HALT)"].map((m, i) => (
              <button
                key={m}
                aria-pressed={halt === !!i}
                onClick={() => setHalt(!!i)}
              >
                {m}
              </button>
            ))}
          </div>
        </div>
        {halt && (
          <div className="mg-callout hot">
            <TriangleAlert size={16} />
            <span>
              <b>원본 접속 없이 복구 준비</b> · 장애 전 수집 시각과 변경 이력을
              대조하세요. 자료가 없으면 동기화된 HA 상대 장비 또는 별도 백업이
              필요합니다. 기존 세션은 복원되지 않습니다.
            </span>
          </div>
        )}
        <div className="mg-flow">
          <div className="mg-side">
            <div className="mg-cap">
              <span>원본 구성</span>
              {sourceName && (
                <span className="mg-make">
                  <Mark name={sourceName} />
                  {sourceName}
                </span>
              )}
            </div>
            <select
              aria-label="원본 구성 방식"
              value={kind}
              onChange={(e) => reset(e.target.value as Input)}
            >
              <option value="latest">마지막 수집본</option>
              <option value="saved">저장된 비교 기준</option>
              <option value="file">백업 파일 · 예제</option>
            </select>
            {kind === "file" ? (
              <>
                <input
                  hidden
                  type="file"
                  ref={fileRef}
                  accept=".cfg,.txt,.conf,.json,.log,.backup,.dump"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    e.target.value = "";
                    if (f) void readFile(f);
                  }}
                />
                <button
                  className="btn mg-file"
                  onClick={() => fileRef.current?.click()}
                >
                  <FileUp size={16} />
                  <span>{source?.name || "백업 파일 열기"}</span>
                </button>
                <div className="mg-examples">
                  예제 열기{" "}
                  {(["Alteon", "F5"] as const).map((k) => (
                    <button key={k} onClick={() => readFile(k)}>
                      {k} 예제
                    </button>
                  ))}
                  {show && devices.map(d => {
                    const blob = latestShowFile(d.id);
                    return blob ? <button key={d.id} onClick={() =>
                      readFile(new File([blob], "DEMO.json", {type: blob.type}))
                    }>{d.name} 최근 백업</button> : null;
                  })}
                  {source && (
                    <button onClick={() => reset("file")}>비우기</button>
                  )}
                </div>
                <small>
                  Alteon CLI · F5 bigip.conf · 구성 비교 JSON
                  <br />
                  UTF-8, 최대 5MB · 브라우저 안에서만 분석 · 개인키 제외
                </small>
              </>
            ) : (
              <>
                <select
                  aria-label="원본 장비"
                  value={active?.id || ""}
                  onChange={(e) => reset(kind, e.target.value)}
                >
                  {!active && <option value="">장비 선택</option>}
                  {devices.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.name} · {d.model}
                      {d.status === "offline" ? " (오프라인)" : ""}
                    </option>
                  ))}
                </select>
                <small>
                  {active
                    ? (kind === "saved" ? "기준 저장" : "수집") +
                      " · " +
                      time(source?.at || "")
                    : "원본을 선택하거나 백업 파일을 여세요."}
                </small>
              </>
            )}
          </div>
          <div className="mg-arrow">
            <ArrowRight size={22} />
          </div>
          <div className="mg-side">
            <div className="mg-cap">
              <span>교체 대상</span>
              <span className="mg-make">
                <Mark name={to} />
                {formats[to]}
              </span>
            </div>
            <select
              aria-label="대상 벤더"
              value={to}
              onChange={(e) => {
                setTo(e.target.value as Vendor);
                setTarget("");
              }}
            >
              {vendors.map((v) => (
                <option key={v} value={v}>
                  {names[v]}
                </option>
              ))}
            </select>
            <select
              aria-label="비교 대상 장비"
              value={dst?.id || ""}
              onChange={(e) => setTarget(e.target.value)}
            >
              <option value="">신규 장비 가정 · 충돌 미확인</option>
              {targets.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name} · {d.model} {d.version}
                </option>
              ))}
            </select>
            <small>{targetNote}</small>
          </div>
        </div>
        <div className="mg-settings">
          <div className="mg-inline">
            {to !== "Alteon" && (
              <label>
                객체 접두어
                <input
                  value={prefix}
                  maxLength={15}
                  onChange={(e) => setPrefix(e.target.value)}
                />
              </label>
            )}
            <label>
              시작 번호
              <input
                inputMode="numeric"
                maxLength={4}
                value={start}
                onChange={(e) => setStart(e.target.value)}
              />
            </label>
          </div>
          <small>
            {!valid ? (
              <span className="mg-bad">
                영문 소문자로 시작하는 소문자·숫자·밑줄 접두어와 1~9999 사이
                번호가 필요합니다.
              </span>
            ) : (
              guidance
            )}
          </small>
        </div>
        {source && (
          <div
            className={
              "mg-callout " +
              (halt || active?.stale || active?.status === "offline"
                ? "hot"
                : "")
            }
          >
            <ShieldCheck size={16} />
            <span>
              {(source.data === "sample" || source.data === "demo"
                ? "예제 데이터 · "
                : "") +
                (kind === "file"
                  ? source.name + " · " + time(source.at) + " · "
                  : "")}
              {source.note}
            </span>
          </div>
        )}
        {message && (
          <div className="mg-callout hot" role="alert">
            <ShieldAlert size={17} />
            {message}
          </div>
        )}
      </section>
      {source?.items.length && valid ? (
        <Results
          key={[
            id,
            live,
            kind,
            revision,
            to,
            dst?.id,
            prefix,
            start,
            halt,
            state.fetchedAt,
          ].join("/")}
          {...{
            source,
            plans,
            to,
            prefix,
            start: +start,
            halt,
            targetNote,
            guidance,
          }}
          show={show}
          targetName={dst?.name}
          kind={kind}
        />
      ) : (
        <section className="panel mg-empty">
          <FileJson size={27} />
          <h2>
            {loading || (kind === "saved" && active && !baseline)
              ? "구성 확인 중"
              : !valid
                ? "객체 생성 규칙을 확인하세요"
                : kind === "file"
                  ? "백업 파일이나 예제를 선택하세요"
                  : "분석할 서비스가 없습니다"}
          </h2>
          <p>
            운영 장비에 연결하거나 설정을 적용하지 않습니다. 개인키와 계정
            정보는 미리 제거하세요.
          </p>
          {kind !== "file" && (
            <button className="btn" onClick={() => reset("file")}>
              백업 파일 · 예제 열기
            </button>
          )}
        </section>
      )}
    </div>
  );
}

type ResultsProps = {
  show: boolean;
  source: Source;
  plans: PlanRow[];
  to: Vendor;
  prefix: string;
  start: number;
  halt: boolean;
  targetNote: string;
  targetName?: string;
  kind: Input;
  guidance: string;
};
const cell = (v: string | number) => {
  const s = String(v).replace(/[\x00-\x1f]/g, " ");
  return (
    '"' + (/^\s*[=+@-]/.test(s) ? "'" : "") + s.replaceAll('"', '""') + '"'
  );
};
function Results({
  show,
  source,
  plans,
  to,
  prefix,
  start,
  halt,
  targetNote,
  targetName,
  kind,
  guidance,
}: ResultsProps) {
  const [tab, setTab] = useState(0),
    [filter, setFilter] = useState("전체"),
    [query, setQuery] = useState(""),
    [open, setOpen] = useState<number>(),
    [page, setPage] = useState(0);
  const [selected, setSelected] = useState(
      () => new Set(plans.filter((p) => !p.errors.length).map((p) => p.index)),
    ),
    [checked, setChecked] = useState<number[]>([]);
  const ready = plans.filter((p) => !p.errors.length),
    review = ready.filter((p) => p.flags.length),
    skip = plans.length - ready.length;
  const draft = useMemo(
    () => renderDraft(plans, to, prefix, start, selected),
    [plans, to, prefix, start, selected],
  );
  const q = query.trim().toLowerCase();
  const filtered = plans.filter(
    (p) =>
      (filter === "전체" || status(p) === filter) &&
      (!q ||
        [
          p.portId,
          p.s.name,
          p.s.pool,
          p.serviceId,
          p.poolId,
          ...p.s.members.map((m) => m.ip + ":" + m.port),
        ]
          .join(" ")
          .toLowerCase()
          .includes(q)),
  );
  const per = 30,
    shown = filtered.slice(page * per, (page + 1) * per);
  const selectable = filtered.filter((p) => !p.errors.length);
  const all =
    !!selectable.length && selectable.every((p) => selected.has(p.index));
  function toggle(rows: PlanRow[], value: boolean) {
    const next = new Set(selected);
    for (const r of rows) {
      if (r.errors.length) continue;
      if (value) next.add(r.index);
      else next.delete(r.index);
    }
    setSelected(next);
    setChecked([]);
  }
  const checks = [
    halt
      ? "장애 전 백업 시각과 마지막 변경 이력을 대조하고 HA 상대 장비가 VIP를 인계했는지 확인"
      : "작업 시간과 변경 동결 시점을 정하고 원본·대상 백업 및 원복 경로 확보",
    "보류·제외 서비스와 공유 그룹을 검토하고 전체 VIP, 서비스, Real 매핑 수를 원본과 대조",
    "대상 버전, 라이선스, 용량, 기존 객체 이름·ID·IP 중복과 파티션 확인",
    "격리망에서 VLAN, 라우팅, 게이트웨이, SNAT/PIP, 응답 경로와 VIP의 ARP 소유권 확인",
    "분산 방식, 세션 유지 및 타임아웃, 헬스 체크, TLS 인증서, iRule·정책, 모니터 실패 시 동작 재현",
    "테스트 트래픽으로 ENA/DIS, 응답 시간, 연결 유지, 부하 분산과 HA 전환 검증",
    halt
      ? "대체 장비가 실패하면 사용할 예비 경로 또는 DR을 확보하고 장애 장비 재기동 시 VIP 중복 방지"
      : "원복 기준과 담당자를 정하고 기존 장비로 경로를 되돌리는 절차 검증",
    "전환 승인 후 신규 장비를 재수집하고 서비스별 응답과 오류율을 기존 기록과 비교",
  ];
  const filename =
    "l4-" +
    (source.data === "demo" || source.data === "sample" ? "sample-" : "") +
    to +
    "-" +
    (halt ? "recovery" : "planned");
  const json = to === "A10" || to === "NetScaler";
  function exportFile(name: string, content: string, type?: string) {
    saveExport(name, content, type);
    if (show) window.dispatchEvent(new CustomEvent("l4-show-log", {detail: {
      action: name.endsWith(".csv") ? "마이그레이션 매핑 내보내기" :
        name.endsWith("-review.json") ? "마이그레이션 검토서 내보내기" : "마이그레이션 초안 내보내기",
      target: (kind === "file" ? "파일" : source.vendor) + " → " + to,
      reason: "선택 " + selected.size + "개 · 보류 " + skip + "개",
    }}));
  }
  function csv() {
    const lines: (string | number)[][] = [
      [
        "원본",
        "벤더",
        "서비스",
        "VIP",
        "VPort",
        "원본 프로토콜",
        "그룹",
        "Real IP",
        "Real Port",
        "관리",
        "대상",
        "VS 후보",
        "Pool 후보",
        "분산 방식 후보",
        "판정",
        "초안 포함",
        "사유 및 차이",
      ],
    ];
    for (const p of plans)
      for (const m of p.s.members.length ? p.s.members : [null])
        lines.push([
          source.name,
          source.vendor,
          p.s.name,
          p.s.vip,
          p.s.port,
          p.s.protocol,
          p.s.pool,
          m?.ip || "",
          m?.port || "",
          m ? adm(m.enabled) : "",
          to,
          p.serviceId,
          p.poolId,
          p.targetMethod,
          status(p),
          selected.has(p.index) ? "Y" : "N",
          [...p.errors, ...p.flags, ...p.diff].join(" / "),
        ]);
    exportFile(
      filename + "-mapping.csv",
      "\ufeff" + lines.map((l) => l.map(cell).join(",")).join("\r\n"),
      "text/csv",
    );
  }
  function report() {
    const { items, ...origin } = source;
    exportFile(
      filename + "-review.json",
      JSON.stringify(
        {
          generatedAt: new Date().toISOString(),
          mode: halt ? "HALT" : "계획 교체",
          reviewOnly: true,
          source: { ...origin, kind, services: items.length },
          destination: {
            vendor: to,
            targetName,
            targetNote,
            guidance,
            start,
            prefix: to === "Alteon" ? undefined : prefix,
          },
          total: plans.length,
          included: selected.size,
          blocked: skip,
          checks: checks.map((task, i) => ({
            task,
            checked: checked.includes(i),
          })),
          services: plans.map((p) => ({
            ...p,
            included: selected.has(p.index),
            status: status(p),
          })),
        },
        null,
        2,
      ),
      "application/json",
    );
  }
  return (
    <section className="panel mg-result">
      <div className="mg-head">
        <div className="mg-inline">
          <h2>서비스 분석</h2>
          <span className="count-pill">{plans.length}</span>
          <span className="mg-stats">
            기본 매핑 <b>{ready.length - review.length}</b>　검토 필요{" "}
            <b>{review.length}</b>　보류 <b>{skip}</b>
          </span>
        </div>
        <div className="mg-actions">
          <button className="btn" onClick={csv}>
            <Download size={15} />
            매핑표 CSV
          </button>
          <button className="btn" onClick={report}>
            <ClipboardList size={15} />
            검토 보고서
          </button>
        </div>
      </div>
      <div className="mg-tabs">
        {["매핑 결과", "변환 초안", "전환 점검"].map((label, i) => (
          <button key={i} aria-pressed={tab === i} onClick={() => setTab(i)}>
            {label}
            {i === 1
              ? " · " + selected.size
              : i === 2
                ? " · " + checked.length + "/" + checks.length
                : ""}
          </button>
        ))}
      </div>
      {tab === 0 ? (
        <>
          <div className="mg-tools">
            <div className="mg-inline">
              <label className="mg-search">
                <Search size={16} />
                <input
                  aria-label="매핑 검색"
                  value={query}
                  placeholder="서비스, VIP, Real IP, 그룹"
                  onChange={(e) => {
                    setQuery(e.target.value);
                    setPage(0);
                  }}
                />
              </label>
              <select
                aria-label="판정 필터"
                value={filter}
                onChange={(e) => {
                  setFilter(e.target.value);
                  setPage(0);
                }}
              >
                {["전체", "기본 매핑", "검토 필요", "보류"].map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
            </div>
            <button
              className="btn primary"
              disabled={!draft}
              onClick={() => setTab(1)}
            >
              <Code2 size={16} />
              선택 {selected.size}건 초안 보기
            </button>
          </div>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>
                    <input
                      type="checkbox"
                      aria-label="검색 결과 전체 선택"
                      checked={all}
                      disabled={!selectable.length}
                      onChange={(e) => toggle(selectable, e.target.checked)}
                    />
                  </th>
                  <th>원본 서비스 · 그룹</th>
                  <th>VIP · 포트</th>
                  <th>서버</th>
                  <th>대상 VS · 그룹</th>
                  <th>판정</th>
                  <th>상세</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((p) => {
                  const { s, index } = p,
                    expanded = open === index,
                    block = !!p.errors.length;
                  return (
                    <Fragment key={index}>
                      <tr
                        className={"click-row " + (expanded ? "mg-open" : "")}
                        onClick={() => setOpen(expanded ? undefined : index)}
                      >
                        <td onClick={(e) => e.stopPropagation()}>
                          <input
                            type="checkbox"
                            disabled={block}
                            aria-label={s.name + " 선택"}
                            checked={selected.has(index)}
                            onChange={(e) => toggle([p], e.target.checked)}
                          />
                        </td>
                        <td>
                          <b>{s.name}</b>
                          <small>{s.pool || "그룹 미확인"}</small>
                        </td>
                        <td>
                          {p.portId}
                          <small>{s.protocol || "미확인"}</small>
                        </td>
                        <td>
                          {s.members.length}대
                          <small>
                            DIS{" "}
                            {s.members.filter((m) => m.enabled === 0).length}
                          </small>
                        </td>
                        <td>
                          {p.serviceId}
                          <small>{p.poolId}</small>
                        </td>
                        <td>
                          <span
                            className={
                              "mg-grade " +
                              (block ? "bad" : p.flags.length ? "warn" : "ok")
                            }
                          >
                            {status(p)}
                            {block
                              ? " " + p.errors.length
                              : p.flags.length
                                ? " " + p.flags.length
                                : ""}
                          </span>
                          {p.conflict && <small>{p.conflict}</small>}
                        </td>
                        <td>
                          <button
                            aria-label={s.name + " 상세"}
                            aria-expanded={expanded}
                            className="mg-chevron"
                          >
                            <ChevronDown size={16} />
                          </button>
                        </td>
                      </tr>
                      {expanded && (
                        <tr>
                          <td colSpan={7} className="mg-details">
                            <div>
                              <div>
                                <b>서버 매핑</b>
                                <p>
                                  {s.method || "미수집"} →{" "}
                                  {p.targetMethod || "직접 결정"}
                                </p>
                                {!s.members.length && (
                                  <p>확인된 Real Server가 없습니다.</p>
                                )}
                                {s.members.map((m, i) => (
                                  <div key={i} className="mg-endpoint">
                                    <code>
                                      {m.ip}:{m.port}
                                    </code>
                                    <span>{adm(m.enabled)}</span>
                                  </div>
                                ))}
                              </div>
                              <div>
                                <b>판정 근거와 검증 항목</b>
                                {p.errors.map((e, i) => (
                                  <p key={i} className="mg-bad">
                                    · {e}
                                  </p>
                                ))}
                                {p.diff.map((e, i) => (
                                  <p key={i}>· {e}</p>
                                ))}
                                {p.flags.map((e, i) => (
                                  <p key={i}>· {e}</p>
                                ))}
                                {!p.errors.length && !p.flags.length && (
                                  <p>
                                    기본 매핑을 생성할 수 있습니다. 공통 점검
                                    항목은 별도로 확인하세요.
                                  </p>
                                )}
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
                {!shown.length && (
                  <tr>
                    <td colSpan={7} className="mg-none">
                      조건에 맞는 서비스가 없습니다.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <div className="mg-foot">
            <span>
              행을 열어 매핑과 판정 근거를 확인하세요. 초안에는 선택한 서비스만
              포함됩니다.
            </span>
            {filtered.length > per && (
              <div className="mg-inline">
                <button disabled={!page} onClick={() => setPage(page - 1)}>
                  이전
                </button>
                {page + 1} / {Math.ceil(filtered.length / per)}
                <button
                  disabled={(page + 1) * per >= filtered.length}
                  onClick={() => setPage(page + 1)}
                >
                  다음
                </button>
              </div>
            )}
          </div>
        </>
      ) : tab === 1 ? (
        <div className="mg-view">
          <div className="mg-tools">
            <div>
              <h3>
                {names[to]} · {formats[to]} 초안
              </h3>
              <p>
                총 {plans.length}개 중 {selected.size}개 포함 · {skip}개 보류 ·{" "}
                {ready.length - selected.size}개 선택 해제
              </p>
            </div>
            <button
              className="btn primary"
              disabled={!draft}
              onClick={() =>
                exportFile(
                  filename + "-draft." + (json ? "json" : "txt"),
                  draft,
                  json ? "application/json" : "text/plain",
                )
              }
            >
              <Download size={16} />
              초안 다운로드
            </button>
          </div>
          <div className="mg-callout hot">
            <TriangleAlert size={17} />
            <span>
              VIP는 비활성으로 생성합니다. ARP 응답과 기존 객체 충돌 가능성이
              있으므로 격리망에서 검증하세요. 헬스 체크, 세션 유지, SNAT, TLS,
              정책, HA는 별도로 구성해야 합니다. {guidance}
            </span>
          </div>
          <pre>
            {draft || "매핑 결과에서 보류되지 않은 서비스를 선택하세요."}
          </pre>
        </div>
      ) : (
        <div className="mg-view">
          <div className="mg-tools">
            <div>
              <h3>{halt ? "긴급 대체" : "계획 교체"} 점검표</h3>
              <p>
                작업자가 직접 확인한 항목을 표시하세요. 체크 결과는 검토
                보고서에 포함됩니다.
              </p>
            </div>
          </div>
          <div className="mg-checklist">
            {checks.map((c, i) => (
              <label key={c}>
                <input
                  type="checkbox"
                  checked={checked.includes(i)}
                  onChange={(e) =>
                    setChecked(
                      e.target.checked
                        ? [...checked, i]
                        : checked.filter((x) => x !== i),
                    )
                  }
                />
                {c}
              </label>
            ))}
          </div>
        </div>
      )}
      <div className="mg-callout">
        <ShieldCheck size={16} />
        <span>
          검토 전용 · 장비에 전송하거나 적용하지 않습니다. 원본 서비스 수와
          대조하세요. 내보낸 파일에는 내부 주소가 포함될 수 있습니다.
        </span>
      </div>
    </section>
  );
}
