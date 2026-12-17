"use client";
import { useRef, useState } from "react";
import {
  AlertTriangle,
  Cable,
  CircleCheck,
  Download,
  FileKey2,
  KeyRound,
  Link2,
  LockKeyhole,
  Monitor,
  Plus,
  RefreshCw,
  Unplug,
  X,
} from "lucide-react";
import type { Device } from "@/lib/types";
import { alteonCandidates, collectAlteon, type Outcome } from "@/lib/alteon";
import {
  F5_BATCH_LIMIT, F5_BUILD, collectSelectedF5, f5Block, type F5Outcome,
} from "@/lib/f5-collection";
import { Mark } from "./overview";

type Result = {
  lab?: string;
  mode?: "pc" | "web";
  build?: string;
  host?: string;
  port?: number;
  ucs?: boolean;
  backupKind?: "ucs" | "alteon-dump";
  backup?: import("@/lib/backup").BackupState;
  iso?: boolean;
  queued?: boolean;
  images?: import("@/lib/os").ImageInfo[];
  phase?: string;
  sent?: number;
  size?: number;
  version?: string;
  volume?: string;
  count?: number;
  result?: string;
  ok?: boolean;
  config?: unknown;
  message?: string;
  nonce?: string;
  jobId?: string;
  error?: string;
  signature?: string;
  payload?: string;
  writable?: boolean;
  control?: string;
};
export async function jsonPost(
  url: string,
  data: unknown,
  preview = "",
): Promise<Result> {
  const res = await fetch(url, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      ...(preview ? { "x-demo-account": preview } : {}),
    },
    body: JSON.stringify(data),
    cache: "no-store",
  });
  const body = (await res.json()) as Result;
  if (!res.ok || body.ok === false)
    throw new Error(body.error || "요청을 완료할 수 없습니다.");
  return body;
}
export function downloadText(name: string, content: string) {
  const url = URL.createObjectURL(
    new Blob([content], { type: "application/json" }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
export async function local(path: string, data: unknown, port: 18741 | 18743 = 18741) {
  let res: Response;
  try {
    res = await fetch("http://127.0.0.1:" + port + "/" + path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      mode: "cors",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      redirect: "error",
      signal: AbortSignal.timeout(
        path === "challenge" || path === "lab-state" || path === "os-status" ? 12000 : 130000,
      ),
      body: JSON.stringify(data),
    });
  } catch {
    if (port === 18743) throw new Error(path === "challenge"
      ? "Start-Backup.cmd 실행 및 브라우저 로컬 네트워크 권한을 확인하세요."
      : "백업 응답이 끊겼습니다. 다시 실행하기 전에 상태를 불러오세요.");
    throw new Error(
      path === "challenge" || path === "lab-state"
        ? "관리 PC의 연결 프로그램을 실행하고 브라우저의 로컬 네트워크 접근을 허용하세요."
        : "응답이 끊겼습니다. 다시 변경하기 전에 장비 상태를 확인하세요.",
    );
  }
  const r = (await res.json()) as Result;
  if (!res.ok) throw new Error(r.error || "관리 PC의 연결 파일을 확인하세요.");
  return r;
}
export async function labMode(d: Device) {
  const r = await local("lab-state", { deviceId: d.id });
  if (r.lab !== "2.3-RO" || (r.mode !== "pc" && r.mode !== "web"))
    throw new Error("관리 PC에서 Dynamic Lab 2.3 RO 또는 2.4를 실행하세요.");
  if (r.phase === "busy") throw new Error("관리 PC에서 조회 중입니다. 완료 후 확인하세요.");
  if (r.mode === "pc" && r.phase) {
    const help: Record<string, string> = {
      idle:"장비 로그인 전 · 관리 PC에서 웹 연결을 선택하세요.",
      tls:"인증서 지문 확인 완료 · 아직 로그인 전입니다.",
      auth:"인증 또는 권한 오류로 중단 · 관리 PC의 API 진단을 확인하세요.",
      failed:"이전 조회 중단 · 관리 PC의 API 진단을 확인하세요.",
      expired:"PC 인증 시간 만료 · 관리 PC에서 다시 연결하세요.",
      closed:"관리 PC에서 이 장비의 연결을 종료했습니다.",
    };
    if (Object.hasOwn(help,r.phase)) throw new Error(help[r.phase]);
  }
  return r.mode;
}
export async function runRelay(
  d: Device,
  change?: {
    member: string;
    revision: number;
    scope?: "group" | "real";
    enabled: boolean;
    reason: string;
  },
  requireReadOnly = false,
) {
  const deviceId = d.id;
  const { nonce, writable, control } = await local("challenge", { deviceId });
  if (requireReadOnly && (change || writable !== false || control))
    throw new Error("조회 전용 세션을 확인할 수 없어 수집을 중단했습니다.");
  const guarded = !!change && d.vendor === "Alteon";
  const f5Member = !!change && d.vendor === "F5" && !!d.f5;
  if (f5Member && (writable !== true || control !== "pool-member-v1" || d.f5?.control!=="pool-member-v1"))
    throw new Error("F5 도우미에서 1회 승인 대기와 개별 웹 수집을 먼저 확인하세요.");
  if (guarded && (!change.scope || control !== "approved-v1" || writable !== true))
    throw new Error("PC의 1회 승인 대기 세션과 웹 수집을 확인하세요.");
  if (change && !writable)
    throw new Error("현재 PC가 조회 전용입니다. 제어 모드로 다시 실행하세요.");
  const job = await jsonPost("/api/link", {
    deviceId,
    action: "begin",
    kind: f5Member ? "f5-member-v1" : guarded ? "alteon-change-v1" : change ? "change" : "sync",
    nonce,
    ...change,
  });
  const proof = await local("execute", {
    deviceId,
    payload: job.payload,
    signature: job.signature,
  });
  const reply = await jsonPost("/api/link", {
    deviceId,
    action: "finish",
    jobId: job.jobId,
    payload: proof.payload,
    signature: proof.signature,
  });
  return reply.message || "장비 응답을 확인했습니다.";
}
export function SiteLink() {
  return (
    <a className="btn primary" href="/L4-Unify-Connector.zip?v=2.8" download>
      <Download size={17} />
      연결 프로그램 받기
    </a>
  );
}
type Props = {
  devices: Device[];
  busy: boolean;
  owner: boolean;
  open: () => void;
  sync: (d: Device) => void;
  track: (id: string, ok: boolean) => void;
  show: (d: Device) => void;
  act: (fn: () => Promise<string>, done?: () => void) => Promise<void>;
};

function F5BatchPanel({
  devices, busy, track, act, open,
}: Pick<Props, "devices" | "busy" | "track" | "act" | "open">) {
  const [selection, setSelection] = useState<string[]>([]);
  const [results, setResults] = useState<F5Outcome[]>([]);
  const running = useRef(false);
  const inventory = devices.filter(d =>
    d.vendor === "F5" && d.source !== "demo" && !d.restricted);
  const ids = inventory.filter(d => !f5Block(d) && selection.includes(d.id)).map(d => d.id);
  const toggle = (id: string, checked: boolean) => {
    if (busy || running.current) return;
    setResults([]);
    if (!checked) setSelection(ids.filter(current => current !== id));
    else if (ids.length < F5_BATCH_LIMIT && !ids.includes(id)) setSelection([...ids, id]);
  };
  const batch = async (inspectOnly: boolean) => {
    if (busy || running.current || !ids.length || ids.length > F5_BATCH_LIMIT) return;
    running.current = true;
    try {
      await act(async () => {
        setResults([]);
        const rows = await collectSelectedF5(
          devices, ids, d => local("lab-state", { deviceId: d.id }),
          d => runRelay(d, undefined, true), inspectOnly,
        );
        setResults(rows);
        for (const r of rows) if (!inspectOnly || !r.ok) track(r.id, r.ok);
        if (!inspectOnly) setSelection([]);
        const success = rows.filter(r => r.ok).length;
        const label = inspectOnly ? "BIG-IP 웹 연결 준비" : "BIG-IP 웹 수집 성공";
        const summary = label + " " + success + "/" + rows.length + "대";
        if (success !== rows.length) throw new Error(summary + " · 장비별 결과를 확인하세요.");
        return summary;
      });
    } finally {
      running.current = false;
    }
  };
  return (
    <section className="panel lab-pair" aria-label="F5 BIG-IP 선택 조회">
      <div className="panel-head">
        <div>
          <h2>F5 BIG-IP 선택 조회</h2>
          <p>도우미 {F5_BUILD} · 기본 조회 전용 · HTTPS 443 · {ids.length} / {F5_BATCH_LIMIT}대 선택</p>
        </div>
        <div className="connbuttons">
          <button className="btn" disabled={busy} onClick={open}>
            <Plus size={15} />장비 등록
          </button>
          <a className="btn" href="/L4-Unify-F5-2.6.1.zip" download>
            <Download size={15} />F5 도우미 2.6.1 받기
          </a>
        </div>
      </div>
      <p className="lab-help">
        BIG-IP 관리 주소를 장비별로 등록하세요. rSeries는 테넌트 관리 주소를 입력하고
        모델에 ‘BIG-IP TMOS’를 함께 적으세요. F5OS 플랫폼 관리 주소는 제외합니다.
        신규 장비는 아래 ‘실장비 연결’에서 연결 파일을 발급하세요. 기존 파일은 재발급할 필요가 없습니다.
      </p>
      <p className="lab-help">
        관리 PC에서 Start-F5-Read.cmd를 실행하고 계정을 입력해 조회한 장비만 선택하세요.
        연결 확인은 PC 세션만 확인합니다. 선택 수집은 준비된 장비마다 한 번씩 실행하고 결과를 웹에 저장합니다.
      </p>
      <details className="lab-help">
        <summary>Pool 멤버 ENA/DIS · 한 건씩 승인</summary>
        <p>서비스 · 서버 → 상세 보기 → Pool 멤버 ENA/DIS에서 공유 가상 서버와 차단 사유를 먼저 확인하세요.</p>
        <p>승인된 변경 시간에만 Start-F5-Approved.cmd로 시작하고 한 장비의 ‘1회 승인 대기’를 선택합니다.
          조회 후 5분 안에 아래 실장비 연결에서 해당 장비의 ‘지금 수집’을 누르세요. 일괄 수집은 조회 전용입니다.</p>
        <p>사유와 대상 확인 후 PC 승인 창에서 최종 확인하세요. 일반 DIS는 기존 연결과 지속성 세션을 유지할 수 있습니다.
          실제 쓰기 호환성은 미검증이며 강제 오프라인과 설정 저장은 지원하지 않습니다.</p>
      </details>
      {inventory.map(item => {
        const block = f5Block(item);
        const checked = ids.includes(item.id);
        const result = results.find(r => r.id === item.id);
        return (
          <div className="connection" key={item.id}>
            <label className="check">
              <input type="checkbox" checked={checked} autoComplete="off"
                disabled={busy || !!block || (!checked && ids.length >= F5_BATCH_LIMIT)}
                onChange={e => toggle(item.id, e.currentTarget.checked)} />
              <span>
                <strong>{item.name}</strong> · {item.model}
                {item.f5 && <small>{item.f5.hostname} · {item.version} · {item.haRole} · API 성공 {item.f5.requests-item.f5.incomplete}/{item.f5.requests}</small>}
                <small>{item.mgmtIp}{item.port ? ":" + item.port : ""}
                  {block ? " · " + block : ""}
                  {item.checkedAt && " · 마지막 웹 저장 " + new Date(item.checkedAt).toLocaleString("ko-KR")}
                </small>
              </span>
            </label>
            <div aria-live="polite">
              {result && <p className={result.ok ? "" : "warn-text"}>{result.message}</p>}
            </div>
          </div>
        );
      })}
      <div className="panel-head">
        <span className="muted">선택한 BIG-IP만 조회합니다. 자동 재시도는 없습니다.</span>
        <div className="connbuttons">
          <button className="btn" disabled={busy || !ids.length}
            onClick={() => void batch(true)}>선택 장비 연결 확인</button>
          <button className="btn primary" disabled={busy || !ids.length}
            onClick={() => void batch(false)}>BIG-IP 선택 수집 ({ids.length}대)</button>
        </div>
      </div>
    </section>
  );
}

export function RelayPanel({
  devices,
  busy,
  owner,
  open,
  sync,
  track,
  show,
  act,
}: Props) {
  const [selected, setSelected] = useState(""),
    [port, setPort] = useState("443"),
    [revoke, setRevoke] = useState(false);
  const d = devices.find((x) => x.id === selected);
  const [results, setResults] = useState<Outcome[]>([]);
  const candidates = alteonCandidates(devices);
  const labReady = owner && devices.some((d) => d.vendor === "Alteon" && d.paired && d.port === 443);
  const batch = (inspectOnly: boolean) => act(async () => {
    setResults([]);
    const rows = await collectAlteon(devices, labMode, (d) => runRelay(d), inspectOnly);
    setResults(rows);
    if (!inspectOnly) rows.forEach((r) => track(r.id, r.ok));
    const ok = rows.filter((r) => r.ok).length;
    const label = inspectOnly ? "웹 연결 준비" : "웹 수집 성공";
    const msg = label + " " + ok + "/" + rows.length + "대 · 각 장비의 결과를 확인하세요.";
    if (ok !== rows.length) throw new Error(msg);
    return msg;
  });
  const pair = async () => {
    if (!d) return;
    await act(
      async () => {
        const result = await jsonPost("/api/link", {
          action: revoke ? "unlink" : "pair",
          deviceId: d.id,
          port: Number(port),
          rotate: !!d.paired,
        });
        if (!revoke)
          downloadText(
            "l4-" + d.id + ".json",
            JSON.stringify(result.config, null, 2),
          );
        return revoke
          ? "장비 연결을 해제했습니다."
          : d.vendor==="F5" && /big[ -]?ip|tenant|테넌트/i.test(d.model)
            ? "발급한 파일을 도우미 매뉴얼의 F5RO25 연결 폴더에 넣고 Start-F5-Read.cmd를 실행하세요."
            : "연결 파일을 받았습니다. 압축을 푼 폴더에 넣고 Start.cmd를 실행하세요.";
      },
      () => setSelected(""),
    );
  };
  return (
    <div className="connect-page">
      <section className="panel steps">
        <div className="panel-head">
          <div>
            <h2>{labReady ? "Alteon 조회 도우미 사용법" : "관리 PC에서 시작하기"}</h2>
            <p>
              관리 PC에서는 한 번에 하나의 도우미만 실행하세요. F5 테넌트는 아래 ‘F5 BIG-IP 선택 조회’를 사용하세요.
            </p>
          </div>
          {labReady ? <a className="btn primary" href="/L4-Unify-Lab-2.3.1-RO.zip" download><Download size={17} />조회 도우미 2.3.1 받기</a> : <SiteLink />}
        </div>
        <div className="stepgrid">
          {(labReady ? [
            {
              icon: Monitor,
              title: "관리 PC에서 실행",
              body: "조회 도우미의 압축을 풀고 L4-Unify.exe를 실행하세요. 기존 프로그램은 작업이 끝난 뒤 정상 종료하세요.",
            },
            {
              icon: FileKey2,
              title: "저장 지문 확인 및 로그인",
              body: "기존 JSON을 재발급할 필요가 없습니다. 도우미에서 장비별 계정을 입력하고 웹 연결을 선택하세요.",
            },
            {
              icon: Cable,
              title: "이 화면에서 수집",
              body: "PC 연결 확인을 누른 뒤 Alteon 수집을 선택하세요. 장비별 결과와 마지막 웹 저장 시각을 확인하세요.",
            },
          ] : [
            {
              icon: Monitor,
              title: "연결 프로그램 준비",
              body: "Python 3.10 이상이 설치된 PC에서 ZIP 파일을 풀어 주세요. 구성 백업 모드만 Paramiko 추가 설치가 필요합니다.",
            },
            {
              icon: FileKey2,
              title: "장비 등록과 연결 파일 발급",
              body: "아래 목록에서 장비별 JSON을 발급하고 압축을 푼 폴더에 넣으세요. 서명 키가 포함되므로 안전하게 보관하세요.",
            },
            {
              icon: Cable,
              title: "실행 후 지금 수집",
              body: "Check.cmd로 연결을 점검하고 Start.cmd를 실행하세요. 브라우저의 로컬 네트워크 접근을 허용하고 지금 수집을 선택하세요.",
            },
          ]).map((s, i) => (
            <article key={s.title}>
              <s.icon size={23} />
              <h3>
                {i + 1}. {s.title}
              </h3>
              <p>{s.body}</p>
            </article>
          ))}
        </div>
        <div className="security-note">
          <LockKeyhole size={17} />
          장비 비밀번호는 관리 PC 메모리에만 유지됩니다. 수집한 OS
          버전·호스트명·VIP·IP·포트·성능·HA 상태 및 변경 이력은 이 비공개 사이트에 저장됩니다.
        </div>
      </section>
      {owner && (
        <F5BatchPanel devices={devices} busy={busy} track={track} act={act} open={open} />
      )}
      {owner && devices.some((x) => x.vendor === "Alteon") && (
        <section className="panel lab-pair">
          <div className="panel-head">
            <div>
              <h2>Alteon 일괄 조회</h2>
              <p>조회 도우미 2.3.1 RO · 기존 연결 파일과 저장 지문을 사용합니다.</p>
            </div>
            <div className="connbuttons">
              {!labReady && <a className="btn" href="/L4-Unify-Lab-2.3.1-RO.zip" download>
                <Download size={16} />조회 도우미 받기
              </a>}
              <button className="btn" disabled={busy || !candidates.length}
                onClick={() => batch(true)}>PC 연결 확인</button>
              <button className="btn primary" disabled={busy || !candidates.length}
                onClick={() => batch(false)}>Alteon 수집</button>
            </div>
          </div>
          <p className="lab-help">관리 PC에서 L4-Unify.exe를 열고 각 장비의 웹 연결을 선택하세요.
            PC 연결 확인은 장비에 로그인하지 않습니다. Alteon 수집 후 각 장비의 마지막 웹 저장 시각을 확인하세요.
            2.3.1부터 포트·VLAN·라우팅 요약과 인증서 유형·만료일도 이 사이트에 저장됩니다.</p>
          <details className="lab-help">
            <summary>Alteon 서버 ENA/DIS · 1회 승인 도우미 2.4</summary>
            <p>현재 수집본으로 서비스 · 서버에서 ENA/DIS 영향을 먼저 확인하세요. 장비별 실행은 별도 승인이 필요합니다.
              두 HA 요약이 Active이고 모든 VRRP가 master여야 하며, DIS할 때는 영향 서비스마다 정상 대체 서버가 필요합니다.</p>
            <p>도우미 2.4에서 웹 연결과 Real 운영 조회를 선택하면 조회 전용으로 운영 상태를 추가 확인할 수 있습니다.</p>
            <p>그룹과 서버 전체 운영 명령은 모의 시험을 통과했습니다. 장비별 쓰기 호환성은 아직 검증되지 않았습니다.
              일반 실행은 조회 전용입니다. 승인한 점검에서만 별도 실행 파일 Start-Approved-Control.cmd를 열고
              해당 장비의 웹 연결과 1회 승인 대기를 선택하세요. 5분 이내에 웹 수집하고 PC에서 개별 확인합니다.</p>
            <a className="btn compact" href="/L4-Unify-Lab-2.4.0.zip" download>
              <Download size={16} />도우미 2.4 및 운영 매뉴얼 받기
            </a>
          </details>
          <div aria-live="polite">
            {results.map((r) => (
              <p className={r.ok ? "lab-result" : "warn-text lab-result"} key={r.id}>
                <strong>{devices.find((item) => item.id === r.id)?.name}</strong> · {r.message}
              </p>
            ))}
          </div>
        </section>
      )}
      <section className="panel">
        <div className="panel-head">
          <div className="inline-heading">
            <h2>실장비 연결</h2>
            <span className="count-pill">{devices.length}</span>
          </div>
          {owner && (
            <button className="btn" onClick={open}>
              <Plus size={16} />
              장비 등록
            </button>
          )}
        </div>
        {!devices.length && (
          <div className="empty">
            <Unplug size={31} />
            <strong>연결할 장비를 등록하세요</strong>
            <p>F5 BIG-IP · Radware Alteon · A10 Thunder · NetScaler ADC</p>
          </div>
        )}
        {devices.map((item) => (
          <div className="connection" key={item.id}>
            <div className="connrow">
              <Mark name={item.vendor} />
              <button onClick={() => show(item)} className="connname">
                <strong>{item.name}</strong>
                <small>
                  {item.vendor} · {item.mgmtIp}:{item.port || 443}
                </small>
              </button>
              <span className="connstate">
                {item.busy
                  ? "작업 중"
                  : item.error
                    ? "수집 실패"
                    : item.stale
                      ? "수집 지연"
                      : item.source === "live"
                        ? item.writable
                          ? item.vendor === "Alteon" || item.f5 ? "PC 승인 필요" : "제어 모드"
                          : "조회 전용"
                        : item.paired
                          ? "첫 수집 대기"
                          : "미연결"}
              </span>
              {owner && item.vendor !== "기타" && (
                <div className="connbuttons">
                  {item.paired && (
                    <button
                      className="icon-btn"
                      title="연결 해제"
                      aria-label="연결 해제"
                      onClick={() => {
                        setSelected(item.id);
                        setRevoke(true);
                      }}
                    >
                      <Unplug size={17} />
                    </button>
                  )}
                  <button
                    className="btn"
                    disabled={busy || item.busy}
                    onClick={() => {
                      setPort(String(item.port || 443));
                      setSelected(item.id);
                      setRevoke(false);
                    }}
                  >
                    <KeyRound size={15} />
                    {item.paired ? "재발급" : "연결 파일 발급"}
                  </button>
                  {item.paired && (
                    <button
                      className="btn primary"
                      disabled={busy || item.busy}
                      onClick={() => sync(item)}
                    >
                      <RefreshCw size={15} className={busy ? "spin" : ""} />
                      {busy ? "처리 중" : "지금 수집"}
                    </button>
                  )}
                </div>
              )}
            </div>
            {item.checkedAt && <p>마지막 웹 저장 · {new Date(item.checkedAt).toLocaleString("ko-KR")}</p>}
            {item.error && <p className="warn-text">{item.error}</p>}
            {item.note && <p>{item.note}</p>}
            {d?.id === item.id && (
              <div className="pair">
                <div>
                  <strong>
                    {revoke
                      ? "연결을 해제할까요?"
                      : d.paired
                        ? "새 연결 파일을 발급할까요?"
                        : "장비 관리용 HTTPS 포트"}
                  </strong>
                  <p>
                    {d.paired
                      ? "먼저 관리 PC의 구성 백업 예약을 끄고 프로그램을 종료하세요. 기존 키, 수집본, 비교 기준과 웹 백업 현황이 삭제됩니다. 관리 PC의 백업 파일은 유지됩니다."
                      : "파일은 한 번만 내려받을 수 있습니다. 장비의 HTTPS 포트를 확인하세요."}
                  </p>
                </div>
                {!revoke && (
                  <input
                    aria-label="HTTPS 포트"
                    type="number"
                    min={1}
                    max={65535}
                    value={port}
                    onChange={(e) => setPort(e.target.value)}
                  />
                )}
                <button
                  className={"btn " + (revoke ? "danger" : "primary")}
                  disabled={
                    busy ||
                    (!revoke &&
                      (!port || Number(port) < 1 || Number(port) > 65535))
                  }
                  onClick={pair}
                >
                  {revoke ? "해제 확인" : "발급 확인"}
                </button>
                <button
                  className="icon-btn"
                  onClick={() => setSelected("")}
                  aria-label="취소"
                >
                  <X size={17} />
                </button>
              </div>
            )}
          </div>
        ))}
      </section>
      <section className="panel support">
        <div className="panel-head">
          <h2>벤더별 연동 범위</h2>
          {labReady && <SiteLink />}
        </div>
        {[
          [
            "F5",
            "iControl REST",
            "기본 Pool과 멤버 · VIP 연결·전송률 · CPU · TMOS ISO",
          ],
          ["Alteon", "Enhanced REST", "가상 서비스와 운영 그룹의 Real Server"],
          ["A10", "aXAPI v3", "Virtual Port와 그룹 멤버 · VIP 연결·전송률"],
          ["NetScaler", "NITRO", "LB vServer에 연결된 Service Group Member"],
        ].map(([v, p, desc]) => (
          <div key={v} className="support-row">
            <Mark name={v} />
            <strong>{v}</strong>
            <span>{p}</span>
            <span>{desc}</span>
          </div>
        ))}
        <div className="security-note">
          <AlertTriangle size={18} />
          멤버 제어는 Start-Control.cmd에서 장비별로 허용한 뒤 다시 수집해야
          합니다. ISO 전송은 Start-OS.cmd에서 별도로 허용하세요. 모델·OS별 API
          응답과 HA 상태를 먼저 확인하세요. 자동 저장이나 HA 동기화는 실행하지
          않습니다.
        </div>
      </section>
    </div>
  );
}
