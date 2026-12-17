"use client";
import { useEffect, useState, useRef } from "react";
import {
  Archive,
  CheckCircle2,
  Database,
  Download,
  FileCheck2,
  FileStack,
  FolderOpen,
  HardDrive,
  Info,
  Loader2,
  RefreshCw,
  Search,
  ShieldCheck,
  UploadCloud,
} from "lucide-react";
import type { Audit, Device, State } from "@/lib/types";
import {
  OS_ACTION,
  validImage,
  targetBlock,
  isoVersion,
  percent,
  type ImageInfo,
} from "@/lib/os";
import { Mark, vendorLabel } from "./overview";
import { local, jsonPost } from "./relay";

type Props = {
  state: State;
  live: boolean;
  busy: boolean;
  refresh: () => Promise<void>;
  collect: () => Promise<void>;
  collectLabel: string;
  connect: () => void;
};
type Check = { ok: boolean; text: string };
type Tick = { label: string; pct?: number; bad?: boolean };
const examples: ImageInfo[] = [
  {
    name: "BIGIP-17.5.1.8-0.0.1.iso",
    size: 2542796800,
    sha256: "a1b2c3d4".repeat(8),
  },
  {
    name: "BIGIP-17.1.2.1-0.0.1.iso",
    size: 2123563008,
    sha256: "c3514cad".repeat(8),
  },
];
const msg = (e: unknown) =>
  e instanceof Error ? e.message : "연결 정보를 확인하세요.";
const clock = (v: string) =>
  new Date(v).toLocaleString("ko-KR", {
    timeZone: "Asia/Seoul",
    hour12: false,
  });
const gb = (n: number) => (n / 1024 ** 3).toFixed(2) + " GiB";
const phases: Record<string, string> = {
  queue: "전송 대기",
  hash: "SHA-256 재검사",
  check: "장비 재점검",
  upload: "전송 중",
  verify: "장비 검증 중",
};
const stateText: Record<string, string> = {
  success: "검증 완료",
  waiting: "진행 중",
  unknown: "결과 미확인",
  failed: "확인 필요",
  simulated: "모의 완료",
};
const zip = "/L4-Unify-Connector.zip?v=2.8";

async function dispatch(
  d: Device,
  kind: "catalog" | "inspect" | "stage",
  image?: ImageInfo,
  reason?: string,
) {
  const deviceId = d.id;
  const { nonce, iso } = await local("challenge", { deviceId });
  if (!nonce || !iso)
    throw Error(
      "관리 PC에서 최신 Start-OS.cmd를 실행하고 이 장비에 UPLOAD를 허용하세요.",
    );
  const job = await jsonPost("/api/link", {
    action: "os",
    deviceId,
    kind,
    nonce,
    image,
    reason,
    confirm: kind === "stage",
  });
  const res = await local("execute", {
    deviceId,
    payload: job.payload,
    signature: job.signature,
  });
  if (res.payload) {
    if (kind === "stage")
      await jsonPost("/api/link", {
        action: "os-finish",
        deviceId,
        jobId: job.jobId,
        ...res,
      });
    throw Error(
      JSON.parse(res.payload).error || "연결 프로그램에서 요청을 거절했습니다.",
    );
  }
  if (kind === "stage" && !res.queued)
    throw Error("작업 접수 여부를 확인할 수 없습니다. 전송 이력을 확인하세요.");
  return res;
}

function useProgress(pending: string, refresh: Props["refresh"]) {
  const [ticks, setTicks] = useState<Record<string, Tick>>({});
  useEffect(() => {
    if (!pending) return;
    const jobs = JSON.parse(pending) as [string, string][];
    let closed = false,
      timer: ReturnType<typeof setTimeout>;
    const run = async () => {
      let changed = false;
      const next: Record<string, Tick> = {};
      await Promise.all(
        jobs.map(async ([jobId, deviceId]) => {
          try {
            const r = await local("os-status", { deviceId, jobId });
            if (closed) return;
            if (r.phase === "done") {
              const done = await jsonPost("/api/link", {
                action: "os-finish",
                deviceId,
                jobId,
                payload: r.payload,
                signature: r.signature,
              });
              next[jobId] = {
                label: done.message || "결과 확인",
                bad: done.result !== "success",
              };
              changed = true;
            } else
              next[jobId] = {
                label: phases[r.phase || ""] || "응답 대기",
                pct: percent(r.sent || 0, r.size || 1),
              };
          } catch {
            next[jobId] = {
              bad: true,
              label: "연결 확인 필요 · 원래 관리 PC에서 상태를 확인하세요.",
            };
          }
        }),
      );
      if (closed) return;
      setTicks(next);
      if (changed) await refresh();
      if (!closed) timer = setTimeout(run, 3000);
    };
    void run();
    return () => {
      closed = true;
      clearTimeout(timer);
    };
  }, [pending, refresh]);
  return ticks;
}

let showOS: {
  file: string; hash: string; chosen: string[]; checks: Record<string, Check>;
  simulation: Audit[]; tab: string;
} | undefined;

export function Software({
  state,
  live,
  busy,
  refresh,
  collect,
  collectLabel,
  connect,
}: Props) {
  const demo = !live,
    manager = state.isOwner && state.account.role === "owner" && !state.preview;
  const show = demo && state.account.id.startsWith("show-") && state.devices.every(d => d.source === "demo");
  const prior = show && manager ? showOS : undefined;
  const [images, setImages] = useState<ImageInfo[]>(demo ? examples : []),
    [file, setFile] = useState(prior?.file || (demo ? examples[0].name : "")),
    [hash, setHash] = useState(prior?.hash || ""),
    [search, setSearch] = useState(""),
    [vendor, setVendor] = useState("전체");
  const [chosen, setChosen] = useState<string[]>(prior?.chosen || []),
    [checks, setChecks] = useState<Record<string, Check>>(prior?.checks || {}),
    [action, setAction] = useState(""),
    [error, setError] = useState(""),
    [reason, setReason] = useState(""),
    [agreed, setAgreed] = useState(false);
  const [simulation, setSimulation] = useState<Audit[]>(prior?.simulation || []),
    [tab, setTab] = useState(prior?.tab || "장비별 OS");
  useEffect(() => {
    if (show && manager) showOS = {file, hash, chosen, checks, simulation, tab};
  }, [show, manager, file, hash, chosen, checks, simulation, tab]);
  const image = images.find((i) => i.name === file);
  const history = demo
    ? simulation
    : state.audits.filter((a) => a.action === OS_ACTION);
  const waiting = history.filter((a) => a.result === "waiting");
  const active = waiting.filter(
    (a) => a.actorId === state.account.id && a.deviceId,
  );
  const ticks = useProgress(
    live && manager && active.length
      ? JSON.stringify(active.map((a) => [a.id, a.deviceId]))
      : "",
    refresh,
  );
  const devices = state.devices.filter((d) => !d.restricted);
  const block = (d: Device) =>
    targetBlock(d, demo) ||
    (waiting.some((a) => a.deviceId === d.id) ? "전송 중" : "");
  const supported = devices.filter((d) => !targetBlock(d, demo));
  const eligible = devices.filter((d) => !block(d));
  const visible = devices.filter(
    (d) =>
      (vendor === "전체" || d.vendor === vendor) &&
      [d.name, d.model, d.vendor, d.version, d.mgmtIp]
        .join(" ")
        .toLowerCase()
        .includes(search.trim().toLowerCase()),
  );
  const filtered = visible.filter((d) => !block(d));
  const selected = eligible.filter((d) => chosen.includes(d.id));
  const confirmRef = useRef<HTMLDivElement>(null);
  const checked =
    selected.length > 0 && selected.every((d) => checks[d.id]?.ok);
  const locked = busy || !!action;
  const hashOk =
    !!image && (!hash.trim() || hash.trim().toLowerCase() === image.sha256);
  function clear() {
    setChecks({});
    setReason("");
    setAgreed(false);
    setError("");
  }
  function select(keys: string[], enabled: boolean) {
    clear();
    setChosen(
      enabled
        ? [...new Set([...chosen, ...keys])]
        : chosen.filter((k) => !keys.includes(k)),
    );
  }
  function selectFile(name: string) {
    setFile(name);
    clear();
    setHash("");
  }
  async function catalog() {
    if (!manager || demo || locked) return;
    clear();
    setAction("저장소 조회");
    setImages([]);
    setFile("");
    setHash("");
    try {
      let failure = "등록된 BIG-IP와 관리 PC의 연결 파일을 확인하세요.";
      for (const d of supported) {
        try {
          const { images: items } = await dispatch(d, "catalog");
          if (!items?.length || !items.every(validImage))
            throw Error(
              "사용 가능한 BIG-IP ISO가 없습니다. 관리 PC의 images 폴더를 확인하세요.",
            );
          setImages(items);
          setFile(items[0].name);
          return;
        } catch (e) {
          failure = msg(e);
        }
      }
      setError(failure);
    } finally {
      setAction("");
    }
  }
  async function inspect() {
    if (!image || !hashOk || locked || !selected.length || !manager) return;
    clear();
    setAction("점검 중");
    try {
      const results: Record<string, Check> = {};
      for (const d of selected) {
        try {
          const staged = show ? simulation.filter(a => a.deviceId === d.id) : [];
          if (staged.some(a => a.target === d.name + " · " + image.name))
            throw Error("동일 이미지가 이미 있습니다. 다른 버전을 선택하세요.");
          const pre = demo
            ? { version: d.version, volume: (show && d.software?.volume) || "HD1.1", count: 1 + staged.length }
            : await dispatch(d, "inspect", image);
          if (!pre.version || !pre.volume)
            throw Error("활성 볼륨 또는 버전 미확인");
          results[d.id] = {
            ok: true,
            text:
              pre.version +
              " · " +
              pre.volume +
              " · 보유 " +
              pre.count +
              "개 · 동명 없음",
          };
        } catch (e) {
          results[d.id] = { ok: false, text: msg(e) };
        }
        setChecks({ ...results });
        if (show) window.dispatchEvent(new CustomEvent("l4-show-log", {detail: {
          action: "OS 전송 전 점검" + (results[d.id].ok ? " 통과" : " 보류"), deviceId: d.id,
          target: d.name + " · " + image.name, reason: results[d.id].text,
        }}));
      }
      if (selected.every((d) => results[d.id]?.ok))
        requestAnimationFrame(() =>
          confirmRef.current?.scrollIntoView({ block: "nearest" }),
        );
    } finally {
      setAction("");
    }
  }
  async function send() {
    if (
      !image ||
      !hashOk ||
      locked ||
      !selected.length ||
      !manager ||
      !checked ||
      !agreed ||
      reason.trim().length < 2
    )
      return;
    setAction("작업 접수 중");
    setError("");
    try {
      const failed: string[] = [];
      if (demo) {
        setSimulation((old) => [
          ...selected.map((d) => ({
            id: crypto.randomUUID(),
            action: OS_ACTION,
            deviceId: d.id,
            serviceId: null,
            memberId: null,
            actor: state.account.name,
            actorId: state.account.id,
            effectiveRole: state.account.role,
            target: d.name + " · " + image.name,
            at: new Date().toISOString(),
            result: "simulated",
            reason: reason.trim(),
            before: null,
            after: JSON.stringify({ image }),
          })),
          ...old,
        ]);
        if (show) for (const d of selected)
          window.dispatchEvent(new CustomEvent("l4-show-log", {detail: {
            action: "OS 이미지 모의 전송", target: d.name + " · " + image.name,
            reason: reason.trim(), deviceId: d.id,
          }}));
      } else {
        for (const d of selected) {
          try {
            await dispatch(d, "stage", image, reason.trim());
          } catch (e) {
            failed.push(d.name + " · " + msg(e));
          }
        }
        await refresh();
      }
      clear();
      setChosen([]);
      setTab("전송 이력");
      if (failed.length) setError(failed.join(" / "));
    } finally {
      setAction("");
    }
  }
  return (
    <div className="software">
      <section className="panel os-repo">
        <div className="os-heading">
          <div className="os-line">
            <span className="os-emblem">
              <Database size={21} />
            </span>
            <div>
              <h2>OS 이미지 저장소</h2>
              <p>
                {show ? "BIG-IP 테넌트를 선택하고 전송 전 점검을 실행하세요. 모의 전송 후에도 설치 버전은 유지됩니다."
                  : demo
                  ? "연습용 이미지와 가상 장비를 사용합니다. 실제 파일은 전송되지 않습니다."
                  : "관리 PC의 images 폴더에서 BIG-IP ISO를 읽습니다. 파일은 장비로 직접 전송됩니다."}
              </p>
            </div>
          </div>
          {manager && live && (
            <div className="os-actions">
              <a href={zip} className="btn" download>
                <Download size={15} />
                연결 프로그램
              </a>
              <button
                className="btn primary"
                disabled={locked || !supported.length}
                onClick={catalog}
              >
                <FolderOpen size={16} />
                {action === "저장소 조회" ? action : "저장소 불러오기"}
              </button>
            </div>
          )}
        </div>
        {manager && image ? (
          <div className="os-image">
            <div>
              <label>
                배포할 이미지
                <select
                  value={file}
                  onChange={(e) => selectFile(e.target.value)}
                  disabled={locked}
                >
                  {images.map((u) => (
                    <option value={u.name} key={u.name}>
                      {u.name}
                    </option>
                  ))}
                </select>
              </label>
              <div className="os-line">
                <span className="os-chip">BIG-IP TMOS {isoVersion(file)}</span>
                <span>
                  {gb(image.size)} · {images.length}개 등록
                </span>
              </div>
            </div>
            <div>
              <label>
                SHA-256 대조 <span>선택 사항</span>
                <input
                  placeholder="신뢰하는 원본의 SHA-256 입력"
                  maxLength={64}
                  value={hash}
                  onChange={(e) => {
                    setHash(e.target.value);
                    clear();
                  }}
                  disabled={locked}
                  spellCheck={false}
                />
              </label>
              <div className={"os-digest " + (!hashOk ? "os-error" : "")}>
                {demo
                  ? "예제 해시"
                  : image.manifest
                    ? "검증 파일 일치"
                    : "계산값"}{" "}
                · <code>{image.sha256}</code>
              </div>
              {show && <button type="button" className="text-btn" disabled={locked}
                onClick={() => { setHash(image.sha256); clear(); }}>예제 해시 입력</button>}
              {!!hash.trim() && (
                <div
                  role="status"
                  className={hashOk ? "os-positive" : "os-error"}
                >
                  {hashOk
                    ? "입력한 해시와 일치합니다."
                    : "해시가 다릅니다. 점검과 전송을 중지했습니다."}
                </div>
              )}
            </div>
          </div>
        ) : manager ? (
          <div className="os-setup">
            <HardDrive size={20} />
            <div>
              <b>
                {supported.length
                  ? "관리 PC에서 Start-OS.cmd를 실행하세요."
                  : "BIG-IP 관리 주소와 연결 파일이 필요합니다."}
              </b>
              <p>
                기존 연결 JSON과 CA 파일을 새 프로그램 폴더로 복사하고 images
                폴더에 ISO를 넣으세요. 전송할 각 장비에 UPLOAD를 입력한 뒤
                저장소를 불러오세요.
              </p>
            </div>
            {!supported.length && (
              <button className="btn" onClick={connect}>
                장비 연결
              </button>
            )}
          </div>
        ) : (
          <div className="os-setup">
            <ShieldCheck size={18} />
            이미지 조회와 전송은 총괄 관리자 전용입니다.
          </div>
        )}
        <div className="os-info">
          <Info size={16} />
          <span>
            이미지만 전송하며 설치·부팅 변경·재부팅은 수행하지 않습니다.
            rSeries는 BIG-IP 테넌트의 관리 주소를 사용하세요.
          </span>
        </div>
      </section>
      {error && (
        <div className="os-alert" role="alert">
          {error}
        </div>
      )}
      <section className="panel">
        <div className="os-heading os-sub">
          <div className="os-tabs">
            {["장비별 OS", "전송 이력"].map((k) => (
              <button
                key={k}
                aria-pressed={tab === k}
                onClick={() => setTab(k)}
              >
                {k}{" "}
                <span>
                  {k === "장비별 OS" ? devices.length : history.length}
                </span>
              </button>
            ))}
          </div>
          {live && manager && (
            <button
              className="btn"
              disabled={locked}
              onClick={tab === "전송 이력" ? () => refresh() : () => collect()}
            >
              <RefreshCw size={15} />
              {tab === "전송 이력" ? "이력 갱신" : collectLabel}
            </button>
          )}
        </div>
        {tab === "장비별 OS" ? (
          <>
            <div className="os-tools">
              <div className="os-actions">
                <label className="os-search">
                  <Search size={16} />
                  <input
                    aria-label="OS 장비 검색"
                    placeholder="장비명, 모델, IP, OS 버전"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                  />
                </label>
                <select
                  aria-label="OS 벤더"
                  value={vendor}
                  onChange={(e) => setVendor(e.target.value)}
                >
                  <option value="전체">전체 벤더</option>
                  {[...new Set(devices.map((d) => d.vendor))].map((v) => (
                    <option value={v} key={v}>
                      {vendorLabel(v)}
                    </option>
                  ))}
                </select>
              </div>
              {manager && (
                <div className="os-actions">
                  <strong>선택 {selected.length}대</strong>
                  {!!chosen.length && (
                    <button
                      disabled={locked}
                      className="text-btn"
                      onClick={() => select(chosen, false)}
                    >
                      해제
                    </button>
                  )}
                  <button
                    className="btn primary"
                    disabled={!selected.length || !hashOk || locked}
                    onClick={inspect}
                  >
                    {action === "점검 중" ? (
                      <Loader2 size={16} className="spin" />
                    ) : (
                      <FileCheck2 size={16} />
                    )}
                    {action === "점검 중" ? action : "전송 전 점검"}
                  </button>
                </div>
              )}
            </div>
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    {manager && (
                      <th>
                        <input
                          type="checkbox"
                          aria-label="전송 가능한 검색 결과 전체 선택"
                          disabled={locked || !filtered.length}
                          checked={
                            !!filtered.length &&
                            filtered.every((d) => chosen.includes(d.id))
                          }
                          onChange={(e) =>
                            select(
                              filtered.map((d) => d.id),
                              e.target.checked,
                            )
                          }
                        />
                      </th>
                    )}
                    <th>장비 · 관리 주소</th>
                    <th>벤더 · 모델</th>
                    <th>현재 OS</th>
                    <th>HA 역할</th>
                    <th>이미지 전송</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((d) => {
                    const reason = block(d),
                      result = checks[d.id],
                      ok = chosen.includes(d.id) && !reason;
                    return (
                      <tr key={d.id} className={ok ? "os-selected" : ""}>
                        {manager && (
                          <td>
                            <input
                              type="checkbox"
                              aria-label={d.name + " 선택"}
                              disabled={locked || !!reason}
                              checked={ok}
                              onChange={(e) => select([d.id], e.target.checked)}
                            />
                          </td>
                        )}
                        <td>
                          <b>{d.name}</b>
                          <small>{d.mgmtIp}</small>
                        </td>
                        <td>
                          <span className="os-vendor">
                            <Mark name={d.vendor} />
                            {d.model}
                          </span>
                        </td>
                        <td>
                          {d.version || "미확인"}
                          <small>
                            {d.software?.volume || ""}{" "}
                            {demo
                              ? "예제"
                              : !d.software
                                ? "수집 정보 없음"
                                : d.status === "offline" || d.stale
                                  ? "이전 수집본"
                                  : "수집 완료"}
                          </small>
                        </td>
                        <td>{d.haRole}</td>
                        <td className="os-cell">
                          <span
                            className={
                              "os-chip " +
                              (reason || !manager
                                ? "gray"
                                : result
                                  ? result.ok
                                    ? "ok"
                                    : "bad"
                                  : "")
                            }
                          >
                            {!manager
                              ? "조회 전용"
                              : reason ||
                                (result
                                  ? result.ok
                                    ? "점검 통과"
                                    : "보류"
                                  : demo
                                    ? "모의 전송"
                                    : "TMOS 전용")}
                          </span>
                          {result && <small>{result.text}</small>}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {!visible.length && (
              <div className="os-empty">
                <FileStack size={22} />
                {devices.length
                  ? "검색 결과가 없습니다."
                  : "조회할 장비가 없습니다."}
              </div>
            )}
            {manager && checked && image ? (
              <div className="os-review" ref={confirmRef}>
                <h3>
                  <ShieldCheck size={18} />
                  {demo ? "모의 전송 확인" : "전송 대상 확인"} ·{" "}
                  {selected.length}대
                </h3>
                <p>
                  {image.name} · {gb(image.size)} × {selected.length}대
                </p>
                <div className="os-tags">
                  {selected.map((d) => (
                    <span key={d.id}>
                      {d.name} · {d.mgmtIp}
                    </span>
                  ))}
                </div>
                <label className="os-agree">
                  <input
                    type="checkbox"
                    checked={agreed}
                    onChange={(e) => setAgreed(e.target.checked)}
                    disabled={locked}
                  />
                  {show ? "선택한 장비와 이미지로 모의 전송을 진행합니다."
                    : "원본 이미지의 출처와 무결성, 대상 모델 호환성 및 각 장비의 여유 공간을 직접 확인했습니다."}
                </label>
                <div className="os-actions">
                  <input
                    aria-label="전송 사유"
                    placeholder="작업 사유 또는 변경 요청 번호"
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    maxLength={300}
                    disabled={locked}
                  />
                  <button
                    className="btn primary"
                    onClick={send}
                    disabled={
                      locked || !agreed || !hashOk || reason.trim().length < 2
                    }
                  >
                    <UploadCloud size={17} />
                    {action ||
                      (demo
                        ? "모의 전송 실행"
                        : selected.length + "대에 이미지 전송")}
                  </button>
                </div>
              </div>
            ) : (
              <div className="os-foot">
                {Object.values(checks).some((v) => !v.ok)
                  ? "보류된 장비를 해제하거나 문제를 해결하고 다시 점검하세요."
                  : "전송 전 점검에서 활성 볼륨과 동일 파일명을 확인합니다. 지원 버전과 여유 공간은 별도 확인이 필요합니다."}
              </div>
            )}
          </>
        ) : (
          <>
            {!history.length ? (
              <div className="os-empty">
                <Archive size={23} />
                이미지 전송 이력이 없습니다.
              </div>
            ) : (
              <div className="os-history">
                {history.map((a) => {
                  const tick = a.result === "waiting" ? ticks[a.id] : undefined;
                  return (
                    <div key={a.id}>
                      <div className="os-line">
                        <span
                          className={
                            "os-chip " +
                            (tick?.bad ||
                            ["failed", "unknown"].includes(a.result)
                              ? "bad"
                              : a.result === "waiting"
                                ? ""
                                : "ok")
                          }
                        >
                          {a.result === "success" && <CheckCircle2 size={14} />}
                          {stateText[a.result] || a.result}
                        </span>
                        <b>{a.target}</b>
                      </div>
                      <p>
                        {clock(a.at)} KST · {a.actor} · {a.reason}
                      </p>
                      {tick && (
                        <div className="os-line">
                          <span className={tick.bad ? "os-error" : ""}>
                            {tick.label}
                          </span>
                          {tick.pct !== undefined && (
                            <>
                              <progress max={100} value={tick.pct} />
                              {tick.pct}%
                            </>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
            <div className="os-foot">
              {show ? "이력은 새로고침할 때까지 유지됩니다. 같은 이미지의 중복 전송은 점검 단계에서 차단합니다." : demo
                ? "모의 전송 이력은 이 화면에서만 유지됩니다."
                : "관리 PC에서 최대 두 대씩 전송합니다. 접수된 작업은 창을 닫아도 계속됩니다. 연결 프로그램을 유지하고 같은 PC에서 이 메뉴를 열어 최종 결과를 확인하세요."}
            </div>
          </>
        )}
      </section>
    </div>
  );
}
