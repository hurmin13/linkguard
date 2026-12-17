"use client";
import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  AlertCircle,
  ChevronDown,
  CircleCheck,
  Download,
  LockKeyhole,
  Play,
  Radio,
  RefreshCw,
  SlidersHorizontal,
  Square,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import type { Device, State, Service } from "@/lib/types";
import {
  altDefaults,
  altSnap,
  captureCommand,
  captureDuration,
  choices,
  initialPlan,
  invalidPlan,
  isIP,
  isTarget,
  type AlteonOptions,
  type CapturePlan,
  type CaptureStatus,
} from "@/lib/capture";
import { fileSize } from "@/lib/backup";
import { parsePackets, maxFile, type PacketFile } from "@/lib/packets";
import { example } from "@/lib/packet-demo";
import { action, readCapture } from "./packet-bridge";
import { PacketViewer, savePacket } from "./packet-viewer";
import { Mark } from "./overview";
type Props = {
  state: State;
  initial: string;
  live: boolean;
  connect: () => void;
};
type Value = string | number;
function Options<T extends Value>({
  title,
  values,
  current,
  change,
  label,
}: {
  title: string;
  values: readonly T[];
  current: T;
  change: (v: T) => void;
  label?: (v: T) => ReactNode;
}) {
  return (
    <div className="pkt-options" role="group" aria-label={title}>
      <span>{title}</span>
      <div>
        {values.map((x) => (
          <button
            type="button"
            aria-pressed={x === current}
            key={x}
            onClick={() => change(x)}
          >
            {label ? label(x) : x}
          </button>
        ))}
      </div>
    </div>
  );
}
const errorText = (e: unknown) =>
  e instanceof Error ? e.message : "작업을 확인하세요.";
const active = (s?: CaptureStatus) =>
  !!s && ["starting", "running", "stopping", "exporting"].includes(s.phase);
function parts(a: string) {
  return a.split("%")[0];
}
function fromService(s?: Service): CapturePlan {
  return {
    ...initialPlan,
    proto: s?.protocol.toUpperCase() === "UDP" ? "udp" : "tcp",
    host: s ? parts(s.vip) : "",
    port: s?.port ? String(s.port) : "",
  };
}
function first(state: State, id: string): CapturePlan {
  const p = fromService(
    state.services.find((s) => s.deviceId === id && isIP(parts(s.vip))),
  );
  return state.devices.find((d) => d.id === id)?.vendor === "Alteon"
    ? { ...p, mode: "alteon", alteon: { ...altDefaults } }
    : p;
}
function demoFile(p: CapturePlan) {
  return parsePackets(
    example(p),
    (p.alteon ? "DEMO_Alteon_" : "DEMO_F5_") + p.host + "_" + p.proto + ".pcap",
  );
}
export function CapturePanel(props: Props) {
  const { state } = props;
  if (!state.isOwner || state.account.role !== "owner" || state.preview)
    return (
      <section className="panel initial-state">
        <LockKeyhole size={29} />
        <h2>총괄 관리자 전용 메뉴입니다</h2>
        <p>
          패킷에 민감한 데이터가 포함될 수 있어 수집과 분석 권한을 제한합니다.
        </p>
      </section>
    );
  return <CaptureConsole {...props} />;
}
let showCapture: { deviceId: string; plan: CapturePlan; file?: PacketFile } | undefined;

function CaptureConsole({ state, initial, live, connect }: Props) {
  const presentation = !live && state.account.id.startsWith("show-") && state.devices.every(d => d.source === "demo");
  const devices = state.devices.filter(isTarget);
  const prior = presentation && devices.some(d => d.id === showCapture?.deviceId)
    ? showCapture : undefined;
  const initialId =
    prior?.deviceId ||
    devices.find((d) => d.id === initial)?.id ||
    (live ? devices.find((d) => d.paired)?.id : "") ||
    devices[0]?.id ||
    "";
  const [deviceId, selectDevice] = useState(initialId);
  const device = devices.find((d) => d.id === deviceId);
  const alt = device?.vendor === "Alteon";
  const [plan, setPlan] = useState(() => prior?.plan || first(state, initialId));
  const [file, setFile] = useState<PacketFile | undefined>(() =>
    prior ? prior.file : !live ? demoFile({ ...plan, host: plan.host || "10.100.1.10" }) : undefined,
  );
  useEffect(() => {
    if (presentation) showCapture = {deviceId, plan, file};
  }, [presentation, deviceId, plan, file]);
  const [version, setVersion] = useState(0),
    [busy, setBusy] = useState(false),
    [review, setReview] = useState(false),
    [advanced, setAdvanced] = useState(false);
  const [error, setError] = useState(""),
    [notice, setNotice] = useState(""),
    [report, setReport] = useState<CaptureStatus>();
  const [paused, setPaused] = useState(false);
  const input = useRef<HTMLInputElement>(null),
    lock = useRef(false);
  const running = active(report),
    locked = busy || running;
  const services = state.services.filter(
    (s) => s.deviceId === deviceId && isIP(parts(s.vip)),
  );
  const presets = services.flatMap((s) => [
    {
      id: s.id,
      title: s.name + " · VIP " + s.vip + ":" + s.port,
      plan: fromService(s),
    },
    ...state.members
      .filter((m) => m.serviceId === s.id && isIP(parts(m.ip)))
      .map((m) => ({
        id: s.id + "-" + m.id,
        title: s.name + " · Real " + m.ip + ":" + m.port,
        plan: {
          ...fromService(s),
          host: parts(m.ip),
          port: m.port ? String(m.port) : "",
        },
      })),
  ]);
  const msg = invalidPlan(plan, device?.vendor);
  const a = plan.alteon || altDefaults;
  function altUpdate(patch: Partial<AlteonOptions>) {
    update({
      alteon: { ...a, ...patch },
      ...(patch.ingress ? { vlan: "" } : {}),
    });
  }
  function update(p: Partial<CapturePlan>) {
    setPlan((x) => {
      const next = { ...x, ...p };
      if (next.alteon && !next.port)
        next.alteon = { ...next.alteon, portDirection: "both" };
      return next;
    });
    setError("");
    setNotice("");
    setReview(false);
  }
  function change(d: Device) {
    selectDevice(d.id);
    const next = first(state, d.id);
    setPlan(next);
    setReview(false);
    setError("");
    setNotice("");
    if (!live && file?.name.startsWith("DEMO_"))
      show(demoFile({ ...next, host: next.host || "192.0.2.10" }));
    setReport(undefined);
    setPaused(false);
  }
  function show(f?: PacketFile) {
    setFile(f);
    setVersion((n) => n + 1);
    setError("");
    setNotice("");
  }
  async function work(fn: () => Promise<void>) {
    if (lock.current) return;
    lock.current = true;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await fn();
    } catch (e) {
      setError(errorText(e));
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  async function loadResult(r: CaptureStatus, download = false) {
    const data = await readCapture(deviceId, r);
    if (download) {
      savePacket(data, r.name);
      return;
    }
    show(parsePackets(data, r.name));
    setNotice("수집 파일을 열었습니다. SHA-256 검증 완료");
  }
  function preview(p: CapturePlan) {
    const sample = demoFile(p);
    show(sample);
    const summary = p.host + (p.port ? ":" + p.port : "") + " · " +
      p.proto.toUpperCase() + " · " + sample.frames.length + "패킷";
    setNotice(presentation ? "모의 캡처 완료 · " + summary +
      (p.proto === "tcp" && p.direction === "both" && p.flag === "any" &&
      (!p.alteon || p.alteon.portDirection === "both")
        ? " · 아래 분석에서 SYN 재전송과 RST를 확인하세요." : "")
      : "예시 패킷을 표시합니다. 선택한 조건에 맞춰 모의 데이터를 생성했습니다.");
    if (presentation && device) window.dispatchEvent(new CustomEvent("l4-show-log", {detail: {
      action: "모의 패킷 캡처", deviceId, target: device.name, reason: summary,
    }}));
  }
  async function run(
    op: "start" | "stop" | "status" | "clear" | "probe",
    quiet = false,
  ) {
    if (!device || lock.current) return;
    lock.current = true;
    if (!quiet) {
      setBusy(true);
      setError("");
      setNotice("");
      setReview(false);
    }
    try {
      if (!live) {
        if (op === "start") preview(plan);
        return;
      }
      const r = await action(
        deviceId,
        op,
        report?.id,
        op === "start" ? plan : undefined,
      );
      setReport(r);
      setPaused(false);
      if (op === "probe")
        setNotice(
          "장비 상태 · " +
            r.probe +
            " · " +
            (r.transfer === "scp" ? "SCP 자동 반출" : "직접 반출"),
        );
      if (op === "start") show();
      if (op === "clear") {
        if (file?.name === report?.name) show();
        setNotice(
          alt
            ? "관리 PC의 임시 기록만 제거했습니다. 장비 버퍼는 유지됩니다."
            : "관리 PC의 임시본을 비웠습니다.",
        );
      }
      if (r.phase === "idle" && op === "status")
        setNotice("연결 확인 완료 · 최근 수집 작업이 없습니다.");
      if (
        r.phase === "done" &&
        (op === "stop" || op === "start" || (op === "status" && running)) &&
        (!report?.id || report.id === r.id || op === "start")
      ) {
        setBusy(true);
        await loadResult(r);
      }
    } catch (e) {
      setError(errorText(e));
      if (quiet) setPaused(true);
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  useEffect(() => {
    if (!live || !running || paused || busy) return;
    const timer = setTimeout(() => void run("status", true), 1800);
    return () => clearTimeout(timer);
  }, [live, report, busy, paused]);
  function chooseFile() {
    input.current?.click();
  }
  const command = captureCommand(plan);
  return (
    <div className="software pkt">
      <input
        type="file"
        hidden
        ref={input}
        accept=".pcap,.pcapng,.cap"
        aria-label="로컬 캡처 파일"
        onChange={(e) => {
          const upload = e.target.files?.[0];
          e.target.value = "";
          if (upload)
            void work(async () => {
              if (upload.size > maxFile)
                throw Error("파일당 최대 32 MiB까지 열 수 있습니다.");
              const data = parsePackets(await upload.arrayBuffer(), upload.name);
              show(data);
              if (presentation) window.dispatchEvent(new CustomEvent("l4-show-log", {detail: {
                action: "로컬 PCAP 분석", target: "브라우저 파일", reason: data.frames.length + "패킷",
              }}));
              setNotice(
                "관리 PC에서 파일을 열었습니다. 패킷은 웹 서버로 전송되지 않습니다.",
              );
            });
        }}
      />
      <section className="panel">
        <div className="pkt-between pkt-top">
          <div className="os-line">
            <span className="os-emblem">
              <Radio size={21} />
            </span>
            <div>
              <h2>패킷 수집</h2>
              <p>
                {live
                  ? alt
                    ? "Alteon의 데이터 포트 트래픽을 장비 버퍼에 수집합니다."
                    : device
                      ? "TMOS에서 지정한 트래픽을 관리 PC로 수신합니다."
                      : "F5 BIG-IP와 Radware Alteon을 지원합니다."
                  : "예시 패킷으로 분석을 연습하거나 내 PC의 파일을 열어 보세요."}
              </p>
            </div>
          </div>
          <div className="pkt-line">
            {live && (
              <>
                <a
                  className="btn"
                  href="/L4-Unify-Connector.zip?v=2.8"
                  download
                >
                  <Download size={15} />
                  연결 프로그램
                </a>
                {alt && (
                  <button
                    className="btn"
                    disabled={!device?.paired || locked}
                    onClick={() => run("probe")}
                  >
                    장비 상태 · cur
                  </button>
                )}
                <button
                  className="btn"
                  onClick={() => run("status")}
                  disabled={!device?.paired || busy}
                >
                  <RefreshCw size={15} />
                  {alt ? "작업 확인" : "상태 확인"}
                </button>
              </>
            )}
            {running ? (
              <button
                className="btn danger"
                disabled={
                  busy ||
                  report?.phase === "stopping" ||
                  report?.phase === "exporting"
                }
                onClick={() => run("stop")}
              >
                <Square size={14} />
                {alt
                  ? report?.phase === "exporting"
                    ? "반출 중"
                    : "캡처 중지"
                  : "수신 중지"}
              </button>
            ) : (
              <button
                className="btn primary"
                disabled={
                  !device || busy || (live && (!device.paired || device.busy))
                }
                onClick={() => {
                  if (msg) {
                    setError(msg);
                    return;
                  }
                  if (live) {
                    setReview(true);
                    setError("");
                    setNotice("");
                  } else void run("start");
                }}
              >
                <Play size={15} />
                {live ? "캡처 시작" : "모의 캡처"}
              </button>
            )}
          </div>
        </div>
        {!!devices.length && (
          <div className="pkt-vendors" role="group" aria-label="캡처 벤더">
            {(["F5", "Alteon"] as const).map((v) => {
              const options = devices.filter((d) => d.vendor === v);
              return (
                <button
                  key={v}
                  aria-pressed={device?.vendor === v}
                  disabled={!options.length || locked}
                  onClick={() => {
                    if (device?.vendor !== v)
                      change(options.find((d) => d.paired) || options[0]);
                  }}
                >
                  <Mark name={v} />
                  {v === "F5" ? "F5 BIG-IP" : "Radware Alteon"}
                  <span>{options.length}</span>
                </button>
              );
            })}
            <small>
              {alt
                ? "AlteonOS 33.0.15.0 기준 · 데이터 포트"
                : "BIG-IP TMOS · TMM"}
            </small>
          </div>
        )}
        {presentation && device && <div className="pkt-line" style={{margin: "12px 0", flexWrap: "wrap"}}>
          <strong>분석 예제</strong>
          {(["tcp", "udp", "icmp"] as const).map(proto => <button
            type="button" className="btn" disabled={locked} key={proto}
            onClick={() => {
              const preset = first(state, deviceId);
              const p = { ...preset, proto, host: preset.host || "192.0.2.10",
                port: proto === "icmp" ? "" : proto === "udp" ? "53" : preset.port || "443" };
              setPlan(p);
              preview(p);
            }}
          >{proto === "tcp" ? "TCP 지연과 연결 초기화" : proto === "udp" ? "UDP 53" : "ICMP 왕복"}</button>)}
        </div>}
        {live && alt && (
          <details className="pkt-guide" open={!device?.paired}>
            <summary>Alteon 준비 및 원본 반출</summary>
            <ol>
              <li>
                Standalone, vADC, Alteon VA의 데이터 캡처 메뉴가 필요합니다.
                다른 버전은 CLI 지원 여부를 확인하세요.
              </li>
              <li>
                최신 연결 프로그램에 연결 JSON과 검증한 SSH 호스트 키 파일{" "}
                <code>known_hosts</code>를 두세요.{" "}
                <code>py -3 -m pip install -r requirements-capture.txt</code>{" "}
                실행 후 <code>Start-Capture.cmd</code>에서 <code>CAPTURE</code>
                를 입력하세요.
              </li>
              <li>
                자동 반출은 별도의 SCP/SFTP 서버와 전용 계정이 필요합니다.{" "}
                <code>putcap</code>에 사용하는 임시 암호가 장비 기록에 남을 수
                있습니다. SCP 서버 주소를 비워 두면 직접 반출합니다.
              </li>
              <li>
                장비 상태 · cur로 버퍼가 비었는지 확인하세요. 종료 후 직접
                반출할 때는 장비에서 원본 PCAP을 내보내고 아래 파일 열기를
                사용하세요.
              </li>
            </ol>
            <p>
              예약한 시간에 관리 PC가 중지 명령을 보냅니다. SSH 연결 또는
              프로그램이 종료되면 장비에서 직접 수집 상태를 확인하세요.
            </p>
          </details>
        )}
        {live && !alt && (
          <details className="pkt-guide" open={!devices.some((d) => d.paired)}>
            <summary>관리 PC 준비 및 보관 방식</summary>
            <ol>
              <li>
                r10600은 BIG-IP 테넌트 주소, i2600은 TMOS 관리 주소로
                등록하세요. 연결 JSON과 검증한 SSH 호스트 키 파일{" "}
                <code>known_hosts</code>를 새 ZIP을 푼 폴더에 둡니다.
              </li>
              <li>
                <code>py -3 -m pip install -r requirements-capture.txt</code>{" "}
                실행 후 <code>Start-Capture.cmd</code>에서 허용할 장비에{" "}
                <code>CAPTURE</code>를 입력하세요. SSH로 <code>timeout</code>과{" "}
                <code>tcpdump</code>를 실행할 수 있어야 합니다.
              </li>
              <li>
                상태 확인으로 관리 PC 연결을 확인하세요. 장비별 최근 결과 한
                건을 수집 종료 후 PC 메모리에 15분간 보관합니다. 화면을 벗어나면
                상태 확인으로 다시 찾을 수 있습니다. 새 수집은 이전 임시본을
                교체합니다.
              </li>
            </ol>
            <p>
              수신 중지는 PC에서 통신을 닫습니다. 장비에서는 설정한 시간까지
              명령이 남아 있을 수 있습니다. 수집한 파일에는 민감 정보가 포함될
              수 있습니다.
            </p>
          </details>
        )}
        {device && (
          <fieldset disabled={locked} className="pkt-controls">
            <div className="pkt-fields">
              <label>
                대상 장비
                <div className="pkt-device">
                  <Mark name={device.vendor} />
                  <select
                    aria-label="대상 장비"
                    value={device.id}
                    onChange={(e) =>
                      change(devices.find((d) => d.id === e.target.value)!)
                    }
                  >
                    {devices
                      .filter((d) => d.vendor === device.vendor)
                      .map((d) => (
                        <option key={d.id} value={d.id}>
                          {d.name} · {d.model}
                        </option>
                      ))}
                  </select>
                </div>
              </label>
              <label>
                서비스에서 선택
                <select
                  aria-label="서비스에서 선택"
                  value=""
                  onChange={(e) => {
                    const s = presets.find((x) => x.id === e.target.value);
                    if (s)
                      update({
                        ...s.plan,
                        seconds: plan.seconds,
                        count: plan.count,
                        snap: plan.snap,
                        mode: plan.mode,
                        vlan: plan.vlan,
                      });
                  }}
                  disabled={!presets.length}
                >
                  <option value="">
                    {presets.length
                      ? "VIP / Real 주소 채우기"
                      : "서비스 미수집"}
                  </option>
                  {presets.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.title}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                대상 IPv4
                <input
                  aria-label="대상 IPv4"
                  placeholder="예시 192.0.2.10"
                  value={plan.host}
                  onChange={(e) => update({ host: e.target.value.trim() })}
                  maxLength={15}
                />
              </label>
              <label>
                포트
                <input
                  aria-label="포트"
                  placeholder="전체"
                  value={plan.port}
                  inputMode="numeric"
                  maxLength={5}
                  disabled={plan.proto === "icmp"}
                  onChange={(e) => update({ port: e.target.value.trim() })}
                />
              </label>
            </div>
            <div className="pkt-sets">
              <Options
                title="프로토콜"
                values={choices.proto}
                label={(v) => (v === "ip" ? "전체" : v.toUpperCase())}
                current={plan.proto}
                change={(proto) =>
                  update({
                    proto,
                    port: proto === "icmp" ? "" : plan.port,
                    flag: proto === "tcp" ? plan.flag : "any",
                  })
                }
              />
              <Options
                title="수집 시간"
                values={choices.seconds}
                label={captureDuration}
                current={plan.seconds}
                change={(seconds) => update({ seconds })}
              />
              <Options
                title="패킷 수 한도"
                values={choices.count}
                label={(v) => v.toLocaleString("en-US")}
                current={plan.count}
                change={(count) => update({ count })}
              />
              <button
                className={"btn pkt-more " + (advanced ? "active" : "")}
                aria-expanded={advanced}
                onClick={() => setAdvanced(!advanced)}
              >
                <SlidersHorizontal size={16} />
                상세 옵션
                <ChevronDown size={14} />
              </button>
            </div>
            <p className="pkt-limit">
              {alt ? (
                <>
                  최대 {captureDuration(plan.seconds)} 또는{" "}
                  {plan.count.toLocaleString("ko-KR")}패킷 · 관리 PC가 종료
                  시각에 중지 명령을 보냅니다. 원본 분석 한도는 32 MiB입니다.
                </>
              ) : (
                <>
                  최대 {captureDuration(plan.seconds)} 동안 수집합니다.{" "}
                  {plan.count.toLocaleString("ko-KR")}패킷 또는 32 MiB에 먼저
                  도달하면 수신을 종료합니다.
                </>
              )}
            </p>
            {alt && (
              <div className="pkt-alt-summary">
                <span>
                  {device.software?.version || device.version} ·{" "}
                  {a.ingress === "all"
                    ? "전체 데이터 포트"
                    : a.ingress === "vlan"
                      ? "VLAN " + (plan.vlan || "입력 필요")
                      : "물리 포트 " + a.ingress}
                </span>
                <span>
                  {live
                    ? report?.transfer === "scp"
                      ? "SCP 자동 반출"
                      : report?.transfer === "manual"
                        ? "직접 반출 · 파일 열기"
                        : "장비 상태에서 반출 방식 확인"
                    : "데모 · SSH 연결 없음"}
                </span>
              </div>
            )}
            {advanced && (
              <div className="pkt-advanced">
                {alt ? (
                  <>
                    <Options
                      title="수집 위치"
                      values={["all", "1", "2", "1-2", "vlan"] as const}
                      label={(v) =>
                        v === "all"
                          ? "전체"
                          : v === "vlan"
                            ? "VLAN"
                            : v === "1-2"
                              ? "1–2"
                              : "포트 " + v
                      }
                      current={a.ingress}
                      change={(ingress) => altUpdate({ ingress })}
                    />
                    {a.ingress === "vlan" && (
                      <label>
                        VLAN ID
                        <input
                          placeholder="1–4090"
                          maxLength={4}
                          inputMode="numeric"
                          value={plan.vlan}
                          onChange={(e) =>
                            update({ vlan: e.target.value.trim() })
                          }
                        />
                      </label>
                    )}
                    <Options
                      title="저장 길이 · Snaplen"
                      current={plan.snap}
                      values={altSnap}
                      label={(n) => n + " B"}
                      change={(snap) => update({ snap })}
                    />
                  </>
                ) : (
                  <>
                    <Options
                      title="인터페이스 · F5 정보 수준"
                      values={choices.mode}
                      label={(x) => (x === "vlan" ? "VLAN" : x)}
                      current={plan.mode === "alteon" ? "0.0" : plan.mode}
                      change={(mode) => update({ mode, vlan: "" })}
                    />
                    {plan.mode === "vlan" && (
                      <label>
                        VLAN 이름
                        <input
                          value={plan.vlan}
                          onChange={(e) => update({ vlan: e.target.value })}
                          maxLength={32}
                          placeholder="external"
                        />
                      </label>
                    )}
                    <Options
                      title="저장 길이 · Snaplen"
                      values={choices.snap}
                      label={(v) => (v ? v + " B" : "전체")}
                      current={plan.snap}
                      change={(snap) => update({ snap })}
                    />
                  </>
                )}
                <Options
                  title="대상 IP 방향"
                  values={choices.direction}
                  label={(v) =>
                    ({ both: "양방향", src: "출발지", dst: "목적지" })[v]
                  }
                  current={plan.direction}
                  change={(direction) => update({ direction })}
                />
                {alt && plan.port && (
                  <Options
                    title="포트 방향"
                    values={choices.direction}
                    label={(v) =>
                      ({ both: "양방향", src: "출발지", dst: "목적지" })[v]
                    }
                    current={a.portDirection}
                    change={(portDirection) => altUpdate({ portDirection })}
                  />
                )}
                {!alt && plan.proto === "tcp" && (
                  <Options
                    title="TCP 플래그"
                    values={choices.flag}
                    label={(x) =>
                      x === "any"
                        ? "전체"
                        : x === "syn-rst"
                          ? "SYN 또는 RST"
                          : x.toUpperCase()
                    }
                    current={plan.flag}
                    change={(flag) => update({ flag })}
                  />
                )}
                <label>
                  상대 IPv4 · 선택
                  <input
                    placeholder="예시 192.0.2.18"
                    value={plan.peer}
                    onChange={(e) => update({ peer: e.target.value.trim() })}
                    maxLength={15}
                  />
                </label>
                {alt ? (
                  <>
                    <div className="pkt-alt-options">
                      <label>
                        <input
                          type="checkbox"
                          checked={a.extra}
                          onChange={(e) =>
                            altUpdate({ extra: e.target.checked })
                          }
                        />
                        Wireshark 추가 정보 (-E)
                      </label>
                      <label>
                        <input
                          type="checkbox"
                          checked={a.excludeMp}
                          onChange={(e) =>
                            altUpdate({ excludeMp: e.target.checked })
                          }
                        />
                        MP 트래픽 제외 (-m)
                      </label>
                      <label>
                        <input
                          type="checkbox"
                          checked={a.optimize}
                          onChange={(e) =>
                            altUpdate({ optimize: e.target.checked })
                          }
                        />
                        필터 최적화 (-O)
                      </label>
                    </div>
                    <p>
                      -E는 물리 포트, 방향, SP 및 세션 ID 등을 원본에 포함하는
                      옵션입니다. 전용 정보는 Wireshark에서 확인하세요.
                      SYN·RST·FIN은 수집 후 분석 필터로 선택할 수 있습니다.
                    </p>
                  </>
                ) : (
                  <p>
                    0.0은 전체 TMM 인터페이스입니다. :n, :nn, :nnn은 F5
                    메타데이터 수준입니다. 짧은 저장 길이에서는 일부 헤더와
                    메타데이터가 잘릴 수 있습니다.
                  </p>
                )}
              </div>
            )}
          </fieldset>
        )}
        {live && !device?.paired && (
          <div className="os-setup">
            <span>
              수집하려면 BIG-IP 또는 Alteon 관리 주소를 연결하세요. 기존 파일은
              바로 열 수 있습니다.
            </span>
            <button className="btn" onClick={connect}>
              장비 연결
            </button>
          </div>
        )}
        {device && (
          <div className="pkt-command">
            <Terminal size={16} />
            <code>{command || msg}</code>
            <button
              disabled={locked}
              onClick={() => {
                setPlan(first(state, deviceId));
                setReview(false);
                setError("");
                setNotice("");
                setAdvanced(false);
              }}
            >
              초기화
            </button>
          </div>
        )}
        {review && device && !running && (
          <div className="pkt-review">
            <h3>
              {device.name} · {device.mgmtIp}
            </h3>
            <p>
              {plan.host} 대상 · 최대 {captureDuration(plan.seconds)} /{" "}
              {plan.count.toLocaleString()}패킷 / 32 MiB ·{" "}
              {plan.snap ? plan.snap + " B" : "전체 길이"} 저장
            </p>
            <p>
              {alt
                ? "수집 중에는 관리 PC와 SSH 연결을 유지하세요. 기존 장비 버퍼는 자동으로 비우지 않습니다. 자동 반출을 설정하면 원본이 지정된 SCP 서버에도 남습니다."
                : "수신을 중지해도 장비에서는 설정한 시간까지 캡처가 계속될 수 있습니다."}{" "}
              접근이 승인된 트래픽만 수집하세요. 패킷에 민감한 데이터가 포함될
              수 있습니다. 이전 임시본은 새 수집으로 교체됩니다.
            </p>
            <div className="pkt-line">
              <button
                className="btn"
                onClick={() => setReview(false)}
                disabled={busy}
              >
                취소
              </button>
              <button
                className="btn primary"
                onClick={() => run("start")}
                disabled={busy || !!msg || !device.paired || device.busy}
              >
                이 조건으로 수집
              </button>
            </div>
          </div>
        )}
        {report && report.phase !== "idle" && (
          <div
            className={
              "pkt-status " + (report.phase === "failed" ? "pkt-error" : "")
            }
            role="status"
          >
            <div className="pkt-between">
              <strong>{report.message}</strong>
              <span>
                {alt && report.phase !== "done"
                  ? report.deviceCount != null
                    ? report.deviceCount.toLocaleString() + "패킷 · "
                    : ""
                  : report.count.toLocaleString() +
                    "패킷 · " +
                    fileSize(report.size) +
                    " · "}
                {captureDuration(report.seconds)} /{" "}
                {captureDuration(report.limit)}
              </span>
            </div>
            {running && (
              <progress
                value={Math.min(report.seconds, report.limit)}
                max={report.limit}
              />
            )}
            {!running && (
              <div className="pkt-line">
                {report.phase === "buffer" && (
                  <button
                    className="btn primary"
                    onClick={chooseFile}
                    disabled={busy}
                  >
                    반출한 원본 열기
                  </button>
                )}
                {report.phase === "done" && (
                  <>
                    <span>{report.name}</span>
                    <button
                      className="btn"
                      disabled={busy}
                      onClick={() => work(() => loadResult(report))}
                    >
                      결과 분석
                    </button>
                    <button
                      className="btn"
                      disabled={busy}
                      onClick={() => work(() => loadResult(report, true))}
                    >
                      <Download size={16} />
                      파일 다운로드
                    </button>
                  </>
                )}
                <button
                  className="btn"
                  disabled={busy}
                  onClick={() => run("clear")}
                >
                  <Trash2 size={15} />
                  {alt ? "PC 임시 기록 비우기" : "임시본 비우기"}
                </button>
              </div>
            )}
          </div>
        )}
      </section>
      {error && (
        <div role="alert" className="pkt-alert pkt-error">
          <AlertCircle size={17} />
          {error}
          <button
            className="icon-btn"
            aria-label="오류 닫기"
            onClick={() => setError("")}
          >
            <X size={16} />
          </button>
        </div>
      )}
      {notice && (
        <div className="pkt-alert" role="status">
          <CircleCheck size={16} />
          {notice}
        </div>
      )}
      <PacketViewer
        key={version}
        file={file}
        open={chooseFile}
        busy={locked}
        close={() => show()}
      />
    </div>
  );
}
