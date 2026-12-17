"use client";
import { useMemo, useRef, useState } from "react";
import {
  ChevronLeft,
  ChevronRight,
  Download,
  FileSearch,
  Filter,
  Info,
  Layers,
  Link2,
  Search,
  X,
} from "lucide-react";
import {
  displayFilter,
  flagNames,
  hexLines,
  type Frame,
  type PacketFile,
} from "@/lib/packets";
import { fileSize } from "@/lib/backup";
export function savePacket(data: ArrayBuffer, name: string) {
  const url = URL.createObjectURL(
    new Blob([data], { type: "application/octet-stream" }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = name.replace(/[^\p{L}\p{N}_.\- ]/gu, "_");
  if (!/\.(pcap|pcapng|cap)$/i.test(a.download))
    a.download +=
      new DataView(data).getUint32(0) === 0x0a0d0d0a ? ".pcapng" : ".pcap";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}
const number = (x: number) => x.toLocaleString("en-US");
const pageSize = 80;
const quick = ["전체", "TCP", "UDP", "ICMP", "SYN", "RST", "FIN", "TLS", "DNS"];
function matches(f: Frame, tab: string) {
  if (tab === "전체") return true;
  if (tab === "ICMP") return f.protocol.startsWith("ICMP");
  const flag = tab === "SYN" ? 2 : tab === "RST" ? 4 : tab === "FIN" ? 1 : 0;
  return flag ? !!((f.flags || 0) & flag) : f.protocol === tab || f.tag === tab;
}
function detail(f: Frame, file: PacketFile) {
  const stamp = f.time === null ? null : new Date((file.base + f.time) * 1000);
  const at =
    stamp && Number.isFinite(stamp.getTime())
      ? stamp.toLocaleString("ko-KR", {
          timeZone: "Asia/Seoul",
          hour12: false,
        }) + " KST"
      : "시간 미기록";
  return [
    [
      "Frame",
      "#" +
        f.no +
        " · " +
        at +
        " · " +
        number(f.cap) +
        " / " +
        number(f.wire) +
        " B" +
        (f.iface ? " · " + f.iface : ""),
    ],
    ["링크", f.layer2 || "Link type " + f.link],
    ["네트워크", f.layer3 ? f.src + " → " + f.dst + " · " + f.layer3 : ""],
    [
      f.protocol,
      f.flags !== undefined
        ? f.sport +
          " → " +
          f.dport +
          " · " +
          flagNames(f.flags) +
          " · Seq " +
          f.seq +
          " · Ack " +
          f.ack +
          " · Window " +
          f.win
        : f.info,
    ],
  ];
}
function FrameDetails({ f, file }: { f: Frame; file: PacketFile }) {
  const [part, setPart] = useState(0),
    [layer, setLayer] = useState(0);
  const block = hexLines(file.data, f, part),
    from = [0, 0, f.l3, f.l4][layer],
    to = [f.cap, f.l3 || f.cap, f.l4 || f.cap, f.payload || f.cap][layer];
  return (
    <div className="pkt-detail">
      <section>
        <div className="pkt-line">
          <Layers size={16} />
          <h3>패킷 상세 · #{f.no}</h3>
          {f.cap < f.wire && <span className="pkt-warn">일부 수집</span>}
        </div>
        {detail(f, file).map(([name, value], i) =>
          value ? (
            <button
              className="pkt-layer"
              aria-pressed={layer === i}
              key={i}
              onClick={() => {
                setLayer(i);
                setPart(0);
              }}
            >
              <b>{name}</b>
              <span>{value}</span>
            </button>
          ) : null,
        )}
      </section>
      <section>
        <div className="pkt-between">
          <h3>바이트 · HEX / ASCII</h3>
          <div className="pkt-line">
            {f.cap > 512 && (
              <>
                <button
                  className="icon-btn"
                  aria-label="이전 바이트"
                  disabled={!part}
                  onClick={() => setPart(part - 512)}
                >
                  <ChevronLeft size={15} />
                </button>
                <small>
                  {part + 1}–{Math.min(f.cap, part + 512)}
                </small>
                <button
                  className="icon-btn"
                  disabled={part + 512 >= f.cap}
                  aria-label="다음 바이트"
                  onClick={() => setPart(part + 512)}
                >
                  <ChevronRight size={15} />
                </button>
              </>
            )}
            <small>{fileSize(f.cap)}</small>
          </div>
        </div>
        <div className="pkt-hex" key={part}>
          {block.map((r, i) => (
            <div key={r.offset}>
              <b>{r.offset}</b>
              <span>
                {r.bytes.map((x, j) => {
                  const n = part + i * 16 + j;
                  return (
                    <span
                      key={j}
                      className={layer && n >= from && n < to ? "on" : ""}
                    >
                      {x}{" "}
                    </span>
                  );
                })}
              </span>
              <em>{r.ascii}</em>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
export function PacketViewer({
  file,
  open,
  close,
  busy,
}: {
  file?: PacketFile;
  open: () => void;
  close: () => void;
  busy: boolean;
}) {
  const [q, setQ] = useState(""),
    [tab, setTab] = useState("전체"),
    [flow, setFlow] = useState(""),
    [page, setPage] = useState(0),
    [clock, setClock] = useState("relative"),
    [picked, pick] = useState(0),
    [help, setHelp] = useState(false);
  const scroll = useRef<HTMLDivElement>(null);
  const { rows, error } = useMemo(() => {
    try {
      const test = displayFilter(q);
      return {
        rows: (file?.frames || []).filter(
          (f) => matches(f, tab) && (!flow || f.flow === flow) && test(f),
        ),
        error: "",
      };
    } catch (e) {
      return { rows: [] as Frame[], error: (e as Error).message };
    }
  }, [q, tab, file, flow]);
  function resetPage(n = 0) {
    setPage(n);
    pick(0);
    if (scroll.current) scroll.current.scrollTop = 0;
  }
  const slice = rows.slice(page * pageSize, (page + 1) * pageSize);
  const active = slice.find((f) => f.no === picked) || slice[0];
  const tabs = useMemo(
    () =>
      quick.map(
        (t) =>
          [t, file?.frames.filter((f) => matches(f, t)).length || 0] as const,
      ),
    [file],
  );
  function timeLabel(f: Frame, index: number) {
    if (f.time === null) return "—";
    if (clock === "kst") {
      const instant = new Date(((file?.base || 0) + f.time + 9 * 3600) * 1000);
      return isFinite(instant.getTime())
        ? instant.toISOString().split("T")[1].slice(0, 12)
        : "—";
    }
    if (clock === "delta") {
      const prev = rows[page * pageSize + index - 1]?.time;
      return prev == null ? "—" : ((f.time - prev) * 1000).toFixed(3);
    }
    return f.time.toFixed(6);
  }
  function apply(x: string) {
    setQ(x);
    resetPage();
  }
  function clear() {
    setTab("전체");
    setFlow("");
    apply("");
  }
  return (
    <section className="panel pkt-view">
      <div className="pkt-between pkt-top">
        <div className="pkt-line pkt-name">
          <FileSearch size={19} />
          <h2>패킷 분석</h2>
          {file && (
            <>
              <span className="pkt-tag">{file.format}</span>
              <span title={file.name}>{file.name}</span>
              <small>{fileSize(file.data.byteLength)}</small>
            </>
          )}
        </div>
        <div className="pkt-line">
          <button className="btn" onClick={open} disabled={busy}>
            <FileSearch size={16} />
            파일 열기
          </button>
          {file && (
            <>
              <button
                className="btn"
                onClick={() => savePacket(file.data, file.name)}
              >
                <Download size={16} />
                원본 다운로드
              </button>
              <button
                className="icon-btn"
                title="분석 파일 닫기"
                aria-label="분석 파일 닫기"
                onClick={close}
              >
                <X size={18} />
              </button>
            </>
          )}
        </div>
      </div>
      {!file ? (
        <button className="pkt-empty" onClick={open} disabled={busy}>
          <FileSearch size={28} />
          <b>PCAP 또는 PCAPNG 파일 열기</b>
          <span>장비 연결 없이 브라우저에서 분석합니다. 최대 32 MiB</span>
        </button>
      ) : (
        <>
          {file.warning && (
            <div className="pkt-tip pkt-warn">{file.warning}</div>
          )}
          <div className="pkt-filter">
            <label>
              <Search size={16} />
              <input
                aria-label="패킷 표시 필터"
                placeholder="IP, 포트, 플래그 검색 또는 tcp.port == 443 && tcp.flags.reset == 1"
                value={q}
                onChange={(e) => apply(e.target.value)}
                maxLength={160}
              />
              {q && (
                <button
                  aria-label="검색 지우기"
                  className="icon-btn"
                  onClick={() => apply("")}
                >
                  <X size={15} />
                </button>
              )}
            </label>
            <button
              className="btn"
              onClick={() => setHelp(!help)}
              aria-expanded={help}
            >
              <Info size={15} />
              필터 도움말
            </button>
            <button
              className={"btn " + (flow ? "primary" : "")}
              disabled={!active?.flow && !flow}
              onClick={() => {
                if (!flow) {
                  setTab("전체");
                  setQ("");
                }
                setFlow(flow ? "" : active?.flow || "");
                resetPage();
              }}
            >
              <Link2 size={15} />
              {flow ? "통신 필터 해제" : "같은 통신만"}
            </button>
          </div>
          {help && (
            <div className="pkt-tip">
              문자열을 검색하거나 조건을 <code>&&</code>로 연결하세요.{" "}
              <code>ip.addr</code>, <code>ip.src</code>, <code>ipv6.dst</code>,{" "}
              <code>tcp.port</code>, <code>udp.dstport</code>,{" "}
              <code>tcp.flags.syn</code>, <code>tcp.flags.reset</code>,{" "}
              <code>frame.len</code> 등을 지원합니다. 같은 통신은 양방향
              IP·포트·프로토콜이 일치하는 패킷입니다.
              <div className="pkt-line">
                {[
                  "tcp.flags.reset == 1",
                  "tcp.flags.syn == 1 && tcp.flags.ack == 0",
                  "tcp.port == 443",
                ].map((x) => (
                  <button
                    key={x}
                    onClick={() => {
                      clear();
                      apply(x);
                    }}
                  >
                    <code>{x}</code>
                  </button>
                ))}
              </div>
            </div>
          )}
          {error && (
            <div role="alert" className="pkt-tip pkt-error">
              {error}
            </div>
          )}
          <div className="pkt-between pkt-tabs">
            <div className="pkt-line">
              {tabs.map(([t, n]) =>
                n || t === "전체" || t === tab ? (
                  <button
                    key={t}
                    aria-pressed={tab === t}
                    onClick={() => {
                      setTab(t);
                      resetPage();
                    }}
                  >
                    {t} <span>{number(n)}</span>
                  </button>
                ) : null,
              )}
            </div>
            <div className="pkt-line">
              <select
                value={clock}
                onChange={(e) => setClock(e.target.value)}
                aria-label="패킷 시각 표시"
              >
                <option value="relative">상대 시간</option>
                <option value="delta">패킷 간격</option>
                <option value="kst">한국 시각</option>
              </select>
              <small>
                <Filter size={13} /> {number(rows.length)} /{" "}
                {number(file.frames.length)} 패킷
              </small>
            </div>
          </div>
          <div className="table-scroll pkt-table" ref={scroll}>
            <table>
              <thead>
                <tr>
                  {[
                    "No.",
                    clock === "delta"
                      ? "간격 (ms)"
                      : clock === "kst"
                        ? "시간 (KST)"
                        : "시간 (초)",
                    "출발지",
                    "목적지",
                    "프로토콜",
                    "길이 (B)",
                    "정보",
                  ].map((h) => (
                    <th key={h}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {slice.map((f, i) => (
                  <tr
                    key={f.no}
                    className={
                      (f.flags && f.flags & 4
                        ? "reset "
                        : f.protocol === "UDP"
                          ? "udp "
                          : "") + (f === active ? "selected" : "")
                    }
                    onClick={() => pick(f.no)}
                    aria-selected={active === f}
                  >
                    <td>
                      <button aria-label={"패킷 " + f.no + " 상세"}>
                        {f.no}
                      </button>
                    </td>
                    <td>{timeLabel(f, i)}</td>
                    <td>{f.src}</td>
                    <td>{f.dst}</td>
                    <td>
                      <b className={"pkt-proto " + f.protocol}>
                        {f.tag || f.protocol}
                      </b>
                    </td>
                    <td>
                      {f.wire}
                      {f.cap < f.wire ? "*" : ""}
                    </td>
                    <td>{f.info}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!rows.length && (
            <div className="pkt-none">
              {file.frames.length
                ? "일치하는 패킷이 없습니다."
                : "비어 있는 캡처 파일입니다."}{" "}
              <button className="text-btn" onClick={clear}>
                필터 초기화
              </button>
            </div>
          )}
          {rows.length > pageSize && (
            <div className="pkt-nav">
              <button
                className="btn"
                disabled={!page}
                onClick={() => resetPage(page - 1)}
              >
                이전
              </button>
              {page + 1} / {Math.ceil(rows.length / pageSize)}
              <button
                className="btn"
                disabled={(page + 1) * pageSize >= rows.length}
                onClick={() => resetPage(page + 1)}
              >
                다음
              </button>
            </div>
          )}
          {active && <FrameDetails key={active.no} f={active} file={file} />}
          <div className="pkt-foot">
            {clock === "delta"
              ? "직전에 표시된 패킷과의 시간 차이입니다."
              : clock === "kst"
                ? "한국 시각으로 표시합니다."
                : "시간은 첫 패킷 기준입니다."}{" "}
            길이의 * 표시는 일부만 저장된 패킷입니다. 표시 필터와 관계없이 원본
            파일을 내려받습니다.
          </div>
        </>
      )}
    </section>
  );
}
