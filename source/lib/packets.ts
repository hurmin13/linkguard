// Local-only, bounded parser. Keep file offsets so packet bytes are never copied per row.
export const maxFile = 32 * 1024 * 1024,
  maxFrames = 50000;
export type Frame = {
  no: number;
  time: number | null;
  start: number;
  cap: number;
  wire: number;
  link: number;
  iface: string;
  src: string;
  dst: string;
  sport?: number;
  dport?: number;
  protocol: string;
  info: string;
  layer2: string;
  layer3: string;
  l3: number;
  l4: number;
  payload: number;
  flags?: number;
  seq?: number;
  ack?: number;
  win?: number;
  flow?: string;
  tag?: string;
};
export type PacketFile = {
  name: string;
  format: string;
  data: ArrayBuffer;
  frames: Frame[];
  base: number;
  warning: string;
};
const formatError =
  "파일 형식 또는 레코드 길이를 확인하세요. PCAP과 PCAPNG를 지원합니다.";
const hex = (n: number, w = 2) => n.toString(16).padStart(w, "0");
const mac = (b: Uint8Array, i: number) =>
  Array.from(b.subarray(i, i + 6), (x) => hex(x)).join(":");
const ip4 = (b: Uint8Array, i: number) => b.subarray(i, i + 4).join(".");
function ip6(v: DataView, i: number) {
  const a = Array.from({ length: 8 }, (_, n) =>
    v.getUint16(i + n * 2).toString(16),
  );
  let start = -1,
    len = 1;
  for (let j = 0; j < a.length; j++) {
    if (a[j] !== "0") continue;
    let k = j;
    while (k < 8 && a[k] === "0") k++;
    if (k - j > len) {
      start = j;
      len = k - j;
    }
    j = k - 1;
  }
  return start < 0
    ? a.join(":")
    : a.slice(0, start).join(":") + "::" + a.slice(start + len).join(":");
}
export const flagNames = (x: number) =>
  ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"]
    .filter((_, i) => x & (1 << i))
    .join(", ") || "—";
function decode(f: Frame, b: Uint8Array, v: DataView) {
  const s = f.start,
    end = s + f.cap,
    u16 = (n: number) => v.getUint16(n);
  let k = s,
    type = 0;
  f.info = "헤더 일부만 캡처됨";
  if (f.link === 1) {
    if (k + 14 > end) return;
    f.src = mac(b, s + 6);
    f.dst = mac(b, s);
    type = u16(k + 12);
    k += 14;
    f.layer2 = "Ethernet II · " + f.src + " → " + f.dst;
    for (let i = 0; i < 4 && [0x8100, 0x88a8, 0x9100].includes(type); i++) {
      if (k + 4 > end) return;
      f.layer2 += " · VLAN " + (u16(k) & 4095);
      type = u16(k + 2);
      k += 4;
    }
  } else if (f.link === 113 || f.link === 276) {
    k += f.link === 113 ? 16 : 20;
    if (k > end) return;
    type = u16(f.link === 113 ? s + 14 : s);
    f.layer2 = "Linux cooked capture " + (f.link === 113 ? "v1" : "v2");
  } else if ([0, 108, 12, 101, 228, 229].includes(f.link)) {
    if (f.link === 0 || f.link === 108) k += 4;
    if (k >= end) return;
    type = b[k] >> 4 === 6 ? 0x86dd : 0x800;
    f.layer2 = k === s ? "Raw IP" : "Loopback";
  } else {
    f.info = "링크 유형 " + f.link + " · 원시 바이트 보기";
    return;
  }
  f.l3 = k - s;
  let proto = 0,
    limit = end;
  if (type === 0x806) {
    f.protocol = "ARP";
    if (k + 28 <= end && b[k + 4] === 6 && b[k + 5] === 4) {
      f.src = ip4(b, k + 14);
      f.dst = ip4(b, k + 24);
      f.info =
        u16(k + 6) === 1
          ? "Who has " + f.dst + "? Tell " + f.src
          : f.src + " · " + mac(b, k + 8);
      f.layer3 = f.info;
    }
    return;
  }
  if (type === 0x800) {
    f.protocol = "IPv4";
    if (k + 20 > end || b[k] >> 4 !== 4) return;
    const h = (b[k] & 15) * 4,
      total = u16(k + 2);
    if (h < 20 || total < h || k + h > end) return;
    f.src = ip4(b, k + 12);
    f.dst = ip4(b, k + 16);
    proto = b[k + 9];
    limit = Math.min(end, k + total);
    f.layer3 =
      "IPv4 · TTL " +
      b[k + 8] +
      " · ID 0x" +
      hex(u16(k + 4), 4) +
      " · " +
      total +
      " B";
    if (u16(k + 6) & 0x1fff) {
      f.info = "IPv4 fragment";
      return;
    }
    k += h;
  } else if (type === 0x86dd) {
    f.protocol = "IPv6";
    if (k + 40 > end || b[k] >> 4 !== 6) return;
    f.src = ip6(v, k + 8);
    f.dst = ip6(v, k + 24);
    f.layer3 =
      "IPv6 · Hop limit " + b[k + 7] + " · Payload " + u16(k + 4) + " B";
    proto = b[k + 6];
    limit = Math.min(end, k + 40 + u16(k + 4));
    k += 40;
    for (let i = 0; i < 8 && [0, 43, 44, 51, 60].includes(proto); i++) {
      if (k + 8 > limit) return;
      if (proto === 44 && u16(k + 2) & 0xfff8) {
        f.info = "IPv6 fragment";
        return;
      }
      const size =
        proto === 44
          ? 8
          : proto === 51
            ? (b[k + 1] + 2) * 4
            : (b[k + 1] + 1) * 8;
      proto = b[k];
      k += size;
      if (k > limit) return;
    }
  } else {
    f.info = "EtherType 0x" + hex(type, 4);
    return;
  }
  f.l4 = k - s;
  if (proto === 1 || proto === 58) {
    f.protocol = proto === 1 ? "ICMP" : "ICMPv6";
    if (k + 4 <= limit) {
      const label = [8, 128].includes(b[k])
        ? "Echo request"
        : [0, 129].includes(b[k])
          ? "Echo reply"
          : "";
      f.info =
        (label ? label + " · " : "") + "Type " + b[k] + " Code " + b[k + 1];
      f.payload = Math.min(k + 8, limit) - s;
    }
    return;
  }
  if (proto !== 6 && proto !== 17) {
    f.info = "IP protocol " + proto;
    return;
  }
  f.protocol = proto === 6 ? "TCP" : "UDP";
  if (k + 4 > limit) return;
  f.sport = u16(k);
  f.dport = u16(k + 2);
  const ports = f.sport + " → " + f.dport;
  f.flow =
    f.protocol +
    "|" +
    [f.src + "#" + f.sport, f.dst + "#" + f.dport].sort().join("|");
  if (proto === 17) {
    if (k + 8 > limit) return;
    f.info = ports + "  Len=" + Math.max(0, u16(k + 4) - 8);
    f.payload = k + 8 - s;
    if ([f.sport, f.dport].includes(53) && k + 20 <= limit) {
      f.tag = "DNS";
      f.info +=
        "  DNS " +
        (b[k + 10] & 128 ? "response" : "query") +
        " 0x" +
        hex(u16(k + 8), 4);
    }
    return;
  }
  if (k + 20 > limit) return;
  const h = (b[k + 12] >> 4) * 4;
  if (h < 20) return;
  f.flags = b[k + 13];
  f.seq = v.getUint32(k + 4);
  f.ack = v.getUint32(k + 8);
  f.win = u16(k + 14);
  f.info =
    ports +
    "  [" +
    flagNames(f.flags) +
    "]  Seq=" +
    f.seq +
    (f.flags & 16 ? " Ack=" + f.ack : "");
  if (k + h > limit) return;
  f.payload = k + h - s;
  if (
    k + h + 5 <= limit &&
    b[k + h] >= 20 &&
    b[k + h] <= 23 &&
    b[k + h + 1] === 3 &&
    b[k + h + 2] <= 4
  ) {
    f.tag = "TLS";
    f.info +=
      "  TLS " +
      ["Change Cipher Spec", "Alert", "Handshake", "Application Data"][
        b[k + h] - 20
      ];
  }
}
export function parsePackets(data: ArrayBuffer, name: string): PacketFile {
  if (data.byteLength > maxFile)
    throw Error("파일당 최대 32 MiB까지 열 수 있습니다.");
  const b = new Uint8Array(data),
    v = new DataView(data),
    n = b.length;
  if (n < 12) throw Error(formatError);
  const frames: Frame[] = [];
  let le = true,
    base: number | undefined,
    warning = "",
    at = 0;
  const u16 = (i: number) => v.getUint16(i, le),
    u32 = (i: number) => v.getUint32(i, le);
  const fail = (): never => {
    throw Error(formatError);
  };
  function add(
    t: number | null,
    start: number,
    cap: number,
    wire: number,
    link: number,
    iface: string,
  ) {
    if (cap > wire || start + cap > n || cap > maxFile) fail();
    if (t !== null && base === undefined) base = t;
    const f: Frame = {
      no: frames.length + 1,
      time: t === null ? null : t - (base ?? 0),
      start,
      cap,
      wire,
      link,
      iface,
      src: "—",
      dst: "—",
      protocol: "L2",
      layer2: "",
      layer3: "",
      l3: 0,
      l4: 0,
      payload: 0,
      info: "",
    };
    decode(f, b, v);
    frames.push(f);
  }
  const magic = v.getUint32(0);
  const ng = magic === 0x0a0d0d0a;
  if (!ng) {
    if (
      n < 24 ||
      ![0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1].includes(magic)
    )
      fail();
    le = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1;
    if (u16(4) !== 2) fail();
    const scale = [0x4d3cb2a1, 0xa1b23c4d].includes(magic) ? 1e9 : 1e6;
    const link = u32(20) & 0xffff;
    at = 24;
    while (at < n && frames.length < maxFrames) {
      if (at + 16 > n || at + 16 + u32(at + 8) > n) {
        warning = "마지막 불완전한 레코드를 제외했습니다.";
        break;
      }
      const cap = u32(at + 8);
      add(u32(at) + u32(at + 4) / scale, at + 16, cap, u32(at + 12), link, "");
      at += 16 + cap;
    }
  } else {
    type NIC = {
      link: number;
      scale: number;
      offset: number;
      label: string;
      snap: number;
    };
    let ifaces: NIC[] = [],
      blocks = 0;
    const str = new TextDecoder();
    while (at < n && frames.length < maxFrames) {
      if (++blocks > 160000) fail();
      if (at + 12 > n) {
        warning = "마지막 불완전한 블록을 제외했습니다.";
        break;
      }
      if (v.getUint32(at) === 0x0a0d0d0a) {
        const marker = v.getUint32(at + 8);
        if (marker !== 0x1a2b3c4d && marker !== 0x4d3c2b1a) fail();
        le = marker === 0x4d3c2b1a;
        ifaces = [];
      }
      const type = u32(at),
        len = u32(at + 4),
        z = at + len - 4;
      if (len < 12 || len % 4) fail();
      if (z + 4 > n) {
        warning = "마지막 불완전한 블록을 제외했습니다.";
        break;
      }
      if (u32(z) !== len) fail();
      if (type === 0x0a0d0d0a && len < 28) fail();
      if (type === 1) {
        if (len < 20 || ifaces.length >= 4096) fail();
        const nic = {
          link: u16(at + 8),
          scale: 1e6,
          offset: 0,
          label: "IF " + ifaces.length,
          snap: u32(at + 12),
        };
        for (let q = at + 16; q + 4 <= z;) {
          const code = u16(q),
            size = u16(q + 2);
          q += 4;
          if (!code) break;
          if (q + size > z) fail();
          if (code === 2)
            nic.label = str
              .decode(b.subarray(q, q + Math.min(size, 80)))
              .replace(/[\x00-\x1f\x7f]/g, "");
          if (code === 9 && size === 1)
            nic.scale =
              b[q] & 128 ? Math.pow(2, b[q] & 127) : Math.pow(10, b[q]);
          if (code === 14 && size === 8)
            nic.offset = Number(v.getBigInt64(q, le));
          q += Math.ceil(size / 4) * 4;
        }
        ifaces.push(nic);
      }
      if (type === 6 || type === 2) {
        if (len < 32) fail();
        const nic = ifaces[type === 6 ? u32(at + 8) : u16(at + 8)];
        const cap = u32(at + 20);
        if (!nic || at + 28 + cap > z) fail();
        add(
          nic.offset + (u32(at + 12) * 4294967296 + u32(at + 16)) / nic.scale,
          at + 28,
          cap,
          u32(at + 24),
          nic.link,
          nic.label,
        );
      }
      if (type === 3) {
        const nic = ifaces[0];
        if (!nic || len < 16) fail();
        const wire = u32(at + 8),
          cap = Math.min(wire, nic.snap || wire);
        if (at + 12 + cap > z) fail();
        add(null, at + 12, cap, wire, nic.link, nic.label);
      }
      at += len;
    }
  }
  if (frames.length === maxFrames && at < n)
    warning =
      "처음 50,000개 패킷을 표시합니다. 다운로드에는 원본 전체가 포함됩니다.";
  if (!frames.length && warning) fail();
  return {
    name,
    format: ng ? "PCAPNG" : "PCAP",
    data,
    frames,
    base: base ?? 0,
    warning,
  };
}

type Predicate = (f: Frame) => boolean;
export function displayFilter(value: string): Predicate {
  const q = value.trim().toLowerCase();
  if (!q) return () => true;
  if (q.length > 160) throw Error("표시 필터는 160자까지 사용할 수 있습니다.");
  const clauses = q.split(/\s*&&\s*/).map((term): Predicate => {
    if (!term) throw Error("&& 뒤에 조건을 입력하세요.");
    if (
      [
        "tcp",
        "udp",
        "arp",
        "icmp",
        "icmpv6",
        "dns",
        "tls",
        "ip",
        "ipv6",
      ].includes(term)
    )
      return (f) =>
        term === "ip"
          ? f.layer3.startsWith("IPv4")
          : term === "ipv6"
            ? f.layer3.startsWith("IPv6")
            : f.protocol.toLowerCase() === term ||
              f.tag?.toLowerCase() === term;
    const pair = term.match(/^([\w.]+)\s*==\s*([^\s]+)$/);
    if (pair) {
      const [, k, x] = pair;
      if (/^ip(v6)?\.(src|dst|addr)$/.test(k)) {
        if (!x.includes(":") && !/^\d{1,3}(\.\d{1,3}){3}$/.test(x))
          throw Error("IP 주소 형식을 확인하세요.");
        return (f) =>
          f.layer3.startsWith(k.startsWith("ipv6.") ? "IPv6" : "IPv4") &&
          ((!k.endsWith("dst") && f.src === x) ||
            (!k.endsWith("src") && f.dst === x));
      }
      if (
        /^(tcp|udp)\.(port|srcport|dstport)$/.test(k) &&
        /^\d+$/.test(x) &&
        Number(x) <= 65535
      )
        return (f) =>
          k.startsWith(f.protocol.toLowerCase() + ".") &&
          ((!k.endsWith("dstport") && f.sport === Number(x)) ||
            (!k.endsWith("srcport") && f.dport === Number(x)));
      const bit = (
        { syn: 2, reset: 4, rst: 4, ack: 16, fin: 1, psh: 8 } as Record<
          string,
          number
        >
      )[k.split(".")[2]];
      if (
        /^tcp\.flags\.\w+$/.test(k) &&
        typeof bit === "number" &&
        /^[01]$/.test(x)
      )
        return (f) =>
          f.flags !== undefined && Number(!!(f.flags & bit)) === Number(x);
      if (k === "frame.number" && /^\d+$/.test(x))
        return (f) => f.no === Number(x);
      if (k === "frame.len" && /^\d+$/.test(x))
        return (f) => f.wire === Number(x);
      throw Error("지원하지 않는 조건입니다. 표시 필터 도움말을 확인하세요.");
    }
    if (/[=<>|!()]/.test(term))
      throw Error("조건은 == 로 지정하고 && 로 조합하세요.");
    return (f) =>
      [f.src, f.dst, f.protocol, f.info, f.iface]
        .join(" ")
        .toLowerCase()
        .includes(term);
  });
  return (f) => clauses.every((test) => test(f));
}
export function hexLines(data: ArrayBuffer, f: Frame, offset = 0) {
  const b = new Uint8Array(
    data,
    f.start + offset,
    Math.min(512, Math.max(f.cap - offset, 0)),
  );
  const rows = [];
  for (let n = 0; n < b.length; n += 16) {
    const chunk = b.subarray(n, n + 16);
    rows.push({
      offset: hex(offset + n, 4),
      bytes: Array.from(chunk, (x) => hex(x)),
      ascii: Array.from(chunk, (x) =>
        x > 31 && x < 127 ? String.fromCharCode(x) : ".",
      ).join(""),
    });
  }
  return rows;
}
