import type { CapturePlan } from "./capture";
function checksum(b: Uint8Array) {
  let sum = 0;
  for (let n = 0; n < b.length; n += 2) sum += (b[n] << 8) + (b[n + 1] || 0);
  while (sum > 65535) sum = (sum & 65535) + (sum >>> 16);
  return ~sum & 65535;
}
// A small, real PCAP of synthetic headers. The initial flow includes a delayed SYN response and a reset.
export function example(p: CapturePlan) {
  const list: { t: number; b: Uint8Array }[] = [];
  function frame(
    t: number,
    proto: number,
    flags: number,
    reverse: boolean,
    seq = 0,
    ack = 0,
    client = 51024,
  ) {
    if (
      (p.direction === "src" && !reverse) ||
      (p.direction === "dst" && reverse)
    )
      return;
    if (
      p.proto !== "ip" &&
      p.proto !==
        ({ 6: "tcp", 17: "udp", 1: "icmp" } as Record<number, string>)[proto]
    )
      return;
    const mask = { any: 0, syn: 2, rst: 4, fin: 1, "syn-rst": 6 }[p.flag];
    if ((mask && !(flags & mask)) || (p.port && proto === 1)) return;
    const addr = p.host || "10.100.1.10",
      peer = p.peer || (addr === "192.0.2.18" ? "192.0.2.19" : "192.0.2.18");
    const src = (reverse ? addr : peer).split(".").map(Number),
      dst = (reverse ? peer : addr).split(".").map(Number);
    const port = Number(p.port) || (proto === 6 ? 443 : 5353);
    if (
      p.alteon &&
      p.port &&
      ((p.alteon.portDirection === "src" && !reverse) ||
        (p.alteon.portDirection === "dst" && reverse))
    )
      return;
    const len = proto === 6 ? 20 : 8;
    const b = new Uint8Array(34 + len),
      v = new DataView(b.buffer);
    b.set([
      2,
      0,
      0,
      0,
      0,
      reverse ? 1 : 2,
      2,
      0,
      0,
      0,
      0,
      reverse ? 2 : 1,
      8,
      0,
      69,
      0,
    ]);
    v.setUint16(16, 20 + len);
    v.setUint16(18, 500 + list.length);
    b[20] = 64;
    b[22] = 64;
    b[23] = proto;
    b.set(src, 26);
    b.set(dst, 30);
    v.setUint16(24, checksum(b.subarray(14, 34)));
    if (proto === 1) {
      b[34] = reverse ? 0 : 8;
      v.setUint16(38, 3);
      v.setUint16(40, 1);
      v.setUint16(36, checksum(b.subarray(34)));
    } else {
      v.setUint16(34, reverse ? port : client);
      v.setUint16(36, reverse ? client : port);
      if (proto === 6) {
        v.setUint32(38, seq);
        v.setUint32(42, ack);
        b[46] = 80;
        b[47] = flags;
        v.setUint16(48, 32768);
      } else v.setUint16(38, 8);
      const pseudo = new Uint8Array(12 + len);
      pseudo.set([...src, ...dst, 0, proto, 0, len]);
      pseudo.set(b.subarray(34), 12);
      v.setUint16(proto === 6 ? 50 : 40, checksum(pseudo) || 65535);
    }
    if (p.alteon?.ingress === "vlan") {
      const tagged = new Uint8Array(b.length + 4);
      tagged.set(b.subarray(0, 12));
      tagged.set([0x81, 0], 12);
      new DataView(tagged.buffer).setUint16(14, Number(p.vlan));
      tagged.set(b.subarray(12), 16);
      list.push({ t, b: tagged });
    } else list.push({ t, b });
  }
  frame(0, 6, 2, false, 1000);
  frame(1000000, 6, 2, false, 1000);
  frame(3000000, 6, 2, false, 1000);
  frame(3002121, 6, 18, true, 2000, 1001);
  frame(3002254, 6, 16, false, 1001, 2001);
  frame(3111000, 6, 17, false, 1001, 2001);
  frame(3111300, 6, 17, true, 2001, 1002);
  frame(3111800, 6, 16, false, 1002, 2002);
  frame(3251000, 6, 2, false, 3333, 0, 51025);
  frame(3251800, 6, 20, true, 0, 3334, 51025);
  frame(3252400, 6, 4, false, 4111, 0, 51026);
  for (const proto of [17, 1]) {
    frame(3670000 + proto * 100, proto, 0, false);
    frame(3673000 + proto * 100, proto, 0, true);
  }
  list.sort((a, b) => a.t - b.t);
  const data = new ArrayBuffer(
    24 + list.reduce((n, r) => n + 16 + r.b.length, 0),
  );
  const v = new DataView(data),
    bytes = new Uint8Array(data);
  v.setUint32(0, 0xa1b2c3d4, true);
  v.setUint16(4, 2, true);
  v.setUint16(6, 4, true);
  v.setUint32(16, p.snap || 65535, true);
  v.setUint32(20, 1, true);
  let pos = 24;
  for (const { t, b } of list) {
    v.setUint32(pos, 1797120000 + Math.floor(t / 1e6), true);
    v.setUint32(pos + 4, t % 1e6, true);
    v.setUint32(pos + 8, b.length, true);
    v.setUint32(pos + 12, b.length, true);
    bytes.set(b, pos + 16);
    pos += 16 + b.length;
  }
  return data;
}
