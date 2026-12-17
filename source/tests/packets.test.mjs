import test from "node:test";
import assert from "node:assert/strict";
import {
  initialPlan,
  altDefaults,
  choices,
  captureDuration,
  invalidPlan,
  captureCommand,
  isTarget,
} from "../lib/capture.ts";
import {
  parsePackets,
  displayFilter,
  hexLines,
  maxFile,
} from "../lib/packets.ts";
import { example } from "../lib/packet-demo.ts";
const plan = { ...initialPlan, host: "192.0.2.11", port: "443" };
const pcap = example(plan);
test("Only scoped BIG-IP TMOS capture options can create a command", () => {
  assert.equal(isTarget({ vendor: "F5", model: "r10600" }), true);
  assert.equal(isTarget({ vendor: "F5", model: "F5OS-A" }), false);
  assert.equal(isTarget({ vendor: "Alteon", model: "6024" }), true);
  assert.equal(
    isTarget({ vendor: "F5", model: "i2600", restricted: true }),
    false,
  );
  assert.equal(
    captureCommand(plan),
    "timeout -s INT -k 3s 60s tcpdump -U -nn -i 0.0 -s 96 -c 500 -w - 'tcp and host 192.0.2.11 and port 443'",
  );
  for (const diff of [
    { host: "" },
    { port: "65536" },
    { peer: "192.0.2.11" },
    { host: "255.287.006.2" },
    { mode: "any" },
    { mode: "vlan", vlan: "mgmt" },
    { mode: "vlan", vlan: "prod vlan" },
    { extra: "arg" },
    { snap: 1 },
    { seconds: 0 },
    { count: 1 },
    { flag: "rst", proto: "ip" },
    { proto: "icmp" },
  ]) {
    assert.ok(invalidPlan({ ...plan, ...diff }));
    assert.equal(captureCommand({ ...plan, ...diff }), "");
  }
});
test("minute presets use exact second limits in the command", () => {
  assert.deepEqual(choices.seconds, [60, 300, 600, 1800, 3600]);
  assert.equal(initialPlan.seconds, 60);
  assert.deepEqual(choices.seconds.map(captureDuration), [
    "1분",
    "5분",
    "10분",
    "30분",
    "60분",
  ]);
  assert.equal(captureDuration(0), "0초");
  assert.equal(captureDuration(77), "1분 17초");
  for (const seconds of choices.seconds) {
    assert.ok(
      captureCommand({ ...plan, seconds }).startsWith(
        "timeout -s INT -k 3s " + seconds + "s tcpdump",
      ),
    );
  }
  for (const seconds of [5, 15, 30, 59, 61, 3601])
    assert.ok(invalidPlan({ ...plan, seconds }));
});
test("bidirectional flow, timing, flags, display syntax and zero mutation", () => {
  const copy = pcap.slice(0);
  const f = parsePackets(pcap, "sample.pcap");
  assert.equal(f.frames.length, 11);
  assert.equal(f.frames[2].time, 3);
  assert.equal(f.frames[0].flow, f.frames[3].flow);
  assert.equal(f.frames[3].ack, 1001);
  assert.equal(f.frames[0].dport, 443);
  assert.equal(
    f.frames.filter(displayFilter("tcp.port == 443 && tcp.flags.reset == 1"))
      .length,
    2,
  );
  assert.equal(
    f.frames.filter(displayFilter("tcp.flags.syn == 1 && tcp.flags.ack == 0"))
      .length,
    4,
  );
  assert.equal(
    f.frames.filter(displayFilter("ip.src == 192.0.2.11")).length,
    3,
  );
  assert.equal(
    f.frames.filter(displayFilter("ip.addr == 192.0.2.11")).length,
    11,
  );
  assert.equal(f.frames.filter(displayFilter("frame.number == 3"))[0].no, 3);
  assert.equal(f.frames.filter(displayFilter("TCP")).length, 11);
  assert.throws(() => displayFilter("tcp.flags.other == 1"));
  assert.throws(() => displayFilter("tcp || ip"));
  assert.equal(hexLines(pcap, f.frames[0]).length, 4);
  assert.deepEqual(pcap, copy);
});
test("demo options for protocol, source, peer IP, flag and snap length", () => {
  const f = parsePackets(
    example({
      ...plan,
      direction: "src",
      flag: "rst",
      snap: 256,
      peer: "203.0.113.12",
    }),
    "reset",
  ).frames;
  assert.equal(f.length, 1);
  assert.equal(f[0].dst, "203.0.113.12");
  assert.equal(f[0].flags, 20);
  assert.equal(
    parsePackets(example({ ...plan, proto: "udp" }), "udp").frames[0].protocol,
    "UDP",
  );
  assert.equal(
    parsePackets(
      example({ ...plan, proto: "icmp", port: "" }),
      "icmp",
    ).frames[0].info.startsWith("Echo request"),
    true,
  );
});
function ng(le = true) {
  const b = new Uint8Array(28 + 32 + 88);
  const v = new DataView(b.buffer);
  const put = (i, x) => v.setUint32(i, x, le),
    short = (i, x) => v.setUint16(i, x, le);
  put(0, 0x0a0d0d0a);
  put(4, 28);
  put(8, 0x1a2b3c4d);
  short(12, 1);
  put(16, 0xffffffff);
  put(20, 0xffffffff);
  put(24, 28);
  put(28, 1);
  put(32, 32);
  short(36, 1);
  put(40, 65535);
  short(44, 9);
  short(46, 1);
  b[48] = 9;
  put(56, 32);
  put(60, 6);
  put(64, 88);
  put(76, 1500000000);
  put(80, 54);
  put(84, 54);
  b.set(new Uint8Array(pcap, 40, 54), 88);
  put(144, 88);
  return b;
}
test("PCAPNG little and big endian sections, timestamps and padding", () => {
  const a = ng(),
    both = new Uint8Array(a.length * 2);
  both.set(a);
  both.set(ng(false), a.length);
  const f = parsePackets(both.buffer, "sample.pcapng");
  assert.equal(f.format, "PCAPNG");
  assert.equal(f.base, 1.5);
  assert.equal(f.frames.length, 2);
  assert.equal(f.frames[1].src, "192.0.2.18");
  assert.equal(f.frames[0].dport, 443);
  a[144] = 0;
  assert.throws(() => parsePackets(a.buffer, "broken"));
});
test("truncated records, unknown formats, bounded input and truncated packet headers", () => {
  assert.throws(() => parsePackets(new ArrayBuffer(20), "bad"));
  assert.throws(() => parsePackets(new ArrayBuffer(maxFile + 1), "large"));
  const f = parsePackets(pcap.slice(0, -5), "short");
  assert.ok(f.warning);
  assert.equal(f.frames.length, 10);
  for (let n = 0; n < 54; n++) {
    const a = pcap.slice(0, 40 + n);
    new DataView(a).setUint32(32, n, true);
    assert.equal(parsePackets(a, "cut").frames.at(0).cap, n);
  }
});
test("reads network-order nanosecond PCAP and 802.1Q", () => {
  const buf = new ArrayBuffer(40 + 58),
    v = new DataView(buf),
    b = new Uint8Array(buf);
  v.setUint32(0, 0xa1b23c4d);
  v.setUint16(4, 2);
  v.setUint16(6, 4);
  v.setUint32(16, 65535);
  v.setUint32(20, 1);
  v.setUint32(28, 500000000);
  v.setUint32(32, 58);
  v.setUint32(36, 58);
  b.set(new Uint8Array(pcap, 40, 12), 40);
  v.setUint16(52, 0x8100);
  v.setUint16(54, 497);
  b.set(new Uint8Array(pcap, 52, 42), 56);
  const f = parsePackets(buf, "tagged");
  assert.equal(f.base, 0.5);
  assert.match(f.frames[0].layer2, /VLAN 497/);
  assert.equal(f.frames[0].protocol, "TCP");
});

test("Alteon 33 data capture keeps case and validates device options", () => {
  const a = { ...plan, mode: "alteon", alteon: { ...altDefaults } };
  assert.equal(
    captureCommand(a),
    "/maint/pktcap/data/capture -s 96 -c 500 tcp and host 192.0.2.11 and port 443",
  );
  assert.ok(invalidPlan(a, "F5"));
  assert.ok(invalidPlan(plan, "Alteon"));
  assert.equal(invalidPlan(a, "Alteon"), "");
  const vlan = {
    ...a,
    vlan: "4090",
    snap: 1518,
    peer: "192.0.2.55",
    direction: "src",
    alteon: {
      ingress: "vlan",
      extra: true,
      excludeMp: true,
      optimize: true,
      portDirection: "src",
    },
  };
  assert.equal(
    captureCommand(vlan),
    "/maint/pktcap/data/capture -v 4090 -s 1518 -c 500 -E -m -O tcp and src host 192.0.2.11 and host 192.0.2.55 and src port 443",
  );
  assert.equal(parsePackets(example(vlan), "test").frames.length, 3);
  assert.match(
    parsePackets(example(vlan), "tagged").frames[0].layer2,
    /VLAN 4090/,
  );
  for (const preset of ["1", "2", "1-2"]) {
    assert.ok(
      captureCommand({
        ...a,
        alteon: { ...a.alteon, ingress: preset },
      }).includes("-p " + preset + " "),
    );
  }
  for (const x of [
    { flag: "syn" },
    { vlan: "4091" },
    { snap: 0 },
    { port: "" },
    { alteon: undefined },
    { alteon: { ...vlan.alteon, extra: 1 } },
    { alteon: { ...vlan.alteon, raw: "-M" } },
    { alteon: { ...vlan.alteon, ingress: "1-2" } },
    { seconds: 0 },
    { host: "" },
  ])
    assert.ok(invalidPlan({ ...vlan, ...x }, "Alteon"));
  assert.ok(!isTarget({ vendor: "Alteon", model: "6024", restricted: true }));
  assert.ok(!isTarget({ vendor: "A10", model: "test" }));
});
