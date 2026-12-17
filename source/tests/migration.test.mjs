import { test } from "node:test";
import assert from "node:assert/strict";
import {
  examples,
  fromDevice,
  fromRows,
  parseBackup,
  compile,
  renderDraft,
  compareMembers,
} from "../lib/migration.ts";
import { configRows } from "../lib/operations.ts";
const alt = () => parseBackup(examples.Alteon, "alteon.cfg");
const big = () => parseBackup(examples.F5, "bigip.conf");
const plan = (s, to = "F5", dest) => compile(s, to, "mig", 100, dest);
const draft = (s, to = "F5", set = [0, 1, 2]) =>
  renderDraft(plan(s, to), to, "mig", 100, new Set(set));
test("Alteon service ports, real enable state and dangling references", () => {
  const src = alt();
  assert.equal(src.vendor, "Alteon");
  assert.deepEqual(
    src.items.map((s) => s.port),
    [443, 80, 9999],
  );
  const rows = plan(src);
  assert.deepEqual(
    rows.map((r) => r.errors.length > 0),
    [false, false, true],
  );
  assert.match(rows[0].flags.join("\n"), /dbind/);
  const text = draft(src);
  assert.match(text, /198.51.100.12:8443 .*?user-disabled/);
  assert.match(text, /disabled destination \/Common\/192\.0\.2\.10:80 /);
  assert.doesNotMatch(text.split("\n").slice(2).join("\n"), /9999|save|apply/i);
  assert.doesNotMatch(draft(src, "F5", [1]), /8443/);
  assert.equal(draft(src, "F5", [2]), "");
});
test("F5 nested profiles and node aliases become disabled Alteon virtuals", () => {
  const src = parseBackup(
    "ltm node /Common/web01 { address 198.51.100.11 }\n" +
      examples.F5.replace("address 198.51.100.11 ", "").replace(
        "user-disabled",
        "user-enabled state user-down",
      ),
    "test",
  );
  const text = draft(src, "Alteon");
  assert.match(text, /real 101\n    dis/);
  assert.match(text, /virt 100\n    dis/);
  assert.match(text, /rip 198.51.100.11/);
  assert.match(text, /rport 8443/);
  assert.deepEqual(compareMembers(src.items[0], alt().items[0]), []);
  assert.match(plan(src, "Alteon")[0].flags.join(" "), /Forced Offline/);
});
test("both JSON formats group safely and preserve admin intent", () => {
  const a = JSON.parse(draft(alt(), "A10")),
    n = JSON.parse(draft(alt(), "NetScaler"));
  assert.ok(a.reviewOnly && n.reviewOnly);
  assert.equal(a.objects.filter((o) => o.server).length, 2);
  const v = a.objects.find((o) => o["virtual-server"])["virtual-server"];
  assert.equal(v["enable-disable-action"], "disable");
  assert.equal(v["port-list"].length, 2);
  assert.equal(
    n.objects.filter((o) => o.lbvserver?.state === "DISABLED").length,
    2,
  );
  assert.equal(
    n.objects.filter(
      (o) => o.servicegroup_servicegroupmember_binding?.state === "DISABLED",
    ).length,
    2,
  );
});
test("existing destination, collisions and member differences are held", () => {
  const d = big();
  const [ok] = plan(alt(), "F5", d);
  assert.equal(ok.conflict, "멤버 일치");
  assert.ok(ok.errors.length);
  d.items[0].members[0].enabled = 0;
  d.items[0].members.pop();
  const [diff] = plan(alt(), "F5", d);
  assert.equal(diff.conflict, "매핑 차이");
  assert.equal(diff.diff.length, 2);
  d.items[0].vip = "192.0.2.20";
  d.items[0].pool = "/Common/mig_100_pool";
  assert.match(plan(alt(), "F5", d)[0].errors.join(" "), /ID/);
});
test("bad addresses, missing state and unsupported protocols never generate commands", () => {
  for (const item of [
    { vip: "192.0.2.10%5" },
    { port: 0 },
    { protocol: "TCP/UDP" },
    { vip: "192.0.2.2\nsave" },
    { vip: "0.0.0.0" },
    { members: [{ ip: "192.0.2.3", enabled: -1, port: 80 }] },
    { members: [{ ip: "192.0.2.3", enabled: 1, port: 0 }] },
  ]) {
    const s = big();
    Object.assign(s.items[0], item);
    assert.equal(draft(s), "");
  }
  const src = big();
  src.items[0].name = "bad command";
  src.items[0].method = "injected";
  src.items[0].pool = "danger";
  assert.doesNotMatch(draft(src), /bad command|injected|danger/);
  assert.throws(() => compile(src, "F5", "a\ncmd", 100));
  assert.throws(() => compile(src, "F5", "ok", 0));
  assert.throws(() =>
    parseBackup("-----BEGIN PRIVATE KEY-----\n" + examples.F5, "test"),
  );
  assert.throws(() => parseBackup(examples.F5 + "}", "test"));
});
test("shared real state mismatch, nonuniform real ports, duplicate VIPs and network VS", () => {
  const src = alt();
  src.items[1].members[0].enabled = 0;
  assert.equal(draft(src, "Alteon"), "");
  const f = big();
  f.items[0].members[1].port = 81;
  assert.equal(draft(f, "Alteon"), "");
  f.items.push(f.items[0]);
  assert.equal(draft(f), "");
  assert.equal(
    draft(
      parseBackup(
        examples.F5.replace("ip-protocol", "mask 255.255.255.0 ip-protocol"),
        "f",
      ),
    ),
    "",
  );
});
test("offline session uses the last collection, respects restricted devices", () => {
  const d = {
    id: "d1",
    source: "live",
    vendor: "F5",
    name: "lab",
    checkedAt: "2026-12-08T01:00:00Z",
    status: "offline",
  };
  const st = {
    fetchedAt: "2026-12-11T01:00:00Z",
    services: [
      {
        id: "s1",
        deviceId: "d1",
        group: "p1",
        name: "api",
        vip: "192.0.2.1",
        port: 80,
        protocol: "tcp",
        algorithm: "rr",
        persistence: "none",
        snat: "none",
      },
    ],
    members: [
      {
        id: "m1",
        serviceId: "s1",
        name: "www",
        ip: "198.51.100.11",
        port: 80,
        enabled: 0,
      },
    ],
  };
  const src = fromDevice(d, st);
  assert.match(src.note, /마지막/);
  assert.equal(src.at, d.checkedAt);
  assert.throws(() => fromDevice({ ...d, restricted: true }, st));
  const rows = configRows(st, "d1");
  const file = parseBackup(
    JSON.stringify({ device: d.name, rows, at: d.checkedAt }),
    "reference.json",
  );
  assert.deepEqual(file.items, src.items);
  const m = rows.find((r) => r.type === "멤버");
  assert.equal(m.parent, "s/s1");
  delete m.parent;
  assert.deepEqual(fromRows(rows, "old", "F5", "", "json").items, src.items);
  rows.push({ ...rows.find((r) => r.type === "서비스"), key: "s/s2" });
  assert.throws(() => fromRows(rows, "ambiguous", "F5", "", "json"));
  m.parent = "s/s2";
  assert.equal(
    fromRows(rows, "id", "F5", "", "json").items[1].members.length,
    1,
  );
});
