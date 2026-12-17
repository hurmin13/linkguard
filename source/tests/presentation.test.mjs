import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { configRows, defaults, differences, incidents, report } from "../lib/operations.ts";

// The browser bundler resolves extensionless TS imports. Supply their exact
// file URLs here so the tests also run on Node without writing build files.
const source = readFileSync(new URL("../lib/presentation.ts", import.meta.url), "utf8");
const script = stripTypeScriptTypes(source).replace(/from "(\.\/[\w-]+)"/g, (_, name) =>
  'from "' + new URL("../lib/" + name + ".ts", import.meta.url).href + '"');
const { createShow, changeShow, viewShow } = await import(
  "data:text/javascript;base64," + Buffer.from(script).toString("base64")
);

const now = Date.UTC(2026, 0, 1, 1);
const start = () => createShow(now);
const run = (s, path, body, actor = s.account, tick = 1) =>
  changeShow(s, path, body, actor, now + tick * 1000).next;
const member = (s, id) => s.members.find(m => m.id === id);
function switchMember(s, id, actor, tick) {
  const m = member(s, id);
  return run(s, "/api/members", {
    id, enabled: !m.enabled, revision: m.revision, reason: "정기 점검",
  }, actor, tick);
}
test("device warnings survive a cooler CPU reading and service accounts receive no hardware fields", () => {
  const s = start();
  for (const d of s.devices) d.hardware = { memoryPct: 12 };
  const scoped = viewShow(s, "show-service");
  assert.ok(scoped.devices.length && scoped.devices.every(d => d.restricted && d.hardware == null));
  s.devices.find(d => d.id === "d5").cpu = 36;
  const next = run(s, "/demo/collect", { deviceId: "d5" });
  const a10 = next.devices.find(d => d.id === "d5");
  assert.ok(a10.cpu < 80);
  assert.equal(a10.status, "warning");
});

function totals(s) {
  const rows = report(s);
  for (const d of s.devices) {
    const services = rows.filter(r => r.deviceId === d.id);
    if (!services.length) continue;
    assert.equal(services.reduce((sum, r) => sum + r.sessions, 0), d.connections);
    const mbps = services.reduce((sum, r) => sum + r.rxMbps + r.txMbps, 0);
    assert.equal(Math.round(mbps * 100), Math.round(d.throughput * 100000));
    const h = d.history.at(-1);
    assert.equal(h.up, services.reduce((sum, r) => sum + r.up, 0));
    assert.equal(h.down, services.reduce((sum, r) => sum + r.down, 0));
    for (const r of services) {
      const ms = s.members.filter(m => m.serviceId === r.serviceId);
      assert.equal(ms.reduce((sum, m) => sum + m.sessions, 0), r.sessions);
      assert.ok(ms.every(m => (m.enabled && m.health === "up") || m.sessions === 0));
    }
  }
}

test("seed is reproducible, self-contained and produces real dashboard, map and alert inputs", () => {
  const s = start();
  assert.deepEqual(s, start());
  assert.equal(s.mode, "demo");
  assert.equal(s.devices.length, 8);
  assert.equal(new Set(s.devices.map(d => d.vendor)).size, 4);
  assert.equal(s.services.length, 10);
  assert.equal(s.members.length, 24);
  assert.equal(s.account.id, "show-owner");
  assert.equal(s.account.demo, 0);
  assert.ok(s.accounts.every(a => a.id.startsWith("show-")));
  assert.ok(s.devices.every(d => d.source === "demo" && !d.writable && !d.f5 && !d.alteon));
  assert.ok(s.services.every(s => s.group));
  assert.equal(s.devices[0].haRole, "Active");
  const history = s.devices[0].history;
  assert.equal(history.at(-1).at, s.fetchedAt);
  assert.equal(history.length, 24);
  assert.ok(new Set(history.map(h => h.sessions)).size > 10);
  const events = incidents(s, defaults);
  assert.ok(events.some(e => e.id === "d8:offline"));
  assert.ok(events.some(e => e.id === "d5:cpu"));
  assert.ok(events.some(e => e.service?.id === "s7"));
  for (const rows of [s.accounts, s.devices, s.services, s.members, s.audits]) {
    assert.equal(new Set(rows.map(r => r.id)).size, rows.length);
    assert.ok(rows.every(r => !r.id.includes("/")));
  }
  totals(s);
});

test("F5 DIS and ENA update pool, reports, config diff, sessions and audit without changing health", () => {
  const s = start();
  const before = configRows(s, "d1");
  const off = switchMember(s, "m1-1");
  assert.equal(member(s, "m1-1").enabled, 1);
  const m = member(off, "m1-1");
  assert.equal(m.enabled, 0);
  assert.equal(m.health, "up");
  assert.equal(m.f5Session, "user-disabled");
  assert.equal(m.f5State, "up");
  assert.equal(m.sessions, 0);
  assert.equal(m.revision, 2);
  assert.equal(report(off)[0].disabled, 1);
  assert.equal(off.audits[0].reason, "정기 점검");
  assert.equal(off.audits[0].before, "ENA");
  assert.equal(off.audits[0].after, "DIS");
  assert.equal(differences(before, configRows(off, "d1")).length, 1);
  totals(off);
  const on = switchMember(off, m.id, undefined, 2);
  assert.equal(member(on, m.id).f5Session, "user-enabled");
  assert.ok(member(on, m.id).sessions > 0);
  assert.equal(on.audits[0].action, "서버 ENA");
  assert.deepEqual(configRows(on, "d1"), before);
  totals(on);
});

test("Alteon Real and group labels follow demo changes while health stays independent", () => {
  const off = switchMember(start(), "m4-1");
  const m = member(off, "m4-1");
  assert.equal(m.enabled, 0);
  assert.equal(m.realAdmin, "DIS");
  assert.equal(m.operReal, "DIS");
  assert.equal(m.health, "up");
  assert.equal(m.groupRuntime, "disabled");
  const on = switchMember(off, m.id);
  assert.equal(member(on, m.id).operReal, "ENA");
  assert.equal(member(on, m.id).groupRuntime, "running");
  totals(off);
  totals(on);
});

test("last healthy protection also covers a disabled peer, stale revision and bad reason", () => {
  const s = start();
  assert.throws(() => switchMember(s, "m7-1"), /마지막 정상/);
  const off = switchMember(s, "m3-1");
  assert.throws(() => switchMember(off, "m3-2"), /마지막 정상/);
  const b = { id: "m3-1", revision: 1, enabled: false, reason: "점검" };
  assert.throws(() => run(off, "/api/members", b), /다시 확인/);
  assert.throws(() => run(s, "/api/members", { ...b, reason: " " }));
  s.devices[0].haRole = "Standby";
  assert.throws(() => switchMember(s, "m1-1"), /Active/);
  assert.equal(member(s, "m1-1").enabled, 1);
});

test("preview limits device and service details and verifies roles against the underlying state", () => {
  const s = start();
  assert.equal(viewShow(s, "").account.id, "show-owner");
  const op = viewShow(s, "show-operator");
  assert.equal(op.devices.length, 4);
  assert.equal(op.accounts.length, 0);
  assert.throws(() => switchMember(s, "m8-1", op.account), /권한/);
  const p = viewShow(s, "show-service");
  assert.equal(p.preview, true);
  assert.deepEqual(p.services.map(s => s.id), ["s1"]);
  assert.equal(p.devices.length, 1);
  assert.equal(p.devices[0].restricted, true);
  assert.deepEqual(p.devices[0].history, []);
  assert.equal(p.devices[0].cpu, null);
  assert.ok(p.members.every(m => m.serviceId === "s1"));
  assert.ok(p.audits.every(a => a.serviceId === "s1"));
  const off = switchMember(s, "m1-1", p.account);
  assert.equal(viewShow(off, p.account.id).audits[0].actorId, p.account.id);
  assert.throws(() => switchMember(s, "m2-1", p.account), /권한/);
  assert.throws(() => run(s, "/demo/collect", {}, p.account), /관리자/);
  assert.throws(() => switchMember(p, "m1-1"), /원본/);
  const viewer = viewShow(s, "show-viewer").account;
  assert.throws(() => switchMember(s, "m1-1", { ...viewer, role: "owner" }), /권한/);
  assert.throws(() => run(s, "/api/accounts", {}, viewer), /관리자/);
  assert.throws(() => run(s, "/api/devices", {}, viewer), /관리자/);
  assert.throws(() => viewShow(s, "unknown"), /계정/);
});

test("account add, duplicate, edit, deactivation, scope and owner protection", () => {
  const s = start();
  const b = { name: "서비스 담당", email: "test@example.test", role: "operator", active: true,
    scope: { all: false, devices: [], services: ["s4"] } };
  const next = run(s, "/api/accounts", b);
  const a = next.previewOptions.at(-1);
  assert.equal(a.email, b.email);
  assert.equal(a.demo, 1);
  assert.deepEqual(viewShow(next, a.id).services.map(s => s.id), ["s4"]);
  assert.throws(() => run(next, "/api/accounts", b), /이미 등록/);
  assert.throws(() => run(next, "/api/accounts", { ...b, id: s.account.id }), /총괄/);
  assert.throws(() => run(s, "/api/accounts", { ...b, scope: { ...b.scope, services: ["unknown"] } }));
  const disabled = run(next, "/api/accounts", { ...b, id: a.id, active: false });
  assert.ok(!disabled.previewOptions.some(x => x.id === a.id));
  assert.throws(() => viewShow(disabled, a.id), /활성화/);
  assert.throws(() => switchMember(disabled, "m4-1", a), /활성화/);
});

test("registration only stores allowed fields and collection never duplicates inventory", () => {
  const s = start();
  const b = { name: "LAB-F5", vendor: "F5", model: "Lab", zone: "실습실",
    organization: "테스트", mgmtIp: "192.0.2.10", source: "live", writable: true, ignored: "DO_NOT_STORE" };
  const pending = run(s, "/api/devices", b);
  assert.ok(!JSON.stringify(pending).includes("DO_NOT_STORE"));
  const d = pending.devices.at(-1);
  assert.equal(d.source, "demo");
  assert.equal(d.status, "pending");
  assert.ok(!d.writable);
  assert.throws(() => run(pending, "/api/devices", b), /동일한/);
  assert.throws(() => run(s, "/api/devices", { ...b, mgmtIp: "192.0.2.300" }));
  const next = run(pending, "/demo/collect", { deviceId: d.id }, undefined, 2);
  assert.equal(next.devices.at(-1).status, "healthy");
  assert.equal(next.devices[7].status, "offline");
  assert.equal(next.services.length, 11);
  assert.equal(next.members.length, 26);
  const all = run(next, "/demo/collect", {}, undefined, 3);
  assert.equal(all.devices[7].status, "healthy");
  assert.equal(all.services.length, 11);
  assert.equal(all.devices[0].history.length, 25);
  assert.equal(all.devices.at(-1).history.length, 2);
  totals(all);
});

test("extra modules can record scoped activity, unsupported routes and non-demo states are rejected", () => {
  const s = start();
  const entry = { action: "구성 기준 저장", target: "데모", deviceId: "d1", before: "A", after: "B" };
  const next = run(s, "/demo/log", entry);
  assert.equal(next.audits[0].after, "B");
  assert.equal(s.audits.length + 1, next.audits.length);
  const operator = viewShow(s, "show-service").account;
  assert.throws(() => run(s, "/demo/log", entry, operator), /범위/);
  const ack = { action: "이벤트 확인", target: "고객 포털", deviceId: "d1", serviceId: "s1" };
  const acknowledged = run(s, "/demo/log", ack, operator);
  assert.equal(viewShow(acknowledged, operator.id).audits[0].serviceId, "s1");
  assert.throws(() => run(s, "/demo/log", { ...ack, serviceId: "s2" }, operator), /범위/);
  assert.throws(() => run(s, "/demo/log", { ...ack, deviceId: "d3" }, operator), /범위/);
  assert.throws(() => run(s, "/api/relay", {}), /지원하지/);
  assert.throws(() => run({ ...s, mode: "mixed" }, "/demo/collect", {}), /원본/);
  s.devices[0].source = "live";
  assert.throws(() => switchMember(s, "m1-1"), /원본/);
});
