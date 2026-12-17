import { test } from "node:test";
import assert from "node:assert/strict";
import { controlPlan, controlReadback } from "../lib/alteon-control.ts";

const now = Date.parse("2026-04-05T12:00:00Z");
const owner = { role: "owner", active: 1, demo: 0 };
const operator = { role: "operator", active: 1, demo: 0,
  scope: { all: false, devices: ["lab"], services: [] } };

// Two services share a group and a third references the same Real from another
// group. Different VIPs intentionally use different Real Ports.
function snapshot() {
  const services = ["b", "a", "c"].map((id, i) => ({
    id, name: "VIP-" + id, vip: "192.0.2." + (i + 1), port: 443, protocol: "TCP",
    group: id === "c" ? "canary" : "front", algorithm: "hash", snat: "none", persistence: "cookie",
  }));
  const members = services.flatMap(({id}, i) => [1, 2].map(n => ({
    id: id + n, serviceId: id, name: "rs" + n, ip: "198.51.100." + n, port: 8443 + i,
    enabled: 1, health: "up", realAdmin: "ENA", operReal: "ENA", blocked: "",
    groupRuntime: "running", sessions: 3, check: "tcp",
  })));
  return { services, members };
}

function fixture() {
  const d = { id: "lab", source: "live", vendor: "Alteon", status: "healthy",
    paired: true, writable: true, port: 443, checkedAt: new Date(now).toISOString(),
    haRole: "Active", alteon: { control: "approved-v1", switchState: "Active",
      vrrpState: "active", vrrp: [{index: "1", state: "master"}, {index: "2", state: "master"}] } };
  const { services, members } = snapshot();
  for (const s of services) {
    s.deviceId = d.id;
    s.id = "lab/" + s.id;
  }
  for (const m of members) {
    m.id = "lab/" + m.id;
    m.serviceId = "lab/" + m.serviceId;
    m.revision = 7;
  }
  return { d, services, members, s: services[0], m: members[0] };
}

function plan({d, s, m, services, members}, scope = "group", account = owner) {
  return controlPlan(d, s, m, services, members, scope, account, now);
}

test("impact contains full sorted IDs from this device and scope only", () => {
  const f = fixture();
  f.services.push({ ...f.s, id: "lab2/b", deviceId: "lab2" });
  f.members.push({ ...f.m, id: "lab2/b1", serviceId: "lab2/b", enabled: -1 });
  const copy = structuredClone(f);
  const group = plan(f, "group", operator), real = plan(f, "real");
  assert.deepEqual(group.blockers, []);
  assert.deepEqual(real.blockers, []);
  assert.deepEqual(group.affected, ["lab/a", "lab/b"]);
  assert.deepEqual(real.affected, ["lab/a", "lab/b", "lab/c"]);
  assert.deepEqual(real.rows.map(r => r.alternatives), [1, 1, 1]);
  assert.deepEqual([real.expected, real.desired, real.allowed], [1, 0, true]);
  assert.deepEqual(f, copy);
});

test("RO history previews references without inferring operational Real state", () => {
  const f = fixture();
  delete f.d.alteon.control;
  for (const m of f.members) {
    delete m.operReal;
    delete m.groupRuntime;
    m.blocked = "읽기 전용";
  }
  const group = plan(f), real = plan(f, "real");
  assert.deepEqual([group.allowed, group.rows.length, group.expected, group.desired], [false, 2, 1, 0]);
  assert.deepEqual([real.allowed, real.rows.length, real.expected, real.desired], [false, 3, -1, -1]);
  assert.equal(real.rows[0].alternatives, -1);
  f.m.enabled = -1;
  assert.equal(plan(f).desired, -1);
});

test("enforce full device permissions and live, fresh, approved snapshot", () => {
  for (const account of [
    {...owner, active: 0}, {...owner, demo: 1}, {...operator, role: "viewer"},
    {...operator, scope: {all: false, devices: ["else"], services: ["lab/a", "lab/b"]}},
  ]) assert.equal(plan(fixture(), "group", account).allowed, false);
  for (const change of [
    {restricted: true}, {busy: true}, {writable: false}, {paired: false}, {port: 8443},
    {source: "demo"}, {vendor: "F5"}, {status: "pending"}, {error: "HTTP 401"},
    {stale: true}, {checkedAt: ""}, {checkedAt: new Date(now + 1).toISOString()},
    {checkedAt: new Date(now - 300001).toISOString()}, {haRole: "Standalone"},
  ]) {
    const f = fixture();
    Object.assign(f.d, change);
    assert.equal(plan(f).allowed, false, JSON.stringify(change));
  }
  const f = fixture();
  f.d.checkedAt = new Date(now - 300000).toISOString();
  assert.equal(plan(f).allowed, true);
});

test("no inference from partial HA evidence or duplicate VRRP IDs", () => {
  for (const change of [
    {control: undefined}, {switchState: "standby"}, {vrrpState: ""}, {vrrp: []},
    {vrrp: [{state: "master"}]}, {vrrp: [{index: "1", state: "init"}]},
    {vrrp: [{index: "1", state: "master"}, {index: "2", state: "backup"}]},
    {vrrp: [{index: "1", state: "master"}, {index: "01", state: "master"}]},
  ]) {
    const f = fixture();
    Object.assign(f.d.alteon, change);
    assert.equal(plan(f).allowed, false, JSON.stringify(change));
  }
});

test("one service lacking a separate healthy alternative prevents DIS", () => {
  for (const change of [
    {health: "down"}, {health: "unknown"}, {groupRuntime: "failed"}, {blocked: "locked"},
    {enabled: 0}, {realAdmin: "DIS"}, {operReal: "DIS"}, {ip: "198.51.100.1"},
    {ip: "0.0.0.0"}, {name: "rs1"}, {port: 0},
  ]) {
    const f = fixture();
    Object.assign(f.members[3], change);
    assert.equal(plan(f).allowed, false, JSON.stringify(change));
  }
  const f = fixture();
  f.members[5].health = "down";
  assert.equal(plan(f).allowed, true);
  assert.equal(plan(f, "real").allowed, false);
});

test("ENA can restore a disabled target even when there is no current backup", () => {
  const f = fixture();
  for (const m of f.members) {
    m.health = "down";
    m.groupRuntime = "disabled";
    if (m.name === "rs1") m.enabled = 0;
  }
  assert.equal(plan(f).allowed, true);
  for (const m of f.members) if (m.name === "rs1") m.operReal = "DIS";
  assert.equal(plan(f).allowed, false);
  const real = plan(f, "real");
  assert.deepEqual([real.allowed, real.expected, real.desired], [true, 0, 1]);
  for (const m of f.members) if (m.name === "rs1") m.realAdmin = "DIS";
  assert.equal(plan(f, "real").allowed, false);
});

test("fail closed on partial, duplicate, cross-device or stale mappings", () => {
  for (const change of [
    f => f.members.splice(2, 1), f => f.members.splice(3, 1),
    f => f.members.push({...f.m, id: "lab/other"}), f => f.services.push({...f.s}),
    f => f.members[2].id = f.m.id, f => f.members[2].enabled = 0, f => f.members[2].revision++,
    f => f.members[2].ip = "198.51.100.5", f => f.members[2].blocked = "locked",
    f => f.members[2].serviceId = "lab2/a", f => f.s.deviceId = "else",
    f => f.s.group = "", f => f.m = {...f.m, port: 80}, f => f.s = {...f.s, vip: "192.0.2.42"},
  ]) {
    const f = fixture();
    change(f);
    assert.equal(plan(f).allowed, false, String(change));
  }
});

function transition(scope, enabled = 0) {
  const before = snapshot(), after = snapshot();
  const affected = scope === "group" ? ["a", "b"] : ["a", "b", "c"];
  const job = {scope, enabled, expected: 1 - enabled, affected, service: "b", member: "b1",
    group: "front", real: "rs1", ip: "198.51.100.1", realPort: 8443};
  for (const m of (enabled ? before : after).members) {
    if (m.name !== job.real || !affected.includes(m.serviceId)) continue;
    if (scope === "group") m.enabled = 0;
    else m.operReal = "DIS";
    m.health = "down";
    m.groupRuntime = "disabled";
  }
  return {before, after, job};
}

for (const scope of ["real", "group"]) {
  test(scope + " readback verifies both directions without depending on counters or row order", () => {
    for (const enabled of [0, 1]) {
      const {before, after, job} = transition(scope, enabled);
      after.members[1].sessions++;
      after.members.reverse();
      after.services.reverse();
      assert.equal(controlReadback(before, after, job), true);
      assert.equal(controlReadback(before, before, job), false);
    }
  });
  test(scope + " readback rejects job mismatch, partial change, mapping drift, or collateral changes", () => {
    for (const change of [
      j => j.job.affected.pop(), j => j.job.affected.push("b"), j => j.job.service = "a",
      j => j.job.enabled = 1, j => j.job.realPort++, j => j.job.member = "a1",
      j => j.job.group = "canary", j => j.job.real = "rs2", j => j.job.ip = "198.51.100.2",
      j => j.after.services.pop(), j => j.after.members.pop(), j => j.after.members[2].port++,
      j => j.after.services[1].vip = "192.0.2.88", j => j.after.services[1].algorithm = "rr",
      j => j.after.members[2] = j.before.members[2], j => j.after.members[1].check = "udp",
      j => j.after.members[0].realAdmin = "DIS", j => j.after.members[3].health = "down",
      j => j.after.members[5].enabled = 0, j => j.after.members[5].operReal = "DIS",
      j => j.after.members[0][scope === "group" ? "operReal" : "enabled"] = scope === "group" ? "DIS" : 0,
    ]) {
      const data = transition(scope);
      change(data);
      assert.equal(controlReadback(data.before, data.after, data.job), false, String(change));
    }
  });
}
