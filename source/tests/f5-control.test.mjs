import { test } from "node:test";
import assert from "node:assert/strict";
import { f5Plan, f5Readback, validF5Reason } from "../lib/f5-control.ts";

const now = Date.parse("2026-01-01T00:00:00Z");
const owner = { role: "owner", active: 1, demo: 0 };
const operator = { role: "operator", active: 1, demo: 0,
  scope: { all: false, devices: ["adc"], services: [] } };

// Documentation-only networks. The same two node names, addresses and paths
// are deliberately shared across two different pools.
function raw() {
  const services = ["b", "a", "c"].map((id, i) => ({
    id, name: "/Common/vs-" + id, vip: "192.0.2." + (i + 10), port: 443,
    protocol: "TCP", group: id === "c" ? "/Common/other" : "/Common/site",
    algorithm: "round-robin", persistence: "cookie", snat: "auto",
    f5Policy: false, f5PoolSize: 2,
  }));
  const members = services.flatMap(s => [1, 2].map(i => ({
    serviceId: s.id, id: s.id + i, name: "node" + i, ip: "198.51.100." + i,
    port: 80, health: "up", enabled: 1, blocked: "", f5Ephemeral: false,
    f5Session: "monitor-enabled", f5State: "up", f5Path: "/Common/node" + i + ":80",
  })));
  return { services, members, haRole: "Active", f5: { kind: "bigip-tenant",
    control: "pool-member-v1", hostname: "adc.invalid", requests: 12, incomplete: 0 } };
}

function fixture() {
  const { services, members, f5, haRole } = raw();
  const d = { id: "adc", name: "tenant", vendor: "F5", model: "BIG-IP", mgmtIp: "adc.invalid",
    f5, haRole, writable: true, paired: true, port: 443, status: "healthy",
    checkedAt: new Date(now).toISOString(), source: "live" };
  for (const s of services) { s.deviceId = d.id; s.id = "adc/" + s.id; }
  for (const m of members) {
    m.id = "adc/" + m.id;
    m.serviceId = "adc/" + m.serviceId;
    m.revision = 5;
  }
  return { d, services, members, s: services[0], m: members[0] };
}
const plan = ({d, s, m, services, members}, account = owner) =>
  f5Plan(d, s, m, services, members, account, now);

function setSession(m, session, health = "up") {
  Object.assign(m, {enabled: session === "user-disabled" ? 0 : 1, f5Session: session, f5State: health, health});
}

test("shared Pool impact is scoped to device and pool, not node IP or fullPath alone", () => {
  const f = fixture();
  f.services[2].f5Policy = true;
  f.members[4].blocked = "iRule";
  f.services.push({...f.s, deviceId: "else", id: "else/b"});
  f.members.push({...f.m, id: "else/b1", serviceId: "else/b", enabled: 0});
  const copy = structuredClone(f);
  const p = plan(f, operator);
  assert.deepEqual(p.blockers, []);
  assert.deepEqual(p.affected, ["adc/a", "adc/b"]);
  assert.deepEqual(p.rows.map(r => r.alternatives), [1, 1]);
  assert.deepEqual([p.allowed, p.expected, p.desired], [true, 1, 0]);
  assert.deepEqual(f, copy);
  f.d.haRole = "Standalone";
  assert.equal(plan(f).allowed, true);
});

test("2.5 read-only snapshots retain useful impact rows but cannot be executed", () => {
  const f = fixture();
  delete f.d.f5.control;
  for (const s of f.services) { delete s.f5Policy; delete s.f5PoolSize; }
  for (const m of f.members) {
    delete m.f5Path; delete m.f5Session; delete m.f5State; delete m.f5Ephemeral;
    m.blocked = "RO";
  }
  const p = plan(f);
  assert.equal(p.allowed, false);
  assert.deepEqual(p.rows.map(r => r.member.id), ["adc/b1", "adc/a1"]);
  assert.equal(p.rows[0].alternatives, -1);
});

test("device-wide active non-demo rights, tenant, signed freshness and HA are mandatory", () => {
  for (const a of [{...owner, active: 0}, {...owner, demo: 1}, {...operator, role: "viewer"},
    {...operator, scope: {all: false, devices: [], services: ["adc/a", "adc/b"]}}])
    assert.equal(plan(fixture(), a).allowed, false);
  for (const patch of [
    {name: "F5-OS"}, {model: "F5OS BIG-IP"}, {source: "demo"}, {vendor: "Alteon"},
    {status: "pending"}, {busy: true}, {stale: true}, {error: "HTTP 401"}, {restricted: true},
    {checkedAt: ""}, {checkedAt: new Date(now - 300001).toISOString()},
    {checkedAt: new Date(now + 1).toISOString()}, {port: 8443}, {paired: false},
    {writable: false}, {haRole: "Standby"}, {haRole: "미확인"}, {f5: undefined},
  ]) {
    const f = fixture();
    Object.assign(f.d, patch);
    assert.equal(plan(f).allowed, false, JSON.stringify(patch));
  }
  for (const patch of [{kind: "platform"}, {incomplete: 1}, {hostname: ""}, {control: undefined}]) {
    const f = fixture();
    Object.assign(f.d.f5, patch);
    assert.equal(plan(f).allowed, false);
  }
});

test("fail closed on ambiguous paths, policies, locked members and incomplete pools", () => {
  for (const edit of [
    f => f.services[1].f5Policy = true, f => delete f.s.f5Policy,
    f => f.s.group = "/Common/../site", f => f.s.f5PoolSize = 3,
    f => f.services.push({...f.s}), f => f.members.splice(2, 1),
    f => f.members[2].id = f.m.id, f => f.members[2].revision++,
    f => f.members[2].f5Path = "/Other/node1:80", f => f.members[2].blocked = "locked",
    f => f.m.f5Path = "/Common/node1:99", f => f.m.f5Path = "/Common/../node1:80",
    f => f.m.f5Path = "/Common/%2F/node1:80", f => f.m.f5Ephemeral = true,
    f => delete f.m.f5Ephemeral, f => f.m.f5Session = "user-disabled",
    f => f.m.f5State = "user-down", f => f.m.enabled = -1,
    f => f.m = {...f.m, ip: "198.51.100.5"},
    f => f.m = {...f.m, f5State: "down"}, f => f.s = {...f.s, group: "/Common/other"},
  ]) {
    const f = fixture();
    edit(f);
    assert.equal(plan(f).allowed, false, String(edit));
  }
});

test("every projection needs a separate healthy enabled address for DIS", () => {
  for (const patch of [
    {f5State: "down", health: "down"}, {f5Session: "user-disabled", enabled: 0},
    {ip: "198.51.100.1", port: 81, f5Path: "/Common/node2:81"},
    {f5State: "unknown", health: "unknown"}, {blocked: "locked"},
  ]) {
    const f = fixture();
    for (const i of [1, 3]) Object.assign(f.members[i], patch);
    assert.equal(plan(f).allowed, false, JSON.stringify(patch));
  }
  const f = fixture();
  for (const i of [0, 2]) f.members[i].ip = "2001:db8::1";
  for (const i of [1, 3]) Object.assign(f.members[i], {
    ip: "2001:0db8:0:0:0:0:0:1", port: 81, f5Path: "/Common/node2:81",
  });
  assert.equal(plan(f).allowed, false);
  for (const i of [1, 3]) f.members[i].ip = "2001:db8::2";
  assert.equal(plan(f).allowed, true);
});

test("ENA accepts user-disabled plus unknown but rejects forced offline and ambiguous state", () => {
  for (const [value, allowed] of [["unknown", true], ["down", true], ["user-down", false], ["", false]]) {
    const f = fixture();
    for (const i of [0, 2]) setSession(f.members[i], "user-disabled", value);
    for (const i of [1, 3]) setSession(f.members[i], "monitor-enabled", "down");
    const p = plan(f);
    assert.deepEqual([p.expected, p.desired, p.allowed], [0, 1, allowed]);
  }
});

function transition(enabled = 0, health = "up") {
  const before = raw(), after = raw();
  delete after.f5.control;
  const target = before.members[0];
  const job = { member: target.id, service: target.serviceId, fullPath: target.f5Path, ip: target.ip,
    realPort: target.port, pool: before.services[0].group, enabled, expected: 1-enabled, affected: ["a", "b"] };
  for (const i of [0, 2]) {
    if (enabled) setSession(before.members[i], "user-disabled", health);
    setSession(after.members[i], enabled ? "user-enabled" : "user-disabled", health);
  }
  return {before, after, job};
}

test("readback checks both directions, ignores ordering/counters and preserves other pools", () => {
  for (const [direction, health] of [[0, "up"], [1, "down"], [1, "unknown"]]) {
    const {before, after, job} = transition(direction, health);
    after.members.reverse();
    after.services.reverse();
    after.members[1].sessions = 5;
    assert.equal(f5Readback(before, after, job), true);
    assert.equal(f5Readback(before, before, job), false);
  }
});

test("readback rejects collateral changes, partial readback, HA drift or altered job", () => {
  for (const edit of [
    x => x.job.service = "a", x => x.job.realPort++, x => x.job.pool = "/Common/other",
    x => x.job.affected.pop(), x => x.job.affected.reverse(), x => x.job.enabled = 1,
    x => x.job.ip = "198.51.100.2", x => x.job.fullPath = "/Common/node2:80",
    x => x.after.members.pop(), x => x.after.services.pop(),
    x => x.after.members[2] = x.before.members[2], x => x.after.services[1].f5Policy = true,
    x => x.after.services[0].algorithm = "ratio", x => x.after.haRole = "Standby",
    x => x.after.f5.hostname = "different.invalid", x => x.after.f5.incomplete++,
    x => setSession(x.after.members[4], "user-disabled"), x => x.after.members[4].f5Session = "user-enabled",
    x => setSession(x.after.members[1], "monitor-enabled", "down"),
  ]) {
    const t = transition();
    edit(t);
    assert.equal(f5Readback(t.before, t.after, t.job), false, String(edit));
  }
  for (const [session, health] of [["user-disabled", "up"], ["user-enabled", "unknown"]]) {
    const {before, after, job} = transition(1, "up");
    for (const i of [0, 2]) setSession(after.members[i], session, health);
    assert.equal(f5Readback(before, after, job), false);
  }
});

test("reason is a single printable line, 2–300 characters", () => {
  for (const reason of ["", " a ", "정기\n점검", "테\t스트", "정기\u200b점검", "작".repeat(301)])
    assert.equal(validF5Reason(reason), false);
  assert.equal(validF5Reason("점검"), true);
  assert.equal(validF5Reason("작".repeat(300)), true);
});

test("ENA can return monitor-enabled with unchanged DOWN health, on the selected Pool only", () => {
  for (const health of ["up","down"]) {
    const {before, after, job} = transition(1, health);
    for (const i of [0,2]) setSession(after.members[i], "monitor-enabled", health);
    assert.equal(f5Readback(before, after, job), true);
    assert.equal(after.members[0].f5Session, "monitor-enabled");
    after.members[4].f5Session = "user-enabled";
    assert.equal(f5Readback(before, after, job), false);
    after.members[4].f5Session = "monitor-enabled";
    after.members[2].f5Session = "user-disabled";
    assert.equal(f5Readback(before, after, job), false);
  }
});
