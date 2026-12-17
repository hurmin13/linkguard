// Run from the built console root. Synthetic tenant and disposable Miniflare D1 only.
import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { Miniflare } from "miniflare";

const root = resolve("dist/server");
const modules = readdirSync(root, { recursive: true }).filter(p => p.endsWith(".js") && p !== "index.js");
const mf = new Miniflare({
  modules: ["index.js", ...modules].map(p => ({ type: "ESModule", path: resolve(root, p) })),
  modulesRoot: root, compatibilityDate: "2026-05-15", compatibilityFlags: ["nodejs_compat"],
  d1Databases: ["DB"], cf: false,
  outboundService: () => { throw new Error("This test forbids outbound requests"); },
});
const id = n => n.toString(16).padStart(32, "0");
const kind = "f5-member-v1";
const pool = "/Common/pool";
const path = "/Common/n1:80";
const affected = [id(10), id(11)];
// The first two virtual servers share a pool. The third references the same node
// and port through a separate pool. A single pool operation must leave it alone.
function fixture() {
  const services = [pool, pool, "/Common/other"].map((group, i) => ({
    id: id(10 + i), name: "/Common/vs" + i, group, vip: "198.51.100." + (10 + i),
    port: 443, protocol: "TCP", algorithm: "round-robin", persistence: "none", snat: "none",
    f5Policy: false, f5PoolSize: 2,
  }));
  const members = services.flatMap((s, i) => [1, 2].map(n => ({
    id: id(100 + 10 * i + n), serviceId: s.id, name: "n" + n, ip: "203.0.113." + n, port: 80,
    enabled: 1, health: "up", sessions: 0, blocked: "", f5Ephemeral: false,
    f5Path: "/Common/n" + n + ":80", f5Session: n === 1 ? "user-enabled" : "monitor-enabled",
    f5State: "up",
  })));
  return {
    services, members, haRole: "Active", note: "synthetic",
    f5: { hostname: "tenant.example.test", kind: "bigip-tenant", requests: 12,
      incomplete: 0, control: "pool-member-v1" },
    software: { version: "TMOS 17.1.1.4", volume: "HD1.1" },
  };
}
function afterChange(before, enabled) {
  const after = structuredClone(before);
  delete after.f5.control;
  for (const row of after.members) {
    if (row.f5Path !== path || !affected.includes(row.serviceId)) continue;
    row.enabled = Number(enabled);
    row.f5Session = enabled ? "user-enabled" : "user-disabled";
    // A session change does not imply a Health change.
  }
  return after;
}

try {
  const db = await mf.getD1Database("DB");
  for (const file of readdirSync("drizzle").filter(p => p.endsWith(".sql")).sort()) {
    const sql = readFileSync("drizzle/" + file, "utf8");
    for (const stmt of sql.split("--> statement-breakpoint").map(s => s.trim()).filter(Boolean))
      await db.prepare(stmt).run();
  }
  async function call(route, body, status = 200, actor = "qa-owner") {
    const res = await mf.dispatchFetch("https://console.test/api/" + route, {
      method: body ? "POST" : "GET",
      headers: {
        "oai-authenticated-user-id": actor, "oai-authenticated-user-email": actor + "@example.com",
        "Content-Type": "application/json", Origin: "https://console.test",
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    assert.equal(res.status, status, [route, actor, body?.action, body?.kind, res.status].join(" "));
    return res.json();
  }
  await call("state");
  const { id: deviceId } = await call("devices", {
    name: "SyntheticTenant", mgmtIp: "192.0.2.41", vendor: "F5", model: "BIG-IP",
    organization: "QA", zone: "Test",
  });
  const link = (body, status, user) => call("link", { deviceId, ...body }, status, user);
  const { config } = await link({ action: "pair", port: 443 });
  const mac = (prefix, text) => createHmac("sha256", config.secret).update(prefix + "\n" + text).digest("hex");
  const begin = (body, status, user) =>
    link({ action: "begin", nonce: randomBytes(24).toString("hex"), ...body }, status, user);
  function proof(job, result) {
    const payload = JSON.stringify({ jobId: job.jobId, ...result });
    return { action: "finish", jobId: job.jobId, payload, signature: mac("result", payload) };
  }
  const full = short => deviceId + "/" + short;
  const memberId = full(id(101));
  async function current() {
    const state = await call("state");
    assert(!JSON.stringify(state).includes(config.secret));
    return {
      actor: state.actualName,
      device: state.devices.find(d => d.id === deviceId),
      services: state.services.filter(s => s.deviceId === deviceId),
      members: state.members.filter(m => m.id.startsWith(deviceId + "/")),
      selected: state.members.find(m => m.id === memberId),
      audit: job => state.audits.find(a => a.id === job.jobId),
    };
  }
  async function sync(snapshot, writable = true) {
    const job = await begin({ kind: "sync" });
    assert.equal((await link(proof(job, { ok: true, writable, snapshot }))).ok, true);
    return current();
  }
  function change(view, enabled = false) {
    return { kind, member: memberId, enabled, revision: view.selected.revision,
      reason: enabled ? "QA restore pool member" : "QA planned maintenance" };
  }

  const readOnly = await sync(fixture(), false);
  assert.equal(readOnly.device.writable, false);
  await begin(change(readOnly), 409);
  const unapproved = fixture();
  delete unapproved.f5.control;
  const old = await sync(unapproved);
  assert.equal(old.device.writable, false);
  await begin(change(old), 409);
  for (const alter of [
    s => { s.haRole = "Standby"; },
    s => { s.f5.incomplete = 1; },
    s => { s.services[1].f5Policy = true; },
    s => { s.services[1].f5PoolSize = 3; },
    s => { s.members[0].f5Ephemeral = s.members[2].f5Ephemeral = true; },
    s => { s.members[0].blocked = "Forced Offline"; },
    s => { s.members[2].f5Session = "user-disabled"; s.members[2].enabled = 0; },
    s => { s.members[1].f5Path = path; },
    s => {
      for (const i of [1, 3]) Object.assign(s.members[i], { f5State: "down", health: "down" });
    },
  ]) {
    const sample = fixture();
    alter(sample);
    const view = await sync(sample);
    await begin(change(view), 409);
    assert.equal((await current()).device.busy, false);
  }
  console.log("PASS F5 read-only, HA, policy, incomplete mapping, dynamic/blocked members and last healthy peer");

  const initial = await sync(fixture());
  assert.equal(initial.device.writable, true);
  assert.equal(initial.device.f5.hostname, "tenant.example.test");
  assert.equal(initial.device.version, "TMOS 17.1.1.4");
  assert.equal(initial.services.length, 3);
  assert.equal(initial.services.find(s => s.id === full(id(10))).f5PoolSize, 2);
  const valid = change(initial);
  await begin({ ...valid, kind: "change" }, 409);
  await begin({ ...valid, reason: " " }, 400);
  await begin({ ...valid, revision: valid.revision - 1 }, 409);
  await begin({ ...valid, enabled: true }, 409);
  for (const actor of ["qa-f5-limited", "qa-f5-viewer"]) {
    const limited = actor === "qa-f5-limited";
    await call("accounts", {
      name: "QA " + actor, email: actor + "@example.com", role: limited ? "operator" : "viewer", active: true,
      scope: { all: !limited, devices: [], services: limited ? [full(id(10))] : [] },
    });
    const state = await call("state", null, 200, actor);
    if (limited) {
      assert.equal(state.services.length, 1);
      assert.equal(state.devices[0].restricted, true);
      assert.equal(state.devices[0].f5, undefined);
    }
    await begin(valid, 403, actor);
  }
  // Age the synthetic row, without sleeping or touching a non-test database.
  await db.prepare("UPDATE device_links SET checked_at=? WHERE device_id=?")
    .bind(new Date(Date.now() - 360_000).toISOString(), deviceId).run();
  assert.equal((await current()).device.stale, true);
  await begin(valid, 409);
  console.log("PASS F5 legacy endpoint, reason, revision, no-op, restricted operator, viewer and expired collection");

  let snapshot = fixture();
  for (const enabled of [false, true]) {
    snapshot.f5.control = "pool-member-v1";
    const view = await sync(snapshot);
    const command = change(view, enabled);
    const job = await begin(command);
    assert(mac("request", job.payload) === job.signature);
    const signed = JSON.parse(job.payload);
    const expected = {
      kind, deviceId, vendor: "F5", service: id(10), member: id(101), pool, fullPath: path,
      ip: "203.0.113.1", realPort: 80, enabled: Number(enabled), expected: Number(!enabled),
      actor: view.actor, reason: command.reason, revision: command.revision, affected,
    };
    for (const [key, value] of Object.entries(expected)) assert.deepEqual(signed[key], value, key);
    assert.equal((await current()).audit(job).result, "waiting");
    await begin(command, 409);
    snapshot = afterChange(snapshot, enabled);
    const finish = proof(job, { ok: true, writable: false, snapshot });
    await link({ ...finish, payload: finish.payload + " " }, 403);
    assert.equal((await current()).audit(job).result, "waiting");
    assert.equal((await link(finish)).ok, true);
    await link(finish, 409);
    const result = await current();
    assert.equal(result.device.writable, false);
    assert.equal(result.members.length, snapshot.members.length);
    for (const row of snapshot.members) {
      const stored = result.members.find(m => m.id === full(row.id));
      for (const k of ["f5Path", "f5Ephemeral", "f5Session", "f5State", "enabled", "health"])
        assert.equal(stored[k], row[k], k + " " + row.id);
    }
    const audit = result.audit(job);
    assert.equal(audit.result, "success");
    assert.equal(audit.memberId, memberId);
    assert.equal(audit.reason, command.reason);
    assert.equal(audit.before, enabled ? "DIS" : "ENA");
    assert.equal(audit.after, enabled ? "ENA" : "DIS");
    await begin(change(result, !enabled), 409);
  }
  console.log("PASS F5 DIS and ENA, shared VIPs, unrelated pool unchanged, signatures, lock, replay and one-shot audit");

  const mismatch = afterChange(fixture(), false);
  mismatch.members[2] = fixture().members[2];
  const leaked = afterChange(fixture(), false);
  Object.assign(leaked.members[4], { enabled: 0, f5Session: "user-disabled" });
  for (const [response, expected] of [
    [{ ok: true, writable: false, snapshot: mismatch }, "unknown"],
    [{ ok: true, writable: false, snapshot: leaked }, "unknown"],
    [{ ok: true, writable: false, member: mismatch.members[0] }, "unknown"],
    [{ ok: false, sent: true, error: "synthetic readback timeout" }, "unknown"],
    [{ ok: false, sent: false, error: "synthetic refusal before write" }, "failed"],
  ]) {
    const view = await sync(fixture());
    const job = await begin(change(view));
    assert.equal((await link(proof(job, response))).ok, false);
    const result = await current();
    assert.equal(result.audit(job).result, expected);
    assert.equal(result.device.writable, false);
    assert.equal(result.selected.enabled, 1);
    assert.equal(result.device.history.length, view.device.history.length);
    await begin(change(result), 409);
  }
  console.log("PASS F5 partial, cross-pool and missing readback, uncertain/unsent results, last known good state");
} finally {
  await mf.dispose();
}
