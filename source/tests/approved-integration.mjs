// In-memory D1, generated fixtures and HMACs only. No connector, device or production data.
import assert from "node:assert/strict";
import { createHmac, randomBytes } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { Miniflare } from "miniflare";

const root = resolve("dist/server");
const workers = readdirSync(root, { recursive: true }).filter(p => p.endsWith(".js") && p !== "index.js");
const mf = new Miniflare({
  modules: ["index.js", ...workers].map(p => ({ type: "ESModule", path: resolve(root, p) })),
  modulesRoot: root, compatibilityDate: "2026-05-15", compatibilityFlags: ["nodejs_compat"],
  d1Databases: ["DB"], cf: false,
  outboundService: () => { throw new Error("No outbound requests in this test"); },
});
const id = n => n.toString(16).padStart(32, "0");
const kind = "alteon-change-v1";
const auth = name => ({
  "oai-authenticated-user-id": name,
  "oai-authenticated-user-email": name + "@example.com",
});
// Two projections of one group, plus a third VIP sharing the same real in a different group.
function fixture() {
  const services = ["front", "front", "api"].map((group, i) => ({
    id: id(10 + i), name: "service-" + i, group, protocol: "TCP", vip: "198.51.100." + (10 + i),
    port: 443 + i, algorithm: "roundrobin", persistence: "none", snat: "none",
  }));
  const members = services.flatMap((s, i) => [1, 2].map(n => ({
    id: id(100 + 10 * i + n), serviceId: s.id, name: "rs-" + n, ip: "203.0.113." + n,
    port: 8443 + i, enabled: 1, health: "up", blocked: "", sessions: 0,
    operReal: "ENA", realAdmin: "ENA", groupRuntime: "running",
  })));
  return {
    services, members, haRole: "Active", note: "synthetic",
    alteon: { hostname: "mock-adc", control: "approved-v1", switchState: "Active",
      vrrpState: "Active", vrrp: [{ index: "1", state: "master" }] },
  };
}

try {
  const db = await mf.getD1Database("DB");
  for (const file of readdirSync("drizzle").filter(p => p.endsWith(".sql")).sort()) {
    const sql = readFileSync("drizzle/" + file, "utf8");
    for (const stmt of sql.split("--> statement-breakpoint").map(s => s.trim()).filter(Boolean))
      await db.prepare(stmt).run();
  }
  async function call(path, body, status = 200, user = "qa-owner") {
    const response = await mf.dispatchFetch("https://console.test/api/" + path, {
      method: body ? "POST" : "GET",
      headers: { ...auth(user), "Content-Type": "application/json", Origin: "https://console.test" },
      body: body ? JSON.stringify(body) : undefined,
    });
    assert.equal(response.status, status, [path, body?.action, body?.kind, body?.scope, response.status].join(" "));
    return response.json();
  }
  await call("state");
  const { id: deviceId } = await call("devices", {
    name: "SyntheticADC", mgmtIp: "192.0.2.23", vendor: "Alteon", model: "Mock", organization: "QA", zone: "Test",
  });
  const link = (body, status, user) => call("link", { deviceId, ...body }, status, user);
  const { config } = await link({ action: "pair", port: 443 });
  const mac = (prefix, text) => createHmac("sha256", config.secret).update(prefix + "\n" + text).digest("hex");
  const begin = (body, status, user) =>
    link({ action: "begin", nonce: randomBytes(24).toString("hex"), ...body }, status, user);
  function proof(job, body) {
    const payload = JSON.stringify({ jobId: job.jobId, ...body });
    return { action: "finish", jobId: job.jobId, payload, signature: mac("result", payload) };
  }
  const full = short => deviceId + "/" + short;
  const memberId = full(id(101));
  async function current() {
    const state = await call("state");
    assert(!JSON.stringify(state).includes(config.secret));
    return {
      device: state.devices.find(d => d.id === deviceId),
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
  function request(view, scope = "group", enabled = false) {
    return { kind, member: memberId, scope, enabled, revision: view.selected.revision,
      reason: "synthetic " + scope + (enabled ? " enable" : " disable") };
  }
  for (const [mode, writable] of [["readonly", false], ["legacy", true]]) {
    const sample = fixture();
    if (mode === "legacy") delete sample.alteon.control;
    const view = await sync(sample, writable);
    assert.equal(view.device.writable, false);
    await begin(request(view), 409);
    await begin(request(view, "real"), 409);
  }
  for (const alter of [
    s => { s.alteon.vrrp[0].state = "backup"; },
    s => { s.members[3].health = "down"; }, // second service lacks an alternative
    s => { s.members[0].operReal = "미확인"; },
    s => { s.members[0].enabled = -1; },
  ]) {
    const sample = fixture();
    alter(sample);
    const view = await sync(sample);
    await begin(request(view), 409);
    await begin(request(view, "real"), 409);
  }
  console.log("PASS read-only, legacy snapshot, HA, shared last healthy member, unknown state");

  const initial = await sync(fixture());
  assert.equal(initial.device.writable, true);
  const valid = request(initial);
  await begin({ ...valid, kind: "change" }, 409);
  await begin({ ...valid, scope: "other" }, 400);
  await begin({ ...valid, reason: "  " }, 400);
  await begin({ ...valid, revision: valid.revision - 1 }, 409);
  await begin({ ...valid, enabled: true }, 409);
  await call("accounts", {
    name: "QA limited", email: "limited@example.com", role: "operator", active: true,
    scope: { all: false, devices: [], services: [full(id(10))] },
  });
  const limited = await call("state", null, 200, "limited");
  assert.equal(limited.devices[0].restricted, true);
  assert.equal(limited.services.length, 1);
  for (const scope of ["group", "real"]) await begin({ ...valid, scope }, 403, "limited");
  console.log("PASS legacy request, reason, revision, target, restricted operator");

  for (const scope of ["group", "real"]) {
    const sample = fixture();
    for (const enabled of [false, true]) {
      const view = await sync(sample);
      const command = request(view, scope, enabled);
      const job = await begin(command);
      assert(mac("request", job.payload) === job.signature);
      const signed = JSON.parse(job.payload);
      assert.equal(signed.kind, kind);
      assert.equal(signed.scope, scope);
      assert.equal(signed.member, id(101));
      assert.equal(signed.service, id(10));
      assert.equal(signed.enabled, Number(enabled));
      assert.equal(signed.expected, Number(!enabled));
      assert.equal(signed.revision, command.revision);
      assert.equal(signed.reason, command.reason);
      const affected = (scope === "group" ? [10, 11] : [10, 11, 12]).map(id);
      assert.deepEqual(signed.affected, affected);
      assert.equal((await current()).audit(job).result, "waiting");
      await begin(command, 409);
      for (const row of sample.members) {
        if (row.name !== "rs-1" || !affected.includes(row.serviceId)) continue;
        if (scope === "group") row.enabled = Number(enabled);
        else row.operReal = enabled ? "ENA" : "DIS";
        row.health = enabled ? "up" : "unknown";
        row.groupRuntime = enabled ? "running" : "disabled";
      }
      const after = structuredClone(sample);
      delete after.alteon.control;
      const finish = proof(job, { ok: true, writable: false, snapshot: after });
      await link({ ...finish, payload: finish.payload + " " }, 403);
      assert.equal((await current()).audit(job).result, "waiting");
      assert.equal((await link(finish)).ok, true);
      await link(finish, 409);
      const result = await current();
      assert.equal(result.device.writable, false);
      assert.equal(result.members.length, sample.members.length);
      for (const row of sample.members) {
        const actual = result.members.find(m => m.id === full(row.id));
        for (const key of ["enabled", "operReal", "realAdmin", "groupRuntime", "health"])
          assert.equal(actual[key], row[key], scope + " " + key);
      }
      const audit = result.audit(job);
      assert.equal(audit.result, "success");
      assert.equal(audit.memberId, memberId);
      assert.equal(audit.reason, command.reason);
      assert.equal(audit.before, enabled ? "DIS" : "ENA");
      assert.equal(audit.after, enabled ? "ENA" : "DIS");
      await begin(request(result, scope, !enabled), 409);
    }
    console.log("PASS " + scope + " DIS and ENA, full readback, signatures, lock, replay, audit, one-shot approval");
  }

  const mismatch = fixture();
  mismatch.members[0].enabled = 0; // Shared VIP did not reflect the same change.
  for (const [response, expected] of [
    [{ ok: true, writable: false, snapshot: mismatch }, "unknown"],
    [{ ok: true, writable: false, member: mismatch.members[0] }, "unknown"],
    [{ ok: false, sent: true, error: "synthetic readback timeout" }, "unknown"],
    [{ ok: false, sent: false, error: "synthetic refusal before write" }, "failed"],
  ]) {
    const view = await sync(fixture());
    const job = await begin(request(view));
    assert.equal((await link(proof(job, response))).ok, false);
    const result = await current();
    assert.equal(result.audit(job).result, expected);
    assert.equal(result.device.writable, false);
    assert.equal(result.selected.enabled, 1);
    assert.equal(result.device.history.length, view.device.history.length);
    await begin(request(result), 409);
  }
  console.log("PASS bad or missing full readback, uncertain and unsent failures, last good snapshot retained");
} finally {
  await mf.dispose();
}
