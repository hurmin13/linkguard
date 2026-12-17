import { initialPlan, altDefaults, captureCommand } from "../lib/capture.ts";
import { example } from "../lib/packet-demo.ts";
import { parsePackets } from "../lib/packets.ts";
import { configHash, configRows } from "../lib/operations.ts";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { once } from "node:events";
import { Miniflare } from "miniflare";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import assert from "node:assert/strict";
const root = resolve("dist/server");
const files = readdirSync(root, { recursive: true }).filter(
  (p) => p.endsWith(".js") && p !== "index.js",
);
const mf = new Miniflare({
  modules: [
    { type: "ESModule", path: resolve(root, "index.js") },
    ...files.map((p) => ({ type: "ESModule", path: resolve(root, p) })),
  ],
  modulesRoot: root,
  compatibilityDate: "2026-05-15",
  compatibilityFlags: ["nodejs_compat"],
  d1Databases: ["DB"],
  cf: false,
});
try {
  const db = await mf.getD1Database("DB");
  for (const migration of readdirSync("drizzle")
    .filter((f) => f.endsWith(".sql"))
    .sort())
    for (const statement of readFileSync("drizzle/" + migration, "utf8")
      .split("--> statement-breakpoint")
      .map((s) => s.trim())
      .filter(Boolean))
      await db.prepare(statement).run();
  const auth = {
    "oai-authenticated-user-id": "qa-owner",
    "oai-authenticated-user-email": "qa-owner@example.com",
  };
  const call = async (path, body, extra = {}) => {
    const r = await mf.dispatchFetch("https://console.test" + path, {
      method: body ? "POST" : "GET",
      headers: {
        ...auth,
        ...(body
          ? {
              "Content-Type": "application/json",
              Origin: "https://console.test",
            }
          : {}),
        ...extra,
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    return { status: r.status, body: await r.json() };
  };
  let r = await mf.dispatchFetch("https://console.test/api/state");
  assert.equal(r.status, 401);
  console.log("PASS anonymous API denied");
  let s = await call("/api/state");
  assert.equal(s.status, 200, JSON.stringify(s.body));
  assert.equal(s.body.devices.length, 8);
  assert.equal(s.body.members.length, 24);
  console.log("PASS D1 initialization and state read");
  let view = await call("/api/state", null, {
    "x-demo-account": "demo-service",
  });
  assert.equal(view.body.services.length, 1);
  assert.equal(view.body.members.length, 3);
  assert.equal(view.body.devices[0].cpu, null);
  assert.equal(view.body.accounts.length, 0);
  console.log("PASS service-scoped API redaction");
  const m = s.body.members[0];
  let action = {
    id: m.id,
    enabled: false,
    revision: m.revision,
    reason: "Integration verification",
  };
  assert.equal(
    (await call("/api/members", action, { "x-demo-account": "demo-viewer" }))
      .status,
    403,
  );
  assert.equal(
    (
      await call(
        "/api/members",
        { ...action, id: "m7-1" },
        { "x-demo-account": "demo-service" },
      )
    ).status,
    403,
  );
  console.log("PASS viewer and out-of-scope API writes rejected");
  let changed = await call("/api/members", action);
  assert.equal(changed.status, 200, JSON.stringify(changed.body));
  assert.equal(changed.body.member.enabled, 0);
  assert.equal((await call("/api/members", action)).status, 409);
  let after = await call("/api/state");
  assert.equal(after.body.audits.length, 1);
  assert.equal(after.body.members[0].enabled, 0);
  console.log(
    "PASS member change, persistence, audit and stale-write protection",
  );
  assert.equal(
    (
      await call(
        "/api/members",
        { ...action, enabled: true, revision: 2 },
        { Origin: "https://attacker.test" },
      )
    ).status,
    403,
  );
  console.log("PASS cross-origin write denied");
  const account = {
    name: "QA operator",
    email: "qa-member@example.com",
    role: "operator",
    scope: { all: false, devices: [], services: ["s1"] },
    active: true,
  };
  let added = await call("/api/accounts", account);
  assert.equal(added.status, 200, JSON.stringify(added.body));
  let member = await call("/api/state", null, {
    "oai-authenticated-user-id": "qa-member",
    "oai-authenticated-user-email": "qa-member@example.com",
  });
  assert.equal(member.status, 200, JSON.stringify(member.body));
  assert.equal(member.body.services.length, 1);
  assert.equal(
    (
      await call("/api/state", null, {
        "oai-authenticated-user-id": "qa-member",
        "oai-authenticated-user-email": "qa-member@example.com",
        "x-demo-account": "demo-viewer",
      })
    ).status,
    403,
  );
  console.log("PASS pending account binding and impersonation prevention");
  const all = await call("/api/state");
  const acc = all.body.accounts.find((a) => a.email === account.email);
  assert.ok(acc.linked);
  assert.equal(
    (await call("/api/accounts", { ...account, id: acc.id, active: false }))
      .status,
    200,
  );
  assert.equal(
    (
      await call("/api/state", null, {
        "oai-authenticated-user-id": "qa-member",
        "oai-authenticated-user-email": "qa-member@example.com",
      })
    ).status,
    403,
  );
  console.log("PASS disabled accounts rejected");
  const scopedHeader = { "x-demo-account": "demo-service" };
  const checks = await call("/api/monitoring?source=demo", null, scopedHeader);
  assert.equal(checks.body.services.length, 1);
  assert.equal(checks.body.services[0].serviceId, "s1");
  assert.equal(
    (await call("/api/monitoring?source=live", null, scopedHeader)).body
      .services.length,
    0,
  );
  assert.equal(
    (await call("/api/baseline?device=d1", null, scopedHeader)).status,
    403,
  );
  const refInput = {
    device: "d1",
    previous: null,
    hash: await configHash(configRows(after.body, "d1")),
  };
  assert.equal(
    (await call("/api/baseline", refInput, { "x-demo-account": "demo-viewer" }))
      .status,
    403,
  );
  assert.equal(
    (await call("/api/baseline", { ...refInput, hash: "outdated" })).status,
    409,
  );
  const saved = await call("/api/baseline", refInput);
  assert.equal(saved.status, 200, JSON.stringify(saved.body));
  assert.equal((await call("/api/baseline", refInput)).status, 409);
  const stored = (await call("/api/baseline?device=d1")).body.baseline;
  assert.deepEqual(stored.rows, configRows(after.body, "d1"));
  assert.equal(
    (await call("/api/baseline", { ...refInput, previous: stored.id })).status,
    200,
  );
  assert.equal(
    (await call("/api/baseline", { ...refInput, previous: stored.id })).status,
    409,
  );
  const prom = await mf.dispatchFetch(
    "https://console.test/api/monitoring?source=demo&format=prom",
    { headers: { ...auth, ...scopedHeader } },
  );
  const body = await prom.text();
  assert.match(body, /l4_members_up.*service_id="s1"/);
  assert(!body.includes('service_id="s2"'));
  assert.equal(
    (await mf.dispatchFetch("https://console.test/api/monitoring")).status,
    401,
  );
  console.log(
    "PASS role-filtered monitoring, reference snapshots, concurrent replacement and redaction",
  );
  let device = await call("/api/devices", {
    name: "QA-NEW",
    mgmtIp: "10.99.0.1",
    vendor: "기타",
    model: "Custom",
    zone: "Lab",
    organization: "QA",
  });
  assert.equal(device.status, 200, JSON.stringify(device.body));
  const ds = await call("/api/state");
  assert.equal(
    ds.body.devices.find((d) => d.name === "QA-NEW").status,
    "pending",
  );
  console.log("PASS inventory-only device registration");
  const python = spawn("python", ["-u", "tests/https_devices.py"], {
    stdio: ["pipe", "pipe", "inherit"],
  });
  const lines = createInterface({ input: python.stdout })[
    Symbol.asyncIterator
  ]();
  const get = async () => {
    const r = await lines.next();
    if (r.done) throw Error("lab stopped");
    return JSON.parse(r.value);
  };
  const lab = async (msg) => {
    python.stdin.write(JSON.stringify(msg) + "\n");
    return await get();
  };
  try {
    const { bridge, devices } = await get();
    const bridgeCall = async (path, body, origin) => {
      const r = await fetch("http://127.0.0.1:" + bridge + "/" + path, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: origin },
        body: JSON.stringify(body),
      });
      return { status: r.status, body: await r.json() };
    };
    for (const [vendor, [host, port]] of Object.entries(devices)) {
      const add = await call("/api/devices", {
        name: vendor + "-LAB",
        mgmtIp: host,
        vendor,
        model: "Lab",
        organization: "Lab",
        zone: "Lab",
      });
      assert.equal(add.status, 200);
      const deviceId = add.body.id;
      const link = async (data, user = {}) =>
        call("/api/link", { deviceId, ...data }, user);
      assert.equal(
        (
          await link(
            { action: "pair", port },
            { "x-demo-account": "demo-operator" },
          )
        ).status,
        403,
      );
      const pair = await link({ action: "pair", port });
      assert.equal(pair.status, 200, JSON.stringify(pair.body.error));
      const config = pair.body.config;
      await lab(config);
      const local = (path, params = {}) =>
        bridgeCall(path, { deviceId, ...params }, config.origin);
      assert.equal(
        (await bridgeCall("challenge", { deviceId }, "https://untrusted.test"))
          .status,
        403,
      );
      const capApi = (data, user = {}) =>
        call("/api/capture", { deviceId, ...data }, user);
      const capPlan = {
        ...initialPlan,
        seconds: 3600,
        host: "192.0.2.85",
        port: "443",
        mode: "0.0:nnn",
        flag: "syn-rst",
      };
      const capReq = {
        op: "start",
        plan: capPlan,
        confirm: true,
        nonce: "e".repeat(48),
      };
      if (vendor === "F5") {
        assert.equal(
          (await capApi(capReq, { "x-demo-account": "demo-viewer" })).status,
          403,
        );
        assert.equal((await capApi({ ...capReq, confirm: false })).status, 400);
        assert.equal(
          (await capApi({ ...capReq, plan: { ...capPlan, host: "" } })).status,
          400,
        );
        assert.equal(
          (await capApi({ ...capReq, plan: { ...capPlan, seconds: 6000 } }))
            .status,
          400,
        );
        assert.equal((await capApi({ ...capReq, op: "exec" })).status, 400);
        const pcap = Buffer.from(example(capPlan));
        const ask = async (op, id) => {
          const { nonce } = (await local("challenge")).body;
          const result = await capApi({ ...capReq, op, id, nonce });
          assert.equal(result.status, 200, result.body.error);
          return result.body;
        };
        const unready = await ask("start");
        assert.equal((await local("execute", unready)).status, 403);
        await lab({
          ...config,
          packetLab: true,
          pcap: pcap.toString("base64"),
          expected: captureCommand(capPlan),
        });
        assert.deepEqual(
          (await local("challenge")).body.captureSeconds,
          [60, 300, 600, 1800, 3600],
        );
        const beginCap = await ask("start");
        const started = await local("execute", beginCap);
        assert.equal(started.body.capture.phase, "starting");
        assert.equal(started.body.capture.limit, 3600);
        assert.equal((await local("execute", beginCap)).status, 403);
        const uid = started.body.capture.id;
        let captured;
        for (let i = 0; i < 15; i++) {
          captured = (await local("execute", await ask("status"))).body.capture;
          if (captured.phase === "done") break;
          await new Promise((r) => setTimeout(r, 30));
        }
        assert.equal(captured.phase, "done", captured.message);
        assert.equal(captured.size, pcap.length);
        const read = await ask("read", uid);
        assert.equal(
          (await local("execute", { ...read, payload: read.payload + " " }))
            .status,
          403,
        );
        const data = await fetch("http://127.0.0.1:" + bridge + "/execute", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: config.origin,
          },
          body: JSON.stringify({ deviceId, ...read }),
        });
        assert.equal(
          data.headers.get("content-type"),
          "application/octet-stream",
        );
        assert.equal(data.headers.get("cache-control"), "no-store");
        const file = await data.arrayBuffer();
        assert.deepEqual(Buffer.from(file), pcap);
        assert.equal(
          parsePackets(file, captured.name).frames.length,
          captured.count,
        );
        assert.equal((await local("execute", read)).status, 403);
        assert.equal(
          (await local("execute", await ask("clear", uid))).body.capture.phase,
          "idle",
        );
        assert.ok((await local("execute", await ask("read", uid))).body.error);
        const audits = (await call("/api/state")).body.audits.filter((a) =>
          a.action.startsWith("패킷 캡처 "),
        );
        assert.ok(audits.length >= 3);
        assert.ok(audits.some((a) => a.reason.includes("60분")));
        assert.ok(!JSON.stringify(audits).includes(capPlan.host));
        await lab(config);
        console.log(
          "PASS F5 capture authorization, SSH opt-in, signed parameters, local binary retrieval, cleanup and replay rejection",
        );
      } else if (vendor === "Alteon") {
        assert.equal((await capApi(capReq)).status, 400);
        const plan = {
          ...initialPlan,
          mode: "alteon",
          snap: 1518,
          vlan: "100",
          seconds: 300,
          host: "192.0.2.120",
          port: "443",
          alteon: { ...altDefaults, ingress: "vlan", extra: true },
        };
        const pcap = Buffer.from(example(plan));
        const count = parsePackets(example(plan), "original").frames.length;
        assert.equal(
          (
            await capApi(
              { ...capReq, plan },
              { "x-demo-account": "demo-viewer" },
            )
          ).status,
          403,
        );
        assert.equal(
          (await capApi({ ...capReq, plan: { ...plan, vlan: "4091" } })).status,
          400,
        );
        await lab({
          ...config,
          altPacketLab: true,
          pcap: pcap.toString("base64"),
          count,
          expected: captureCommand(plan),
        });
        const ask = async (op, id) => {
          const { nonce, captureVendor } = (await local("challenge")).body;
          assert.equal(captureVendor, "Alteon");
          const signed = await capApi({ op, id, plan, confirm: true, nonce });
          assert.equal(signed.status, 200, signed.body.error);
          return signed.body;
        };
        const run = async (op, id) =>
          (await local("execute", await ask(op, id))).body.capture;
        assert.match((await run("probe")).probe, /0패킷/);
        const request = await ask("start");
        const state = (await local("execute", request)).body.capture;
        assert.equal(state.limit, 300);
        assert.equal((await local("execute", request)).status, 403);
        const current = async (phase) => {
          for (let i = 0; i < 20; i++) {
            const r = await run("status");
            if (r.phase === phase) return r;
            if (r.phase === "failed") throw Error(r.message);
            await new Promise((r) => setTimeout(r, 15));
          }
          throw Error("Alteon phase " + phase);
        };
        await current("running");
        await run("stop", state.id);
        const result = await current("done");
        assert.equal(result.transfer, "scp");
        assert.match(result.name, /^Alteon_.*\.pcap$/);
        assert.equal(result.count, count);
        const read = await ask("read", state.id);
        const file = await fetch("http://127.0.0.1:" + bridge + "/execute", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: config.origin,
          },
          body: JSON.stringify({ deviceId, ...read }),
        });
        assert.equal(
          file.headers.get("content-type"),
          "application/octet-stream",
        );
        assert.deepEqual(Buffer.from(await file.arrayBuffer()), pcap);
        assert.equal((await run("clear", state.id)).phase, "idle");
        await lab(config);
        console.log(
          "PASS Alteon capture owner scope, signed vendor controls, probe, start, stop, original bytes and local-only clear",
        );
      } else assert.equal((await capApi(capReq)).status, 400);
      const ucs = (data, optional = {}) =>
        call("/api/ucs", { deviceId, ...data }, optional);
      if (vendor === "F5") {
        const viewer = { "x-demo-account": "demo-viewer" };
        assert.equal((await call("/api/ucs", null, viewer)).status, 403);
        assert.equal(
          (
            await ucs(
              { action: "request", op: "status", nonce: "b".repeat(48) },
              viewer,
            )
          ).status,
          403,
        );
        assert.equal(
          (
            await ucs({
              action: "request",
              op: "restore",
              nonce: "b".repeat(48),
            })
          ).status,
          400,
        );
        assert.equal(
          (
            await ucs({
              action: "request",
              op: "plan",
              plan: { frequency: "daily", clock: "25:00", weekday: 1 },
              confirm: true,
              nonce: "b".repeat(48),
            })
          ).status,
          400,
        );
        assert.equal(
          (
            await ucs({
              action: "request",
              op: "manual",
              nonce: "b".repeat(48),
            })
          ).status,
          400,
        );
        await lab({ ...config, ucsLab: true });
        const req = async (op, extra = {}) => {
          const { nonce, ucs: enable } = (await local("challenge")).body;
          assert.ok(enable);
          const job = await (
            op === "status"
              ? (data) => call("/api/backups", { deviceId, ...data })
              : ucs
          )({
            action: "request",
            op,
            confirm: true,
            nonce,
            ...extra,
          });
          assert.equal(job.status, 200, JSON.stringify(job.body));
          const { signature, payload } = job.body;
          assert.equal(
            (await local("execute", { signature, payload: payload + " " }))
              .status,
            403,
          );
          const signed = await local("execute", { payload, signature });
          assert.equal(signed.status, 200);
          assert.equal(
            (await local("execute", { payload, signature })).status,
            403,
          );
          assert.equal(
            (
              await ucs({
                action: "report",
                ...signed.body,
                payload: signed.body.payload + " ",
              })
            ).status,
            403,
          );
          const ack = await call("/api/backups", {
            deviceId,
            action: "report",
            ...signed.body,
          });
          assert.equal(ack.status, 200, JSON.stringify(ack.body.error));
          assert.ok(!JSON.stringify(ack.body).includes(config.secret));
          return ack.body.backup;
        };
        const plan = { clock: "02:30", frequency: "weekly", weekday: 2 };
        assert.deepEqual((await req("plan", { plan })).plan, plan);
        assert.deepEqual((await req("status")).plan, plan);
        assert.deepEqual(
          (await call("/api/ucs")).body.reports[deviceId].plan,
          plan,
        );
        const accepted = await req("manual");
        assert.ok(
          accepted.phase === "queued" ||
            accepted.phase === "connect" ||
            accepted.history.length,
        );
        let result;
        for (let j = 0; j < 20; j++) {
          result = await req("status");
          if (result.phase === "idle") break;
          await new Promise((resolve) => setTimeout(resolve, 25));
        }
        assert.equal(result.history[0].status, "failed");
        assert.ok(!result.latest);
        assert.equal(
          (await req("plan", { plan: { ...plan, frequency: "off" } })).nextAt,
          null,
        );
        await lab(config);
        assert.equal((await local("challenge")).body.ucs, false);
        console.log(
          "PASS UCS owner policy, authenticated plan & status, replay defense, offline failure and metadata",
        );
      } else {
        assert.equal(
          (
            await ucs({
              action: "request",
              op: "status",
              nonce: "b".repeat(48),
            })
          ).status,
          400,
        );
      }

      const backup = (data, user = {}) =>
        call("/api/backups", { deviceId, ...data }, user);
      if (vendor === "Alteon") {
        const viewer = { "x-demo-account": "demo-viewer" };
        const request = {
          action: "request",
          op: "manual",
          nonce: "b".repeat(48),
        };
        assert.equal((await call("/api/backups", null, viewer)).status, 403);
        assert.equal(
          (await backup({ ...request, confirm: true }, viewer)).status,
          403,
        );
        assert.equal((await backup(request)).status, 400);
        assert.equal(
          (await backup({ ...request, op: "apply", confirm: true })).status,
          400,
        );
        assert.ok(!(await local("challenge")).body.backupKind);
        await lab({ ...config, dumpLab: true });
        const perform = async (op, plan) => {
          const {
            nonce,
            backupKind,
            ucs: enabled,
          } = (await local("challenge")).body;
          assert.equal(backupKind, "alteon-dump");
          assert.equal(enabled, false);
          const job = await backup({
            action: "request",
            op,
            nonce,
            confirm: true,
            plan,
          });
          assert.equal(job.status, 200, job.body.error);
          const { signature, payload } = job.body;
          assert.equal(JSON.parse(payload).kind, "alteon-dump");
          const proof = await local("execute", { payload, signature });
          assert.equal(proof.status, 200);
          assert.equal(
            (await local("execute", { payload, signature })).status,
            403,
          );
          assert.equal(
            (
              await backup({
                action: "report",
                ...proof.body,
                payload: proof.body.payload + " ",
              })
            ).status,
            403,
          );
          assert.equal(
            (await ucs({ action: "report", ...proof.body })).status,
            400,
          );
          const ack = await backup({ action: "report", ...proof.body });
          assert.equal(ack.status, 200, ack.body.error);
          assert.ok(!proof.body.payload.includes("192.0.2.88"));
          assert.ok(!proof.body.payload.includes(config.secret));
          return ack.body.backup;
        };
        const plan = { frequency: "daily", clock: "03:25", weekday: 1 };
        assert.deepEqual((await perform("plan", plan)).plan, plan);
        for (const op of ["manual", "verify"]) {
          let report = await perform(op);
          for (let i = 0; i < 20 && report.phase !== "idle"; i++) {
            await new Promise((resolve) => setTimeout(resolve, 25));
            report = await perform("status");
          }
          assert.equal(report.history[0].trigger, op);
          assert.equal(report.history[0].status, "success");
          assert.match(report.latest.name, /\.cfg$/);
          assert.ok(!report.latest.remote);
          assert.match(report.folder, /^ALT_/);
        }
        assert.equal(
          (await call("/api/backups")).body.reports[deviceId].history.length,
          2,
        );
        assert.equal(
          (await call("/api/ucs")).body.reports[deviceId],
          undefined,
        );
        await perform("plan", { ...plan, frequency: "off" });
        await lab(config);
        console.log(
          "PASS integrated Alteon CFG, owner-only, signed plan, manual and verification, legacy isolation",
        );
      } else if (vendor !== "F5") {
        assert.equal(
          (
            await backup({
              action: "request",
              op: "status",
              nonce: "b".repeat(48),
            })
          ).status,
          400,
        );
      }
      const begin = async (params, user = {}) =>
        link(
          {
            action: "begin",
            ...params,
            nonce: (await local("challenge")).body.nonce,
          },
          user,
        );
      const run = async (params, user = {}) => {
        const j = await begin(params, user);
        assert.equal(j.status, 200, JSON.stringify(j.body.error));
        const { jobId, signature, payload } = j.body;
        assert.equal(
          (await local("execute", { signature, payload: payload + " " }))
            .status,
          403,
        );
        const executed = await local("execute", { signature, payload });
        assert.equal(executed.status, 200, JSON.stringify(executed.body.error));
        assert.equal(
          (await local("execute", { signature, payload })).status,
          403,
        );
        const finish = { action: "finish", jobId, ...executed.body };
        assert.equal(
          (await link({ ...finish, payload: finish.payload + " " }, user))
            .status,
          403,
        );
        const result = await link(finish, user);
        assert.equal(result.status, 200, JSON.stringify(result.body));
        assert.equal((await link(finish, user)).status, 409);
        return result.body;
      };
      const sync = await run({ kind: "sync" });
      assert.equal(sync.ok, true, sync.error);
      const state = async () => {
        const s = (await call("/api/state")).body;
        assert.equal(JSON.stringify(s).includes(config.secret), false);
        assert.equal(JSON.stringify(s).includes("lab-only"), false);
        return {
          svc: s.services.find((v) => v.deviceId === deviceId),
          members: s.members.filter((m) => m.id.startsWith(deviceId + "/")),
          device: s.devices.find((d) => d.id === deviceId),
          audits: s.audits,
        };
      };
      const current = await state();
      assert.equal(current.members.length, 2);
      assert.equal(current.svc.port, 443);
      const measured = { F5: 321, NetScaler: 123, A10: 86 }[vendor];
      assert.equal(current.svc.current, measured);
      assert.equal(current.device.cpu, vendor === "F5" ? 35 : null);
      assert.equal(current.svc.rx, undefined);
      assert.equal(current.device.history[0].sessions, measured ?? null);
      if (vendor === "F5")
        assert.equal(current.svc.algorithm, "least-connections-member");
      assert.ok(current.device.software?.version, vendor + " OS inventory");
      if (vendor === "F5") {
        const os = async (kind, params = {}, user = {}) =>
          link(
            {
              action: "os",
              kind,
              nonce: (await local("challenge")).body.nonce,
              ...params,
            },
            user,
          );
        const relayOs = async (j) => {
          assert.equal(j.status, 200, JSON.stringify(j.body));
          return (await local("execute", j.body)).body;
        };
        assert.equal(
          (await os("catalog", {}, { "x-demo-account": "demo-viewer" })).status,
          403,
        );
        assert.equal((await os("install")).status, 400);
        const cat = await relayOs(await os("catalog"));
        const image = cat.images[0];
        assert.equal(image.size, 2 * 524288 + 417);
        const pre = await relayOs(await os("inspect", { image }));
        assert.equal(pre.version, "TMOS 17.5.1.3");
        const params = { image, confirm: true, reason: "lab image copy" };
        assert.equal(
          (await os("stage", { ...params, confirm: false })).status,
          400,
        );
        assert.equal(
          (
            await os("stage", {
              ...params,
              image: { ...image, name: "../bad.iso" },
            })
          ).status,
          400,
        );
        const signed = await os("stage", params);
        const { jobId } = signed.body;
        assert.equal((await os("stage", params)).status, 409);
        assert.equal(
          (await link({ action: "unlink", rotate: true })).status,
          409,
        );
        assert.equal(
          (
            await local("execute", {
              ...signed.body,
              payload: signed.body.payload + " ",
            })
          ).status,
          403,
        );
        assert.equal((await relayOs(signed)).queued, true);
        assert.equal((await local("execute", signed.body)).status, 403);
        let proof;
        for (let round = 0; round < 150; round++) {
          proof = (await local("os-status", { jobId })).body;
          if (proof.phase === "done") break;
          await new Promise((r) => setTimeout(r, 50));
        }
        assert.equal(proof.sent, image.size);
        assert.equal(proof.phase, "done");
        const finish = {
          action: "os-finish",
          jobId,
          payload: proof.payload,
          signature: proof.signature,
        };
        assert.equal(
          (await link({ ...finish, payload: proof.payload + " " })).status,
          403,
        );
        const result = await link(finish);
        assert.equal(
          result.body.result,
          "success",
          JSON.stringify(result.body),
        );
        assert.ok(
          (await state()).audits.some(
            (r) => r.id === jobId && r.result === "success",
          ),
        );
        assert.equal(
          (await state()).members[0].revision,
          current.members[0].revision,
        );
        const duplicate = await os("stage", params);
        assert.ok((await relayOs(duplicate)).queued);
        let rejected;
        for (let round = 0; round < 100; round++) {
          rejected = (await local("os-status", { jobId: duplicate.body.jobId }))
            .body;
          if (rejected.phase === "done") break;
          await new Promise((r) => setTimeout(r, 50));
        }
        assert.equal(
          (
            await link({
              action: "os-finish",
              jobId: duplicate.body.jobId,
              signature: rejected.signature,
              payload: rejected.payload,
            })
          ).body.result,
          "failed",
        );
        assert.match(JSON.parse(rejected.payload).error, /동일한/);
        assert.equal((await state()).device.status, "healthy");
        console.log(
          "PASS OS signed HTTPS staging, 3 ranges, verification, replay/tampering/duplicate blocked, no LTM state change",
        );
      } else
        assert.equal(
          (await link({ action: "os", kind: "catalog", nonce: "1".repeat(48) }))
            .status,
          400,
        );

      const ref = {
        device: deviceId,
        hash: await configHash(
          configRows((await call("/api/state")).body, deviceId),
        ),
        previous: null,
      };
      assert.equal((await call("/api/baseline", ref)).status, 200);
      assert(
        !JSON.stringify(
          (await call("/api/baseline?device=" + deviceId)).body,
        ).includes(config.secret),
      );
      assert.equal(current.members[0].port, 8443);
      assert.equal(current.members[0].enabled, 1);
      assert.equal(current.members[0].health, "up");
      const change = (row, enabled) => ({
        kind: "change",
        member: row.id,
        revision: row.revision,
        enabled,
        reason: "lab maintenance",
      });
      const memberAuth = {
        "oai-authenticated-user-id": "op-" + vendor,
        "oai-authenticated-user-email": "op-" + vendor + "@example.com",
      };
      assert.equal(
        (
          await call("/api/accounts", {
            name: "limited",
            email: memberAuth["oai-authenticated-user-email"],
            role: "operator",
            active: true,
            scope: { all: false, devices: [], services: [current.svc.id] },
          })
        ).status,
        200,
      );
      assert.equal((await begin({ kind: "sync" }, memberAuth)).status, 403);
      const limited = (await call("/api/state", null, memberAuth)).body;
      assert.equal(limited.services.length, 1);
      assert.equal(
        (await call("/api/baseline?device=" + deviceId, null, memberAuth))
          .status,
        403,
      );
      assert.equal(limited.devices[0].history.length, 0);
      assert.equal(
        (await begin({ ...change(current.members[0], false), reason: "" }))
          .status,
        400,
      );
      if (vendor === "Alteon") {
        assert.equal((await begin(change(current.members[0], false), memberAuth)).status, 409);
        assert.equal((await begin(change(current.members[0], false))).status, 409);
        assert.equal((await lab({vendor,set:{}})).writes,0);
      } else {
      const dis = await run(change(current.members[0], false), memberAuth);
      assert.equal(dis.ok, true, dis.error);
      const after = await state();
      assert.equal(after.members[0].enabled, 0);
      assert.equal(after.members[1].enabled, 1);
      assert.equal((await begin(change(after.members[1], false))).status, 409);
      assert.equal((await begin(change(current.members[0], true))).status, 409);
      const ena = await run(change(after.members[0], true));
      assert.equal(ena.ok, true, ena.error);
      assert.equal((await state()).members[0].enabled, 1);
      assert.equal((await lab({ vendor, set: {} })).writes, 2);
      }
      if (vendor === "F5") {
        await lab({ vendor, set: { shared: true } });
        const shared = await run(change((await state()).members[0], false));
        assert.equal(shared.ok, false);
        assert.match(shared.error, /같은 그룹/);
        assert.equal(
          (await lab({ vendor, set: { shared: false, ha: "STANDBY" } })).writes,
          2,
        );
        await run({ kind: "sync" });
        const standby = await state();
        assert.ok(standby.members[0].blocked);
        assert.equal(
          (await begin(change(standby.members[0], false))).status,
          409,
        );
        await lab({ vendor, set: { ha: "ACTIVE", discard: true } });
        await run({ kind: "sync" });
        const unknown = await run(change((await state()).members[0], false));
        assert.equal(unknown.ok, false);
        assert.equal((await state()).members[0].enabled, 1);
        assert.equal((await state()).audits[0].result, "unknown");
      }
      const preview = (
        await call("/api/state", null, { "x-demo-account": "demo-viewer" })
      ).body;
      assert(!preview.audits.some((a) => a.deviceId === deviceId));
      assert(!preview.devices.find((d) => d.id === deviceId));
      assert(!preview.services.find((s) => s.deviceId === deviceId));
      assert.equal(
        (await link({ action: "unlink", rotate: true })).status,
        200,
      );
      assert.equal((await state()).members.length, 0);
      assert.equal(
        (await call("/api/baseline?device=" + deviceId)).body.baseline,
        null,
      );
      assert.equal((await call("/api/ucs")).body.reports[deviceId], undefined);
      assert.equal(
        (await call("/api/backups")).body.reports[deviceId],
        undefined,
      );
      console.log(
        "PASS " +
          vendor +
          " HTTPS collection, role scope, signed ENA/DIS round trip, audit, replay/last member guard and unpair",
      );
    }
  } finally {
    python.stdin.end();
    python.kill();
  }
} finally {
  await mf.dispose();
}
