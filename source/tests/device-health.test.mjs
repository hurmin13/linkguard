import { test } from "node:test";
import assert from "node:assert/strict";
import { deviceHealth, hardwareSchema } from "../lib/device-health.ts";

const live = {
  id: "d1", source: "live", vendor: "Alteon", status: "healthy",
  paired: true, checkedAt: new Date().toISOString(), cpu: 0,
};
const demo = { id: "d1", source: "demo", vendor: "F5", status: "healthy", cpu: 24 };
const hardware = {
  memoryPct: 40.5,
  powerSupplies: [{ name: "PSU 1", status: "ok" }, { name: "PSU 2", status: "absent" }],
  temperatures: [
    { name: "Inlet", celsius: 0 },
    { name: "CPU", celsius: 65.5, status: "warning" },
    { name: "Outlet", celsius: 32, status: "ok" },
  ],
};

test("service-only access hides both real and simulated device readings", () => {
  for (const d of [live, demo])
    assert.equal(deviceHealth({ ...d, hardware, restricted: true }), null);
});

test("a real device sharing a demo ID keeps missing sensors empty and a measured CPU of zero", () => {
  const h = deviceHealth(live);
  assert.equal(h.source, "live");
  assert.equal(h.cpu, 0);
  assert.equal(h.memory, null);
  assert.deepEqual(h.supplies, []);
  assert.deepEqual(h.temperatures, []);
  assert.equal(h.peak, null);
});

test("Alteon MP memory takes priority even at zero and peak retains the sensor status", () => {
  const h = deviceHealth({ ...live, hardware, alteon: { memory: 0 } });
  assert.equal(h.memory, 0);
  assert.deepEqual(h.supplies, hardware.powerSupplies);
  assert.deepEqual(h.temperatures, hardware.temperatures);
  assert.deepEqual(h.peak, hardware.temperatures[1]);
  assert.equal(deviceHealth({ ...live, hardware }).memory, 40.5);
});

test("expired and failed collections label retained measurements as previous", () => {
  for (const state of [{ status: "stale", stale: true }, { status: "offline", error: "timeout" }]) {
    const h = deviceHealth({ ...live, hardware, ...state });
    assert.equal(h.source, "previous");
    assert.equal(h.cpu, 0);
    assert.equal(h.memory, 40.5);
    assert.deepEqual(h.peak, hardware.temperatures[1]);
  }
});

test("BIG-IP tenants show their own usage without inheriting chassis sensors", () => {
  const h = deviceHealth({ ...live, vendor: "F5", f5: { kind: "bigip-tenant" }, hardware });
  assert.equal(h.tenant, true);
  assert.equal(h.cpu, 0);
  assert.equal(h.memory, 40.5);
  assert.deepEqual(h.supplies, []);
  assert.deepEqual(h.temperatures, []);
  assert.equal(h.peak, null);
});

test("demo distinguishes redundant power from a single PSU fault", () => {
  const healthy = deviceHealth(demo);
  assert.equal(healthy.source, "demo");
  assert.deepEqual(healthy.supplies.map(p => p.status), ["ok", "ok"]);
  assert.ok(Number.isFinite(healthy.memory));
  assert.ok(Number.isFinite(healthy.peak?.celsius));
  const warning = deviceHealth({ ...demo, id: "d5", vendor: "A10", status: "warning", cpu: 78 });
  assert.deepEqual(warning.supplies.map(p => p.status).sort(), ["fault", "ok"]);
});

test("pending and offline demo devices have no simulated measurements", () => {
  for (const status of ["pending", "offline"]) {
    const h = deviceHealth({ ...demo, status, cpu: null });
    assert.equal(h.source, "missing");
    assert.equal(h.cpu, null);
    assert.equal(h.memory, null);
    assert.deepEqual(h.supplies, []);
    assert.deepEqual(h.temperatures, []);
    assert.equal(h.peak, null);
  }
});

test("hardware schema accepts partial snapshots and bounds percentages, sensor counts and states", () => {
  const supplies = Array.from({ length: 16 }, (_, i) => ({ name: "PSU " + i, status: "unknown" }));
  const temps = Array.from({ length: 64 }, (_, i) => ({ name: "T" + i, celsius: i }));
  const valid = value => hardwareSchema.safeParse(value).success;
  assert.ok(valid(hardware));
  assert.ok(valid({ memoryPct: 0 }));
  assert.ok(valid({ memoryPct: 100, powerSupplies: supplies, temperatures: temps }));
  for (const memoryPct of [-1, 101, NaN, Infinity, "0"]) assert.ok(!valid({ memoryPct }));
  assert.ok(!valid({ powerSupplies: [...supplies, { name: "extra", status: "ok" }] }));
  assert.ok(!valid({ temperatures: [...temps, { name: "extra", celsius: 22 }] }));
  assert.ok(!valid({ powerSupplies: [{ name: "PSU", status: "warning" }] }));
  assert.ok(!valid({ temperatures: [{ name: "CPU", celsius: 36, status: "absent" }] }));
  assert.ok(!valid({ temperatures: [{ name: "CPU", celsius: NaN }] }));
});
