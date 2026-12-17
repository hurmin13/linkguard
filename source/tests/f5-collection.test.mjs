import { test } from "node:test";
import assert from "node:assert/strict";
import { collectSelectedF5, f5Block } from "../lib/f5-collection.ts";
import { scopedLive } from "../lib/alteon.ts";
import { blockChange } from "../lib/guards.ts";

test("Tenant scope requires a signed live projection and stays read only",()=>{
  const one=device("one",{source:"live",f5:{kind:"bigip-tenant"},writable:true,status:"healthy"});
  const two=device("two",{source:"live",f5:{kind:"bigip-tenant"}});
  const devices=[one,two,device("older"),{...two,id:"private",restricted:true},
    {...one,id:"example",source:"demo"},{...two,id:"other",vendor:"Alteon"}];
  assert.deepEqual(scopedLive(devices,"f5"),[one,two]);
  assert.deepEqual(scopedLive(devices,"f5/one"),[one]);
  assert.deepEqual(scopedLive(devices,"f5/older"),[]);
  assert.match(blockChange(one,{enabled:1},[]),/조회 전용/);
});

function device(id, extra = {}) {
  return {
    id, name: id, vendor: "F5", model: "BIG-IP TMOS", mgmtIp: id + ".invalid",
    version: "미확인", source: "inventory", paired: true, port: 443,
    ...extra,
  };
}

function ready(d, extra = {}) {
  return { lab: "F5-RO", build: "2.5.0", mode: "web", phase: "web",
    host: d.mgmtIp, port: 443, ...extra };
}

const four = [
  device("first", {model: "rSeries BIG-IP tenant"}),
  device("second", {model: "i2600"}),
  device("third", {model: "rSeries 테넌트"}),
  device("fourth", {source: "live", version: "TMOS"}),
];
const inventory = [
  device("existing"), device("other", {vendor: "Alteon"}),
  device("platform", {model: "F5OS"}), ...four,
];

function record() {
  const probes = [], syncs = [];
  return {
    probes, syncs,
    inspect: async d => { probes.push(d.id); return ready(d); },
    sync: async d => { syncs.push(d.id); return "OK"; },
  };
}

test("empty selection does not inspect or sync any inventory item", async () => {
  const calls = record();
  assert.deepEqual(await collectSelectedF5(inventory, [], calls.inspect, calls.sync, false), []);
  assert.deepEqual(calls.probes, []);
  assert.deepEqual(calls.syncs, []);
});

test("four explicit targets, including an appliance, never widen to existing devices", async () => {
  const calls = record();
  const ids = four.map(d => d.id);
  const rows = await collectSelectedF5(inventory, [...ids, ids[0]], calls.inspect, calls.sync, false);
  assert.deepEqual(rows.map(r => r.id), ids);
  assert.ok(rows.every(r => r.ok));
  assert.deepEqual(calls.probes, ids);
  assert.deepEqual(calls.syncs, ids);
});

test("connection inspection queries selected local sessions only", async () => {
  const calls = record();
  const rows = await collectSelectedF5(inventory, ["first", "third"], calls.inspect, calls.sync, true);
  assert.ok(rows.every(r => r.ok));
  assert.deepEqual(calls.probes, ["first", "third"]);
  assert.deepEqual(calls.syncs, []);
});

test("oversized batches fail before any helper request", async () => {
  const calls = record();
  await assert.rejects(collectSelectedF5(inventory, ["existing", ...four.map(d => d.id)],
    calls.inspect, calls.sync, false), /4대/);
  assert.deepEqual(calls.probes, []);
});

test("F5OS, ambiguous roles, unpaired, busy, restricted and demo devices are never inspected", async () => {
  const calls = record();
  for (const change of [
    {name: "F5-OS management"}, {model: "F5OS BIG-IP"}, {version: "F5 OS"},
    {software: {version: "F5OS"}}, {mgmtIp: "f5os.invalid"}, {model: "rSeries"},
    {name: "플랫폼 관리"}, {vendor: "Alteon"}, {vendor: "A10"}, {source: "demo"},
    {paired: false}, {busy: true}, {port: 8443}, {restricted: true}, {mgmtIp: ""},
  ]) {
    const d = device("selected", change);
    assert.ok(f5Block(d), JSON.stringify(change));
    const [r] = await collectSelectedF5([d], [d.id], calls.inspect, calls.sync, false);
    assert.equal(r.ok, false);
  }
  assert.deepEqual(calls.probes, []);
  assert.deepEqual(calls.syncs, []);
});

test("unknown IDs, duplicated IDs and conflicting registrations never reach the helper", async () => {
  const calls = record(), d = four[0];
  for (const list of [[], [d, d], [d, device("unrelated", {mgmtIp: d.mgmtIp})]]) {
    const [r] = await collectSelectedF5(list, [d.id], calls.inspect, calls.sync, false);
    assert.equal(r.ok, false);
  }
  assert.deepEqual(calls.probes, []);
  assert.deepEqual(calls.syncs, []);
});

test("exact helper build, host, port, web mode and web phase are required", async () => {
  const calls = record();
  for (const change of [
    {lab: "2.3-RO"}, {build: "2.4.0"}, {host: undefined}, {host: "other.invalid"},
    {port: "443"}, {port: 8443}, {mode: "pc"}, {mode: undefined}, {phase: undefined},
    {writable: true}, {ok: false},
    ...["busy", "idle", "expired", "auth", "failed", "closed", "unknown"].map(phase => ({phase})),
  ]) {
    const [r] = await collectSelectedF5(inventory, ["first"],
      async d => ready(d, change), calls.sync, false);
    assert.equal(r.ok, false, JSON.stringify(change));
  }
  assert.deepEqual(calls.syncs, []);
});

test("no retry, independent results, no raw exception or vendor message in output", async () => {
  const probes = [], syncs = [];
  const ids = four.map(d => d.id);
  const rows = await collectSelectedF5(inventory, ids, async d => {
    probes.push(d.id);
    if (d.id === "first") throw new Error("raw helper body");
    return ready(d, d.id === "second" ? {phase: "auth"} : {});
  }, async d => {
    syncs.push(d.id);
    if (d.id === "third") throw new Error("HTTP 401 raw vendor body");
    return "raw successful response";
  }, false);
  assert.deepEqual(probes, ids);
  assert.deepEqual(syncs, ["third", "fourth"]);
  assert.deepEqual(rows.map(r => r.ok), [false, false, false, true]);
  assert.match(rows[2].message, /HTTP 401/);
  assert.doesNotMatch(JSON.stringify(rows), /raw/);
});
