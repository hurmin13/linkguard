import { test } from "node:test";
import assert from "node:assert/strict";
import {
  configRows,
  defaults,
  differences,
  incidents,
  mbps,
  prometheus,
  report,
  availability,
} from "../lib/operations.ts";
const svc = {
  deviceId: "d1",
  id: "s1",
  name: "Example",
  vip: "192.0.2.1",
  port: 80,
  group: "pool",
  persistence: "none",
  snat: "auto",
  protocol: "tcp",
  algorithm: "rr",
};
const member = {
  id: "m1",
  serviceId: "s1",
  health: "up",
  enabled: 1,
  name: "member1",
  ip: "192.0.2.11",
  port: 8080,
  sessions: null,
};
const state = {
  devices: [
    { id: "d1", name: "demo", vendor: "F5", status: "healthy", source: "live" },
  ],
  services: [svc],
  members: [member, { ...member, id: "m2", name: "member2", ip: "192.0.2.12" }],
};
test("Alteon operation, group status and Health remain independent", () => {
  const m = {...member,realAdmin:"ENA",operReal:"ENA",groupRuntime:"running"};
  assert.equal(availability(m),"up");
  assert.equal(availability({...m,operReal:"DIS"}),"disabled");
  assert.equal(availability({...m,enabled:0}),"disabled");
  assert.equal(availability({...m,groupRuntime:"failed",health:"down"}),"down");
  assert.equal(availability({...m,operReal:undefined}),"unknown");
  assert.equal(availability({...m,operReal:"미확인"}),"unknown");
  assert.equal(availability({...m,groupRuntime:undefined}),"unknown");
  assert.equal(availability(member),"up");
  const [r]=report({...state,members:[{...m,operReal:"DIS"},{...m,id:"m2",health:"down"}]});
  assert.deepEqual([r.up,r.down,r.disabled,r.unknown],[0,1,1,0]);
});
test("rates use counter delta in bits and reject resets, long gaps and missing values", () => {
  assert.equal(mbps("10000000000008000000", "10000000000000000000", 2000), 4);
  for (const args of [
    ["4", "6", 5000],
    ["3", undefined, 5000],
    ["5", "2", 900001],
    ["2", "1", 0],
  ])
    assert.equal(mbps(...args), undefined);
});
test("F5 monitor changes and expiry coverage use observations only",()=>{
  const device={...state.devices[0],f5:{incomplete:0,network:{certificates:{total:4,rows:[
    {expirationDate:String(Math.floor(Date.now()/1000)-86400)},
    {expirationDate:String(Math.floor(Date.now()/1000)+86400)},{expirationDate:"unavailable"}]}}}};
  const list=incidents({...state,devices:[device]},defaults);
  for (const tag of ["f5-expired","f5-soon","f5-cert-gap"]) assert.ok(list.some(row=>row.id.endsWith(tag)));
  const changed=configRows({...state,services:[{...svc,f5Monitor:"/Common/tcp"}]},"d1");
  assert.equal(changed.find(s=>s.type==="서비스").fields["Pool 모니터"],"/Common/tcp");
  assert.equal(incidents({...state,devices:[{...device,restricted:true}]},defaults)
    .some(row=>row.id.includes("f5-expired")),false);
});
test("configuration excludes health, connection gauges and device credentials", () => {
  const base = configRows(state, "d1");
  const config = configRows(
    {
      ...state,
      members: [{ ...member, health: "down", sessions: 45 }, state.members[1]],
    },
    "d1",
  );
  assert.deepEqual(differences(base, config), []);
  const changed = configRows(
    { ...state, members: [{ ...member, enabled: 0 }] },
    "d1",
  );
  assert.deepEqual(
    differences(base, changed).map((x) => x.kind),
    ["변경", "삭제"],
  );
  assert.equal(differences(base, changed)[0].after, "DIS");
});
test("incident severity, unknown state, stale suppression, HA and thresholds", () => {
  assert.equal(incidents(state, defaults).length, 0);
  const members = [{ ...member, health: "down" }];
  assert.equal(incidents({ ...state, members }, defaults)[0].level, "긴급");
  assert.equal(
    incidents(
      { ...state, members: [{ ...member, health: "unknown" }] },
      defaults,
    )[0].level,
    "주의",
  );
  const d = { ...state.devices[0], status: "stale", stale: true };
  assert.equal(
    incidents({ ...state, members, devices: [d] }, defaults).length,
    1,
  );
  const history = [
    { role: "Standby" },
    { role: "Active", at: new Date().toISOString() },
  ];
  assert.equal(
    incidents(
      { ...state, devices: [{ ...state.devices[0], history }] },
      defaults,
    )[0].title,
    "HA 역할 변경",
  );
  assert.equal(incidents(state, { ...defaults, minimum: 3 }).length, 1);
});
test("monitoring exports no spurious zero connections, no stale metrics or label injection", () => {
  const rows = report(state);
  assert.equal(rows[0].sessions, null);
  assert.equal(rows[0].up, 2);
  assert(!prometheus(rows).includes("l4_current_connections{"));
  const output = prometheus([
    { ...rows[0], device: 'demo"\nrow', sessions: 0 },
  ]);
  assert(!output.includes("\nrow"));
  assert(output.includes("l4_current_connections{"));
  assert(
    !prometheus([{ ...rows[0], status: "offline" }]).includes("l4_members_up{"),
  );
});
