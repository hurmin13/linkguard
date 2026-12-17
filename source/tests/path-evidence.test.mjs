import { test } from "node:test";
import assert from "node:assert/strict";
import { pathEvidence, sharedMemberId, vipEvidence } from "../lib/path-evidence.ts";

test("VIP evidence counts addresses once and does not equate absent interfaces with an unmatched subnet",()=>{
 const row=(vip,kind)=>({service:{vip},vip:{kind}});
 const res=vipEvidence({services:[row("192.0.2.2","matched"),row("192.0.2.2","matched"),row("198.51.100.4","unmatched"),row("203.0.113.2","incomplete")]});
 assert.deepEqual([res.matched,res.unmatched,res.unknown],[1,1,1]);
 assert.equal(res.rows[0].count,2);
 assert.equal(vipEvidence(null),null);
});

test("changing a group retains the selected Real address across service-specific IDs",()=>{
  const selected={ip:"192.0.2.143",name:"rsB",id:"former-id"};
  const other={ip:"192.0.2.142",name:"rsA",id:"another"};
  const match={...selected,id:"new-service-id"};
  const row=(...ms)=>({members:ms.map(member=>({member}))});
  assert.equal(sharedMemberId(row(other,match),selected),match.id);
  assert.equal(sharedMemberId(row(other),selected),undefined);
  assert.equal(sharedMemberId(row(match,{...match,id:"duplicate"}),selected),undefined);
  assert.equal(sharedMemberId(row({...match,name:"rsC",id:"extra"},match),selected),match.id);
});

const now = 1_800_000_000_000;
const front = { id: 1, address: "192.0.2.1", mask: "255.255.255.128", vlan: 30, status: 1 };
const back = { id: 2, address: "192.0.2.129", mask: 25, vlan: 40, status: 2 };
const svc = { id: "svc", deviceId: "box", vip: "192.0.2.20", group: "pool" };
const member = { id: "m", serviceId: "svc", ip: "192.0.2.180", enabled: 1, realAdmin: "DIS", health: "down" };
function fixture(rows = [front, back]) {
  return {
    devices: [{ id: "box", vendor: "Alteon", source: "live", status: "healthy",
      checkedAt: new Date(now).toISOString(), alteon: { vrrp: [], network: { interfaces: { rows, total: rows.length } } } }],
    services: [svc], members: [member],
  };
}
const read = state => pathEvidence(state,"box",now);
const vip = (rows, address = svc.vip) => read({ ...fixture(rows), services: [{ ...svc, vip: address }] }).services[0].vip;

test("VIP and Real evidence are independent of group ENA, Real admin and Health", () => {
  const result = read(fixture());
  const path = result.services[0], target = path.members[0];
  assert.equal(result.stale, false);
  assert.equal(path.vip.subnet, "192.0.2.0/25");
  assert.equal(path.vip.status, "up");
  assert.equal(path.vip.vlan, 30);
  assert.equal(target.real.subnet, "192.0.2.128/25");
  assert.equal(target.real.status, "down");
  assert.equal(target.real.vlan, 40);
  assert.equal(target.member.realAdmin, "DIS");
  assert.equal(target.enabledFailed, true);
  assert.equal(result.allDown, 1);
});

test("most specific prefix wins regardless of order, including /0 and /32", () => {
  const broad = { ...front, id: 3, mask: "0.0.0.0" };
  const narrow = { ...front, id: 4, address: svc.vip, mask: "255.255.255.255" };
  assert.equal(vip([broad, front, narrow]).subnet, "192.0.2.20/32");
  assert.equal(vip([narrow, front, broad]).interfaceId, 4);
  assert.equal(vip([broad, front], "203.0.113.1").subnet, "0.0.0.0/0");
  assert.equal(vip([front, back], "192.0.2.127").interfaceId, 1);
  assert.equal(vip([front, back], "192.0.2.128").interfaceId, 2);
  assert.equal(vip([{ ...front, mask: "/24" }]).subnet, "192.0.2.0/24");
  assert.equal(vip([{ ...front, mask: "24" }]).subnet, "192.0.2.0/24");
});

test("ties and duplicated IDs are ambiguous, except ties less specific than the winner", () => {
  const tied = { ...front, id: 4, address: "192.0.2.2", status: 2 };
  for (const rows of [[front,tied],[tied,front],[front,front]]) {
    const found = vip(rows);
    assert.equal(found.kind, "ambiguous");
    assert.equal(found.interfaceId, null);
    assert.equal(found.status, "unknown");
    assert.equal(found.vlan, null);
  }
  assert.equal(vip([front,tied,{ ...front,id: 5,mask: 27 }]).interfaceId, 5);
});

test("missing and truncated interface records cannot prove a match", () => {
  const state = fixture([front]);
  state.devices[0].alteon.network.interfaces.total = 2;
  assert.equal(read(state).services[0].vip.kind, "incomplete");
  state.devices[0].alteon.network.interfaces.total = 1;
  state.devices[0].alteon.interfaces = { total: 3, down: 0 };
  assert.equal(read(state).services[0].vip.kind, "incomplete");
  delete state.devices[0].alteon.network.interfaces;
  assert.equal(read(state).services[0].vip.kind, "missing");
  assert.equal(vip([]).kind, "missing");
  assert.equal(vip([front,{}]).kind, "incomplete");
  const partial = vip([{...front, vlan: undefined, status: 99}]);
  assert.equal(partial.kind, "matched");
  assert.equal(partial.vlan, null);
  assert.equal(partial.status, "unknown");
});

test("invalid masks and unsupported addresses do not invent local reachability", () => {
  for (const mask of ["255.0.255.0","255.255.254.128",33,-1,0.5,null,undefined,"", " 25","/33"])
    assert.equal(vip([front,{...back,mask}]).kind, "incomplete");
  for (const ip of ["", "bad", "192.0.02.1", "192.0.2.256", "192.0.2.1/32", "2001:db8::1"])
    assert.equal(vip([front],ip).kind, "unsupported");
  assert.equal(vip([front],"198.51.100.24").kind, "unmatched");
  assert.equal(vip([front,{ id:3, address:"2001:db8::2", mask:64 }]).interfaceId, 1);
});

test("hidden, simulated, unrelated and ambiguously scoped inputs are excluded", () => {
  for (const patch of [{restricted:true}, {source:"demo"}, {vendor:"other"}, {alteon:undefined}, {alteon:{}}]) {
    const state = fixture();
    Object.assign(state.devices[0],patch);
    assert.equal(read(state), null);
  }
  const state = fixture();
  state.services.push({...svc,id:"other",deviceId:"elsewhere"});
  state.members.push({...member,id:"second",serviceId:"other"});
  assert.equal(read(state).enabledFailed, 1);
  assert.equal(read(state).services.length, 1);
  state.services.push({...svc,deviceId:"elsewhere"});
  assert.equal(read(state), null);
  assert.equal(pathEvidence(fixture(),"absent",now), null);
});

test("empty groups, unknown checks, disabled members and shared IPs retain distinct counts", () => {
  const state = fixture();
  state.services.push({...svc,id:"empty"},{...svc,id:"more"});
  state.members.push({...member,id:"disabled",enabled:0},
    {...member,id:"unknown",serviceId:"more",health:"unknown"});
  const result = read(state);
  assert.equal(result.enabledFailed,1);
  assert.equal(result.uniqueRealIps,1);
  assert.equal(result.allDown,1);
  assert.equal(result.services[1].members.length,0);
  assert.equal(result.services[1].allDown,false);
  assert.equal(result.services[2].allDown,false);
});

test("failed, missing, future and old timestamps mark historical evidence", () => {
  for (const patch of [{error:"offline"}, {stale:true}, {status:"offline"}, {checkedAt:""},
    {checkedAt:new Date(now+1).toISOString()}, {checkedAt:new Date(now-300001).toISOString()}]) {
    const state = fixture();
    Object.assign(state.devices[0],patch);
    assert.equal(read(state).stale,true);
  }
});
