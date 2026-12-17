import { test } from "node:test";
import assert from "node:assert/strict";
import { collectionCoverage } from "../lib/collection-coverage.ts";

const now = Date.parse("2024-01-01T02:00:00Z");
const stamp = (delta=0) => new Date(now + delta).toISOString();
const fixture = (id="a") => ({
  id, vendor:"Alteon", source:"live", status:"healthy", paired:true, checkedAt:stamp(),
  cpu:0, software:{version:"fixture"}, haRole:"미확인",
  alteon:{
    hostname:"test-" + id, model:"fixture", uptime:"0", memory:0, cps:0, sessions:0, throughput:"0.00",
    switchState:"init", vrrpState:"NONE", vrrp:[{index:"1",state:"init"}],
    ports:{total:1,down:1}, interfaces:{total:1,down:1},
    network:{
      ports:{total:1,rows:[{id:1,link:2}]},
      interfaces:{total:1,rows:[{id:1,address:"192.0.2.1",mask:24,vlan:11,status:2}]},
      vlans:{total:1,rows:[{id:11,status:2}]},
      routes:{total:1,rows:[{destination:"0.0.0.0",mask:0,gateway:"192.0.2.2",interface:0}]},
      certificates:{total:1,rows:[{type:3,expires:"Sun Jan  1 00:00:00 2023"}]},
    },
  },
});
const service = { id:"s", deviceId:"a", vip:"192.0.2.10", port:80, protocol:"TCP", group:"pool" };
const member = {
  id:"m", serviceId:"s", ip:"192.0.2.11", port:80, realAdmin:"ENA", enabled:1,
  health:"down", check:"tcp", runtimeCheck:"TCP",
};
const row = (device, services=[service], members=[member]) =>
  collectionCoverage({devices:[device], services, members},now)[0];
const item = (r,k) => r.items.find(i=>i.key===k);

test("measured zero, init, down and expiry dates provide evidence, not operational health",()=>{
  const r=row(fixture());
  assert.equal(r.status,"fresh");
  assert.equal(r.checkedAt,stamp());
  assert.equal(r.complete,10);
  assert.equal(r.total,10);
  assert.ok(r.items.every(i=>i.state==="present"));
  assert.equal(r.device.haRole,"미확인");
});

test("older snapshot and inventory rows distinguish missing fields from zero entries",()=>{
  const legacy=row({...fixture(),alteon:undefined,software:undefined,cpu:null});
  assert.equal(item(legacy,"system").state,"missing");
  assert.equal(item(legacy,"ha").state,"missing");
  assert.equal(item(legacy,"vlans").state,"missing");
  assert.equal(item(legacy,"services").state,"present");
  const pending=row({...fixture(),source:"inventory",status:"pending"});
  assert.equal(pending.status,"pending");
  assert.equal(pending.checkedAt,null);
  assert.equal(pending.complete,0);
  assert.ok(pending.items.every(i=>i.state==="missing"));
});

test("empty, truncated, summary-only, missing and invalid rows are separate",()=>{
  const d=fixture();
  d.alteon.vrrp=[];
  d.alteon.network.routes={total:0,rows:[]};
  d.alteon.network.vlans={total:3,rows:[]};
  d.alteon.network.certificates.rows=[{type:3}];
  delete d.alteon.network.ports;
  delete d.alteon.network.interfaces;
  delete d.alteon.interfaces;
  const r=row(d,[],[]);
  for(const k of ["ha","routes","members","services"]) assert.equal(item(r,k).state,"empty");
  assert.equal(item(r,"vlans").state,"truncated");
  assert.equal(item(r,"ports").state,"partial");
  assert.equal(item(r,"certificates").state,"partial");
  assert.equal(item(r,"interfaces").state,"missing");
  assert.equal(r.complete,6);
});

test("stale, invalid, future, failed and pending timestamps never masquerade as fresh",()=>{
  for(const d of [{stale:true},{checkedAt:stamp(-300001)},{checkedAt:stamp(1)},{checkedAt:"?"},{checkedAt:""}])
    assert.equal(row({...fixture(), ...d}).status,"stale");
  assert.equal(row({...fixture(),checkedAt:stamp(-300000)}).status,"fresh");
  const r=row({...fixture(),error:"HTTP_401"});
  assert.equal(r.status,"error");
  assert.equal(r.complete,10);
  assert.equal(row({...fixture(),source:"inventory",error:"TIMEOUT"}).status,"error");
});

test("unrelated, simulated, ambiguous and service-only devices cannot leak data",()=>{
  const devices=[fixture(),fixture("b"),{...fixture("c"),restricted:true},
    {...fixture("d"),source:"demo"},{...fixture("e"),vendor:"F5"},fixture("z"),fixture("z")];
  const account={active:1,demo:0,role:"viewer",scope:{all:false,devices:["a","c"],services:["shared"]}};
  const state={devices,services:[service,{...service,id:"shared",deviceId:"b"}],members:[member],account};
  assert.deepEqual(collectionCoverage(state,now).map(r=>r.device.id),["a"]);
  assert.deepEqual(collectionCoverage({...state,preview:true},now),[]);
  assert.deepEqual(collectionCoverage({...state,account:{...account,active:0}},now),[]);
  assert.deepEqual(collectionCoverage({...state,account:{...account,role:"owner"}},now).map(r=>r.device.id),["a","b"]);
  const conflict=collectionCoverage({...state,services:[service,{...service,deviceId:"c"}]},now)[0];
  assert.equal(item(conflict,"members").state,"partial");
  assert.equal(item(conflict,"services").state,"partial");
});

test("unknown member state, inconsistent port facts and duplicate VRRP identifiers require review",()=>{
  const d=fixture();
  d.alteon.vrrp.push({index:"1",state:"init"});
  d.alteon.ports.total=4;
  const r=row(d,[service],[{...member,enabled:-1,health:"unknown"}]);
  for(const k of ["ha","ports","members"]) assert.equal(item(r,k).state,"partial");
});

test("different device counts do not imply a data gap or a HA pair",()=>{
  const state={devices:[fixture(),fixture("b")],services:[service,{...service,id:"s2"}],
    members:[member,{...member,id:"m2",serviceId:"s2"}]};
  const saved=JSON.stringify(state);
  const [first,second]=collectionCoverage(state,now);
  assert.equal(item(first,"members").detail,"Real IP 1개 · 멤버 2건");
  assert.equal(item(second,"members").state,"empty");
  assert.equal(first.complete,second.complete);
  assert.equal(JSON.stringify(state),saved);
});
