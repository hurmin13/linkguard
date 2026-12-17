import { test } from "node:test";
import assert from "node:assert/strict";
import { compareNetwork } from "../lib/network-compare.ts";

const now=Date.parse("2026-01-01T01:02:03Z");
const make=(id,network={},options={})=>({
  id, vendor:"Alteon",source:"live",status:"healthy",checkedAt:new Date(now).toISOString(),
  alteon:{network,vrrp:[]},...options,
});
const table=(...rows)=>({rows,total:rows.length});
const read=(id,l,r)=>compareNetwork(make("a",{[id]:l}),make("b",{[id]:r}),now).tables.find(t=>t.id===id);
const ip={id:1,address:"192.0.2.1",mask:25,vlan:42,status:1};
const route={destination:"192.0.2.0",mask:24,gateway:"192.0.2.1",interface:1,metric:0,type:4};
const cert={type:3,expires:"Fri Jan 01 12:00:00 2027"};

test("Network comparison requires two distinct eligible live devices",()=>{
  for (const opt of [{id:"b"},{restricted:true},{source:"demo"},{vendor:"Other"},{id:""}]) {
    assert.equal(compareNetwork(make("a",{},opt),make("b"),now),null);
    assert.equal(compareNetwork(make("b"),make("a",{},opt),now),null);
  }
});
test("Missing, empty, filtered and partial tables have distinct outcomes",()=>{
  assert.equal(read("routes",undefined,table()).left.state,"missing");
  assert.equal(read("routes",table(),table()).verdict,"empty");
  const cut=read("routes",{total:2,rows:[route]},table());
  assert.equal(cut.left.state,"truncated");
  assert.equal(cut.verdict,"unknown");
  assert.deepEqual(cut.leftOnly,[]);
  assert.equal(read("interfaces",table({id:1}),table(ip)).left.state,"partial");
  assert.equal(read("interfaces",table(ip,ip),table(ip)).verdict,"unknown");
  assert.equal(read("certificates",table({type:3}),table(cert)).verdict,"unknown");
});
test("Interface and VLAN compare saved fields, excluding status changes",()=>{
  assert.equal(read("interfaces",table(ip),table({...ip,status:2})).verdict,"same");
  assert.equal(read("interfaces",table(ip),table({...ip,address:"192.0.2.8"})).verdict,"different");
  assert.equal(read("vlans",table({id:3},{id:1}),table({id:1,status:2},{id:3})).verdict,"same");
  assert.equal(read("vlans",table({id:3}),table({id:5})).verdict,"different");
});
test("Routes ignore ordering and retain multiplicity, metric zero is a value",()=>{
  const alt={...route,metric:1};
  assert.equal(read("routes",table(alt,route),table(route,alt)).verdict,"same");
  const diff=read("routes",table(route,route,route),table(route,alt));
  assert.equal(diff.leftOnly[0].count,2);
  assert.equal(diff.rightOnly[0].count,1);
  assert.equal(read("routes",table(),table(route)).verdict,"different");
});
test("Certificate comparison uses only type and expiry field values",()=>{
  const item={...cert,extra:"excluded"};
  assert.equal(read("certificates",table(item),table(cert)).verdict,"same");
  const diff=read("certificates",table(item),table({...cert,type:4}));
  assert.equal(diff.verdict,"different");
  assert.equal(JSON.stringify(diff).includes("excluded"),false);
  assert.equal(read("certificates",table(cert),table({...cert,expires:"Thu Dec 31 12:00:00 2026"})).verdict,"different");
});
test("Reports snapshot age and gap without claiming simultaneous readings",()=>{
  const d=make("a",{vlans:table({id:1})});
  const b=make("b",d.alteon.network,{checkedAt:new Date(now-310000).toISOString()});
  const r=compareNetwork(d,b,now);
  assert.equal(r.gap,310000);
  assert.equal(r.right.stale,true);
  assert.equal(r.left.stale,false);
  assert.equal(compareNetwork({...d,error:"test"},b,now).left.stale,true);
  for (const checkedAt of ["",new Date(now+1000).toISOString()]) {
    const x=compareNetwork({...d,checkedAt},b,now);
    assert.equal(x.gap,null);
    assert.ok(x.tables.every(t=>t.verdict==="unknown"));
  }
});
