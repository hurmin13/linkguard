import { test } from "node:test";
import assert from "node:assert/strict";
import { alteonCandidates, alteonFacts, collectAlteon, scopedLive, roleLabel } from "../lib/alteon.ts";
import { blockChange } from "../lib/guards.ts";
import { incidents, defaults } from "../lib/operations.ts";
const device = {vendor:"Alteon",id:"a",source:"live",paired:true,port:443};
const pair = [device, {...device,id:"b"}];
test("focused views cannot widen to other vendors or demo if an Alteon disappears",()=>{
 const ds=[...pair,{...device,vendor:"F5",id:"f"},{...device,id:"d",source:"demo"}];
 assert.deepEqual(scopedLive(ds,"alteon"),pair);
 assert.deepEqual(scopedLive(ds,"device/a"),[device]);
 assert.deepEqual(scopedLive(ds,"device/missing"),[]);
 assert.deepEqual(scopedLive(ds,"device/f"),[]);
 assert.equal(scopedLive(ds,"").length,3);
 assert.deepEqual(scopedLive(ds.slice(2),"alteon"),[]);
});
test("stale HA is historical and no details or partial rights cannot imply Active",()=>{
 const d={...device,haRole:"Active",status:"healthy"};
 assert.equal(roleLabel(d),"미확인");
 assert.equal(roleLabel({...d,alteon:{},stale:true}),"이전 수집 · Active");
 assert.equal(roleLabel({...d,restricted:true}),"—");
});
test("projected network strips unrelated attributes and enforces data bounds",()=>{
 const sample=(ports)=>({vrrp:[],network:{ports}});
 const p=alteonFacts.parse(sample({total:1,rows:[{id:1,link:2,extra:"test"}]}));
 assert.deepEqual(p.network.ports.rows,[{id:1,link:2}]);
 assert.equal(alteonFacts.safeParse(sample({total:0,rows:[{id:1}]})).success,false);
 assert.equal(alteonFacts.safeParse(sample({total:129,rows:Array(129).fill({id:1})})).success,false);
 assert.equal(alteonFacts.safeParse({vrrp:[],network:{certificates:{total:1,rows:[{type:3,expires:"no date"}]}}}).success,false);
});
test("Alteon batch excludes other vendors, non-443, demo, busy and restricted",()=>{
 const excluded = [{vendor:"F5"},{vendor:"A10"},{source:"demo"},{paired:false},{port:8443},{busy:true},{restricted:true}];
 assert.deepEqual(alteonCandidates([...pair,...excluded.map(x=>({...device,...x}))]),pair);
});
test("PC status check and PC-only sessions have no sync side effects",async()=>{
 let count=0;
 const sync=async()=>{count++;return "ok"};
 const inspect=await collectAlteon(pair,async()=>"web",sync,true);
 assert.ok(inspect.every(r=>r.ok));
 const rows=await collectAlteon(pair,async()=>"pc",sync);
 assert.ok(rows.every(r=>!r.ok));
 assert.equal(count,0);
});
test("independent failure and exactly one sync per web device",async()=>{
 const calls=[];
 const rows=await collectAlteon(pair,async()=>"web",async d=>{
   calls.push(d.id); if(d.id==="b") throw Error("HTTP_401");return "ok";
 });
 assert.deepEqual(calls,["a","b"]);
 assert.equal(rows[0].ok,true);
 assert.equal(rows[1].message,"HTTP_401");
});
test("facts strip unrelated fields and reject invalid counts",()=>{
 const x=alteonFacts.parse({vrrp:[],sessions:0,extra:true});
 assert.deepEqual(x,{vrrp:[],sessions:0});
 assert.equal(alteonFacts.safeParse({vrrp:[],ports:{down:3,total:2}}).success,false);
 assert.equal(alteonFacts.safeParse({vrrp:[],memory:120}).success,false);
});
test("device alerts separate from successful management collection",()=>{
 const d={...device,status:"healthy",writable:true,alteon:{vrrp:[],ports:{down:2,total:2},interfaces:{down:1,total:1},memory:91}};
 const read=dev=>incidents({devices:[dev],services:[],members:[]},defaults);
 assert.equal(read(d).length,3);
 assert.equal(read({...d,restricted:true}).length,0);
 assert.match(blockChange(d,{},[]),/잠금/);
});
