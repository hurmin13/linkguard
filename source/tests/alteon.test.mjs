import { test } from "node:test";
import assert from "node:assert/strict";
import { alteonCandidates, alteonFacts, collectAlteon } from "../lib/alteon.ts";
import { blockChange } from "../lib/guards.ts";
import { incidents, defaults } from "../lib/operations.ts";
const device = {vendor:"Alteon",id:"a",source:"live",paired:true,port:443};
const pair = [device, {...device,id:"b"}];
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
