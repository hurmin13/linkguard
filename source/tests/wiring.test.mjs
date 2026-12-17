import {test} from "node:test";
import assert from "node:assert/strict";
import {wiringKey,wiringStatus,acceptsNote} from "../lib/wiring.ts";
const d={id:'a',vendor:'Alteon',source:'live',alteon:{ports:{total:24,down:24},interfaces:{total:2,down:2}}};
test("no automatic inference, unrelated and restricted devices cannot receive a lab note",()=>{
 assert.equal(wiringStatus(d,false),null);
 for(const other of [{vendor:'F5'},{source:'demo'},{restricted:true}])assert.equal(wiringStatus({...d,...other},true),null);
 assert.equal(acceptsNote({...d,source:"inventory"}),true);
});
test("operator note keeps raw observations and cannot imply a healthy data plane",()=>{
 const saved=structuredClone(d);
 assert.match(wiringStatus(d,true),/모두 down/);
 assert.deepEqual(saved,d);
 assert.match(wiringStatus({...d,alteon:{}},true),/별개/);
 const up={...d,alteon:{...d.alteon,network:{ports:{rows:[{link:1}]}}}};
 assert.match(wiringStatus(up,true),/up 링크/);
});
test("keys do not collide across accounts and devices",()=>{
 assert.notEqual(wiringKey("a/b","c"),wiringKey("a","b/c"));
 assert.notEqual(wiringKey("a","x"),wiringKey("b","x"));
 assert.notEqual(wiringKey("a","x"),wiringKey("a","y"));
});
