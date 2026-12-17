// Local replay only. No hardware/API sessions or production data stores.
import { Miniflare } from "miniflare";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { createHmac } from "node:crypto";
import { spawnSync } from "node:child_process";
import assert from "node:assert/strict";

const root=resolve("dist/server");
const workerFiles=readdirSync(root,{recursive:true}).filter(x=>x.endsWith(".js")&&x!=="index.js");
const mf=new Miniflare({
  modules:[{type:"ESModule",path:resolve(root,"index.js")},...workerFiles.map(p=>({type:"ESModule",path:resolve(root,p)}))],
  modulesRoot:root,compatibilityDate:"2026-05-15",compatibilityFlags:["nodejs_compat"],d1Databases:["DB"],cf:false,
});
try {
  const db=await mf.getD1Database("DB");
  for(const f of readdirSync("drizzle").filter(x=>x.endsWith(".sql")).sort())
    for(const stmt of readFileSync("drizzle/"+f,"utf8").split("--> statement-breakpoint").map(x=>x.trim()).filter(Boolean))
      await db.prepare(stmt).run();
  async function call(path,data) {
    const res=await mf.dispatchFetch("https://console.test/api/"+path,{
      method:data?"POST":"GET",
      headers:{"oai-authenticated-user-id":"qa-owner","oai-authenticated-user-email":"qa@example.com",
        "Content-Type":"application/json",Origin:"https://console.test"},
      body:data?JSON.stringify(data):undefined,
    });
    assert.equal(res.status,200,path+" failed");
    return res.json();
  }
  await call("state");
  const script=`
import sys, json
sys.path.insert(0,sys.argv[1])
import unify_lab as lab, dashboard as b, alteon_ro as a, inventory as inv
results=[]
for host in a.HOSTS:
 rec=next((x for x in inv.samples(host,240) if x["status"]=="ok"),None)
 if not rec: raise SystemExit(2)
 results.append(b.web_snapshot(lab,rec))
print(json.dumps(results))
`;
  const proc=spawnSync("python",["-I","-B","-X","utf8","-c",script,resolve(process.argv[2]||"connector/lab-ro")],
     {encoding:"utf8",maxBuffer:4*1024*1024});
  if(proc.status!==0) throw Error("Provide the RO connector directory and two local successful samples.");
  const samples=JSON.parse(proc.stdout);
  for(const [i,sample] of samples.entries()) {
    const host="192.0.2."+(i+11);
    const device=await call("devices",{name:"Replay-"+i,mgmtIp:host,vendor:"Alteon",model:"Lab",organization:"QA",zone:"Replay"});
    const deviceId=device.id,link=body=>call("link",{deviceId,...body});
    const {config}=await link({action:"pair",port:443});
    const job=await link({action:"begin",kind:"sync",nonce:"a".repeat(48)});
    const payload=JSON.stringify({...sample,ok:true,jobId:job.jobId});
    const signature=createHmac("sha256",config.secret).update("result\n"+payload).digest("hex");
    await link({action:"finish",jobId:job.jobId,payload,signature});
    const state=await call("state");
    const actual=state.devices.find(d=>d.id===deviceId);
    assert.equal(actual.writable,false);
    assert.equal(actual.haRole,sample.snapshot.haRole);
    assert.ok(actual.alteon.hostname===sample.snapshot.alteon.hostname);
    assert.ok(actual.alteon.model===sample.snapshot.alteon.model);
    assert.ok(actual.alteon.memory===sample.snapshot.alteon.memory);
    assert.ok(actual.alteon.sessions===sample.snapshot.alteon.sessions);
    assert.equal(actual.alteon.vrrp.length,sample.snapshot.alteon.vrrp.length);
    if(sample.snapshot.alteon.network) {
      assert.deepEqual(actual.alteon.network,sample.snapshot.alteon.network);
      for (const c of actual.alteon.network.certificates?.rows ?? [])
        assert.ok(Object.keys(c).every(k=>k==="type"||k==="expires"));
    }
    const services=state.services.filter(s=>s.deviceId===deviceId);
    const members=state.members.filter(m=>m.id.startsWith(deviceId+"/"));
    assert.equal(services.length,sample.snapshot.services.length);
    assert.equal(members.length,sample.snapshot.members.length);
    assert.ok(members.every(m=>m.realAdmin&&m.check&&m.blocked));
    assert.ok(members.every(m=>m.health===sample.snapshot.members.find(x=>m.id===deviceId+"/"+x.id).health));
    console.log("PASS replay",i+1,"services",services.length,"members",members.length,"VRRP",actual.alteon.vrrp.length);
  }
} finally {
  await mf.dispose();
}
