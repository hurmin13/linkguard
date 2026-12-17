import { test } from "node:test";
import assert from "node:assert/strict";
import { analyseAlteon, compareAlteon } from "../lib/alteon-insights.ts";

function device(id, extra = {}) {
  return {
    id, vendor: "Alteon", source: "live", status: "healthy",
    checkedAt: new Date().toISOString(), haRole: "미확인", ...extra,
  };
}

function service(id, deviceId, extra = {}) {
  return {
    id, deviceId, vip: "192.0.2.44", port: 443, protocol: "TCP",
    group: "g", algorithm: "hash", persistence: "clientip", snat: "—", ...extra,
  };
}

function analyse(members, extra = {}) {
  return analyseAlteon({
    devices: [device("a", extra)],
    services: [service("one", "a")],
    members: members.map(([enabled, health, realAdmin], id) => ({
      id: String(id), serviceId: "one", enabled, health, realAdmin,
    })),
  })[0];
}

test("only unrestricted live Alteon snapshots and their own members are analysed", () => {
  const devices = [
    device("a"), device("b"), device("demo", {source: "demo"}),
    device("limited", {restricted:true}), device("unseen", {source: "inventory"}),
    device("other", {vendor: "F5"}),
  ];
  const rows = analyseAlteon({
    devices, services: devices.map((d) => service(d.id + "/one", d.id)),
    members: [{serviceId: "b/one", health: "up", enabled: 1},
      {serviceId: "demo/one", health: "down", enabled: 1},
      {serviceId: "limited/one", health: "down", enabled: 1}],
  });
  assert.deepEqual(rows.map((r) => r.device.id), ["a", "b"]);
  assert.deepEqual(rows.map((r) => r.services[0].members.length), [0, 1]);
  assert.equal(rows[0].services[0].risk, "멤버 매핑 없음");
  assert.equal(rows[0].noHealthy, 0);
});

test("group ENA + down is separate from Real admin and Health measurements", () => {
  const row = analyse([[1,"down","DIS"],[0,"down","ENA"],[-1,"down"]]);
  assert.equal(row.noHealthy, 1);
  assert.equal(row.enabledFailed, 1);
  assert.equal(row.services[0].down, 3);
  assert.equal(row.services[0].enabledFailed, 1);
  assert.equal(row.services[0].risk, "전체 멤버 down");
  const disabled = analyse([[0,"up"],[1,"down"]]);
  assert.equal(disabled.noHealthy, 0);
  assert.equal(disabled.services[0].up, 1);
  assert.equal(disabled.services[0].risk, "그룹 ENA 및 up 미확인");
});

test("unknown, missing and unsupported Health never imply every member is down", () => {
  const row = analyse([[1,"down"], [1,"unknown"], [1], [0,"disabled"]]);
  assert.equal(row.unknown, 3);
  assert.equal(row.services[0].unknown, 3);
  assert.equal(row.noHealthy, 0);
  assert.equal(row.enabledFailed, 1);
  assert.match(row.services[0].risk, /미확인/);
  assert.equal(analyse([]).noHealthy, 0);
});

test("failed collection, old snapshots and missing timestamps retain labelled history only", () => {
  for (const extra of [
    {error: "HTTP_401"}, {stale: true}, {status: "offline"}, {status: "pending"},
    {status: "stale"}, {checkedAt: undefined}, {checkedAt: "invalid"},
    {checkedAt: new Date(Date.now() - 301_000).toISOString()},
  ]) {
    const row = analyse([[1,"up"]], extra);
    assert.equal(row.stale, true);
    assert.equal(row.services[0].up, 1);
  }
  assert.equal(analyse([]).stale, false);
});

test("HA explanation requires agreement between summaries, role and all routers", () => {
  const reason = (values, extra = {}) => analyse([], {
    haRole: "Active",
    alteon: {
      switchState: "active", vrrpState: "ACTIVE",
      vrrp: values.map((state, i) => ({index:String(i), state})), ...extra,
    },
  }).haReason;
  assert.match(reason(["master","master"]), /2개 모두 master/);
  assert.match(reason(["master","backup"]), /혼재/);
  assert.match(reason(["init","init"]), /init/);
  assert.match(reason(["master"], {switchState:"standby"}), /불일치/);
  assert.match(reason(["backup"]), /불일치/);
  assert.match(reason([]), /정보 없음/);
  assert.match(reason([], {vrrp:[{index:"1",state:"master"},{index:"1",state:"master"}]}), /중복/);
  assert.match(analyse([]).haReason, /미수집/);
});

test("configuration matches endpoint identities, excludes unmeasured fields and ignores Health", () => {
  const [a,b] = analyseAlteon({
    devices:[device("a"),device("b")],
    services:[
      service("a1","a"), service("b1","b",{protocol:"tcp",snat:"automap"}),
      service("a2","a",{port:80}), service("b2","b",{port:80,group:"other",algorithm:"rr"}),
      service("a3","a",{port:8080}), service("b3","b",{port:8443}),
    ],
    members:[{serviceId:"a1",health:"down",enabled:1},{serviceId:"b1",health:"up",enabled:1}],
  });
  const rows = compareAlteon(a,b);
  assert.deepEqual(rows.map((r) => r.status), ["same","changed","left","right"]);
  assert.deepEqual(rows[0].unavailable, ["SNAT","Real IP·포트"]);
  assert.deepEqual(rows[1].changes, ["그룹","분산 방식"]);
  assert.deepEqual(compareAlteon(a,a), []);
});

test("Real endpoints are compared as unordered sets, ignoring runtime changes", () => {
  const compare=port=>{
    const [a,b]=analyseAlteon({devices:[device("a"),device("b")],services:[service("s","a"),service("t","b")],
      members:[{serviceId:"s",ip:"192.0.2.7",port:80,health:"down"},{serviceId:"s",ip:"192.0.2.8",port:81},
        {serviceId:"t",ip:"192.0.2.8",port:81},{serviceId:"t",ip:"192.0.2.7",port,health:"up"}]});
    return compareAlteon(a,b)[0];
  };
  assert.equal(compare(80).status,"same");
  assert.deepEqual(compare(443).changes,["Real IP·포트"]);
});
test("duplicate, incomplete and restricted comparisons cannot imply equality", () => {
  const [a,b] = analyseAlteon({
    devices:[device("a"),device("b")],
    services:[
      service("a1","a"), service("a2","a"), service("b1","b"),
      service("a3","a",{port:80,group:"미확인"}), service("b3","b",{port:80}),
      service("b4","b",{protocol:"—"}),
    ],
    members:[],
  });
  const rows = compareAlteon(a,b);
  assert.deepEqual(rows.map((r) => r.status), ["ambiguous","ambiguous","ambiguous"]);
  assert.equal(rows[0].left.length, 2);
  assert.deepEqual(compareAlteon(a, {...b,device:{...b.device,restricted:true}}), []);
});
