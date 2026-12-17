// Synthetic projections only. No HTTP calls or access to stored snapshots.
import assert from "node:assert/strict";
import test from "node:test";
import {
  f5Network, f5NetworkTables, f5CompareDevices, f5Diff, f5ExpiryUTC,
} from "../lib/f5-network.ts";

const now = Date.UTC(2026, 0, 1);
const table = (...rows) => ({ total: rows.length, rows });
const vlan = { fullPath: "/Common/web", tag: "12" };
const self = { fullPath: "/Common/web-self", address: "192.0.2.1/24", vlan: vlan.fullPath };
const route = { fullPath: "/Common/default", network: "default", gw: "192.0.2.254" };
const cert = { fullPath: "/Common/example.crt", expirationDate: "1704067200" };
function tenant(id, network, extra = {}) {
  return {
    id, source: "live", vendor: "F5", status: "healthy", checkedAt: new Date(now).toISOString(),
    f5: { kind: "bigip-tenant", hostname: id + ".example.test", network }, ...extra,
  };
}
function compare(id, a, b) {
  return f5Diff(tenant("a", { [id]: a }), tenant("b", { [id]: b }), now).tables.find(t => t.id === id);
}

test("F5 network projection keeps only documented tables and fields", () => {
  const result = f5Network.parse({
    vlans: table({ ...vlan, other: "unused" }), selfIps: table(self), routes: table(route),
    certificates: { ...table({ ...cert, body: "unused" }), extra: true }, unrelated: [],
  });
  assert.deepEqual(result, {
    vlans: table(vlan), selfIps: table(self), routes: table(route), certificates: table(cert),
  });
  assert.deepEqual(f5Network.parse({}), {});
  assert(f5Network.safeParse({ vlans: table(...Array(128).fill(vlan)) }).success);
  assert(f5Network.safeParse({ routes: table({ gw: "x".repeat(256) }) }).success);
  for (const data of [
    { vlans: table(...Array(129).fill(vlan)) }, { vlans: table({ tag: 3 }) },
    { selfIps: table({ address: "x".repeat(257) }) }, { routes: { total: -1, rows: [] } },
    { routes: { total: 0, rows: [route] } }, { certificates: { total: 3.2, rows: [] } },
    { certificates: table({ expirationDate: 1704067200 }) },
  ]) assert.equal(f5Network.safeParse(data).success, false);
});

test("Missing, empty, truncated, invalid and ambiguous data stay distinct", () => {
  assert.equal(compare("vlans", table(), table()).verdict, "empty");
  assert.equal(compare("vlans", table(), table(vlan)).verdict, "different");
  for (const [value, expected] of [
    [undefined, "missing"], [{ total: 129, rows: [vlan] }, "truncated"],
    [{ total: 0, rows: [vlan] }, "invalid"], [table({ fullPath: vlan.fullPath }), "partial"],
    [table(vlan, vlan), "partial"], [table({ ...vlan, tag: " " }), "partial"],
    [table({ ...vlan, tag: "미확인" }), "partial"],
  ]) {
    const result = compare("vlans", value, table(vlan));
    assert.equal(result.left.state, expected);
    assert.equal(result.verdict, "unknown");
    assert.deepEqual(result.changes, []);
  }
  assert(f5NetworkTables(tenant("a")).every(t => t.state === "missing"));
});

test("Comparisons use full paths, not row order or only the short name", () => {
  const other = { fullPath: "/Blue/web", tag: "0" };
  assert.equal(compare("vlans", table(vlan, other), table(other, vlan)).verdict, "same");
  assert.equal(compare("vlans", table(vlan), table(other)).changes.length, 2);
  for (const [id, row, field, value] of [
    ["vlans", vlan, "tag", "17"], ["selfIps", self, "address", "192.0.2.3/24"],
    ["selfIps", self, "vlan", "/Blue/web"], ["routes", route, "network", "198.51.100.0/24"],
    ["routes", route, "gw", "192.0.2.253"], ["certificates", cert, "expirationDate", "unparsed"],
  ]) {
    const diff = compare(id, table(row), table({ ...row, [field]: value }));
    assert.equal(diff.verdict, "different");
    assert.equal(diff.changes.length, 1);
    assert.equal(diff.changes[0].path, row.fullPath);
    assert.equal(diff.changes[0].left, row[field]);
    assert.equal(diff.changes[0].right, value);
  }
});

test("Unix seconds are converted explicitly and never replace the original expiration field", () => {
  assert.equal(f5ExpiryUTC(cert.expirationDate), "2024-01-01 00:00:00 UTC");
  for (const v of [undefined, "", "0", "-1", "0000000000", "20260101", "1704067200000",
    "Jan 1 2024 UTC", "2026-01-01T00:00:00Z", "253402300800", "1704067200.0", "1704067200 "])
    assert.equal(f5ExpiryUTC(v), null);
  const full = f5NetworkTables(tenant("a", { certificates: table(cert) }));
  assert.equal(full.find(t => t.id === "certificates").rows[0].expirationDate, cert.expirationDate);
});

test("Only distinct, visible BIG-IP tenants can be compared", () => {
  const a = tenant("a"), b = tenant("b");
  const account = { active: 1, demo: 0, role: "operator", scope: { all: false, devices: ["a"] } };
  const state = { devices: [a, b], account };
  assert.deepEqual(f5CompareDevices(state), [a]);
  assert.deepEqual(f5CompareDevices({ ...state, preview: true }), []);
  assert.deepEqual(f5CompareDevices({ ...state, account: { ...account, active: 0 } }), []);
  assert.deepEqual(f5NetworkTables(a, true), []);
  assert.equal(f5Diff(a, a), null);
  for (const extra of [{ id: "" }, { source: "demo" }, { restricted: true }, { vendor: "Alteon" },
    { f5: { kind: "platform" } }, { f5: undefined }]) {
    const blocked = { ...b, ...extra };
    assert.deepEqual(f5NetworkTables(blocked), []);
    assert.equal(f5Diff(a, blocked), null);
    assert.equal(f5Diff(blocked, a), null);
  }
});

test("Stored comparison reports collection time skew and defers missing or future stamps", () => {
  const a = tenant("a", { vlans: table(vlan) });
  const b = tenant("b", a.f5.network, { checkedAt: new Date(now - 310000).toISOString() });
  const result = f5Diff(a, b, now);
  assert.equal(result.gap, 310000);
  assert.equal(result.left.stale, false);
  assert.equal(result.right.stale, true);
  assert.equal(result.tables.find(t => t.id === "vlans").verdict, "same");
  for (const checkedAt of ["", new Date(now + 1).toISOString()]) {
    const blocked = f5Diff(a, { ...b, checkedAt }, now);
    assert.equal(blocked.gap, null);
    assert(blocked.tables.every(t => t.verdict === "unknown" && !t.changes.length));
  }
});
