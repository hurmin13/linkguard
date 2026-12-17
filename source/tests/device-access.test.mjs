import { test } from "node:test";
import assert from "node:assert/strict";
import { connectionLinks, defaultPorts } from "../lib/device-access.ts";

const d = { id: "id-1", source: "inventory", mgmtIp: "192.0.2.42" };
const account = {
  active: 1,
  role: "owner",
  scope: { all: false, devices: [], services: [] },
};
const urls = ({
  device = {},
  actor = {},
  preview = false,
  options = {},
} = {}) =>
  connectionLinks({ ...d, ...device }, { ...account, ...actor }, preview, {
    ...defaultPorts(device),
    ...options,
  });
function blocked(value) {
  assert.ok(value.blocked);
  assert.equal(value.https, "");
  assert.equal(value.ssh, "");
  assert.equal(value.command, "");
}
test("unpaired inventory has independent HTTPS and SSH targets", () => {
  assert.deepEqual(urls(), {
    blocked: "",
    https: "https://192.0.2.42/",
    ssh: "ssh://192.0.2.42:22",
    command: "ssh 192.0.2.42",
  });
});
test("offline devices retain management HTTPS port and default SSH port", () => {
  const x = urls({
    device: {
      source: "live",
      status: "offline",
      mgmtIp: "L4-B.Example.test",
      port: 8443,
    },
  });
  assert.equal(x.https, "https://l4-b.example.test:8443/");
  assert.equal(x.ssh, "ssh://l4-b.example.test:22");
});
test("optional ports and user only affect the intended protocol", () => {
  const x = urls({
    options: { user: "lab.ops_1", ssh: "2222", https: "10443" },
  });
  assert.equal(x.command, "ssh -p 2222 lab.ops_1@192.0.2.42");
  assert.equal(x.ssh, "ssh://lab.ops_1@192.0.2.42:2222");
  assert.equal(x.https, "https://192.0.2.42:10443/");
});
test("only owner or active whole-device operators, no demo or preview links", () => {
  for (const spec of [
    { preview: true },
    { actor: { role: "viewer" } },
    { actor: { active: 0 } },
    { device: { restricted: true } },
    { device: { source: "demo" } },
    {
      actor: {
        role: "operator",
        scope: { devices: ["other"], services: ["s1"], all: false },
      },
    },
  ])
    blocked(urls(spec));
  for (const scope of [
    { all: true, devices: [] },
    { all: false, devices: ["id-1"] },
  ])
    assert.ok(urls({ actor: { role: "operator", scope } }).ssh);
});
test("hosts cannot supply alternate destinations, commands or URL components", () => {
  for (const mgmtIp of [
    "127.1",
    "0x7f000001",
    "010.1.1.1",
    "192.0.2.999",
    "-bad",
    "name@other",
    "a/b",
    "t?cmd",
    "a;whoami",
    "a:22",
    "a\\host",
    "a\n",
    "host#x",
    "https://example.test",
    "",
    "a..b",
  ])
    blocked(urls({ device: { mgmtIp } }));
});
test("bad SSH inputs never leak into URLs or the copy command", () => {
  for (const user of [
    "-p",
    "a:pass",
    "a/b",
    "bob@host",
    " ops",
    "ab\n",
    "x;id",
    "$x",
    "x y",
    "x%20",
    "a&b",
  ]) {
    const x = urls({ options: { user } });
    assert.ok(x.https);
    assert.equal(x.ssh, "");
    assert.equal(x.command, "");
  }
  for (const port of [
    "0",
    "65536",
    "-1",
    "22-1",
    "22.5",
    "1e3",
    "",
    " 22",
    "22\n",
  ]) {
    const x = urls({ options: { https: port } });
    assert.equal(x.https, "");
    assert.ok(x.ssh);
    const y = urls({ options: { ssh: port } });
    assert.ok(y.https);
    assert.equal(y.ssh, "");
    assert.equal(y.command, "");
  }
});
