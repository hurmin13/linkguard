import { test } from "node:test";
import assert from "node:assert/strict";
import { validImage, targetBlock, isoVersion, percent } from "../lib/os.ts";
const image = {
  name: "BIGIP-17.5.1.3-0.0.12.iso",
  size: 3 * 1024 ** 3,
  sha256: "a".repeat(64),
};
test("TMOS ISO, digest and size are validated before signing", () => {
  assert.equal(isoVersion(image.name), "17.5.1.3");
  assert.ok(validImage(image));
  for (const bad of [
    { name: "../" + image.name },
    { name: "F5OS-A-1.8.3-0.0.1.iso" },
    { name: "Hotfix-BIGIP-17.5.1.3-0.0.1.iso" },
    { name: "BIGIP-17.5.1-../../a.iso" },
    { size: 0 },
    { size: Infinity },
    { sha256: "b".repeat(63) },
  ])
    assert.equal(validImage({ ...image, ...bad }), false);
});
test("only paired F5 targets can be selected in live mode", () => {
  const device = {
    source: "inventory",
    vendor: "F5",
    model: "r10600",
    paired: true,
  };
  assert.equal(targetBlock(device, false), "");
  for (const x of [
    { source: "demo" },
    { restricted: true },
    { vendor: "Alteon" },
    { vendor: "NetScaler" },
    { vendor: "A10" },
    { model: "F5OS-A" },
    { busy: true },
    { paired: false },
  ])
    assert.ok(targetBlock({ ...device, ...x }, false));
  assert.ok(targetBlock(device, true));
  assert.equal(percent(21, 40), 52);
  assert.equal(percent(130, 100), 100);
});
