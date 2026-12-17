import { test } from "node:test";
import assert from "node:assert/strict";
import {
  backupTarget,
  backupFormat,
  fileSize,
  validPlan,
  demoNext,
  defaultPlan,
} from "../lib/backup.ts";
test("Backups support full BIG-IP and Alteon device scope", () => {
  assert.ok(backupTarget({ vendor: "F5", model: "r10600" }));
  assert.ok(backupTarget({ vendor: "F5", model: "i2600" }));
  assert.ok(backupTarget({ vendor: "Alteon", model: "6024" }));
  assert.equal(backupFormat("F5"), "UCS");
  assert.equal(backupFormat("Alteon"), "CFG");
  assert.equal(fileSize(712), "712 B");
  assert.equal(fileSize(1536), "1.5 KiB");
  assert.equal(fileSize(2097152), "2.0 MiB");
  for (const item of [
    { model: "F5OS-A 1.8.3" },
    { vendor: "A10" },
    { vendor: "Alteon", restricted: true },
    { restricted: true },
  ]) {
    assert.ok(!backupTarget({ vendor: "F5", model: "i2600", ...item }));
  }
});
test("daily and weekly KST schedules are future-only across midnight", () => {
  const now = Date.parse("2026-12-13T16:59:00Z");
  assert.equal(demoNext(defaultPlan, now), null);
  assert.equal(
    demoNext({ ...defaultPlan, frequency: "daily" }, now),
    "2026-12-13T17:00:00.000Z",
  );
  assert.equal(
    demoNext({ ...defaultPlan, frequency: "weekly" }, now + 60000),
    "2026-12-20T17:00:00.000Z",
  );
  assert.equal(
    demoNext({ ...defaultPlan, frequency: "weekly", weekday: 6 }, now),
    "2026-12-19T17:00:00.000Z",
  );
});
test("unsupported triggers and malformed times fail closed", () => {
  assert.ok(validPlan(defaultPlan));
  for (const key of [
    { frequency: "restore" },
    { clock: "" },
    { clock: "25:00" },
    { clock: "12:60" },
    { weekday: 7 },
    { weekday: -1 },
    { weekday: "1" },
  ]) {
    assert.ok(!validPlan({ ...defaultPlan, ...key }));
  }
});
