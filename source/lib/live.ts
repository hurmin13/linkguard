import { getDb } from "@/db";
import { links } from "@/db/schema";
import type { Device, Member, Service } from "./types";
import { z } from "zod";
import { alteonFacts } from "./alteon";
import { hardwareSchema } from "./device-health";
import { f5Network } from "./f5-network";

export const supported = ["F5", "Alteon", "A10", "NetScaler"];
const id = z.string().regex(/^[a-f0-9]{32}$/);
const port = z.number().int().min(0).max(65535);
const label = z.string().max(1024);
const svc = z.object({
  id,
  name: label,
  vip: label,
  port,
  protocol: label,
  group: label,
  f5Policy: z.boolean().optional(),
  f5PoolSize: z.number().int().min(0).max(9000).optional(),
  f5Monitor: z.string().max(512).optional(),
  algorithm: label,
  persistence: label,
  snat: label,
  current: z.number().int().nonnegative().safe().optional(),
  inBits: z
    .string()
    .regex(/^\d{1,23}$/)
    .optional(),
  outBits: z
    .string()
    .regex(/^\d{1,23}$/)
    .optional(),
});
export const member = z.object({
  id,
  serviceId: id,
  name: label,
  ip: label,
  port,
  enabled: z.union([z.literal(-1), z.literal(0), z.literal(1)]),
  health: z.enum(["up", "down", "unknown"]),
  sessions: z.number().int().nonnegative().nullable(),
  blocked: label,
  realAdmin: label.optional(),
  f5Path: label.optional(),
  f5Session: z.string().max(80).optional(),
  f5State: z.string().max(80).optional(),
  f5Ephemeral: z.boolean().optional(),
  operReal: z.enum(["ENA", "DIS", "미확인"]).optional(),
  groupRuntime: z.enum(["running", "failed", "disabled", "overloaded", "미확인"]).optional(),
  check: label.optional(),
  runtimeCheck: label.optional(),
});
export const snapshot = z
  .object({
    services: z.array(svc).max(4000),
    members: z.array(member).max(9000),
    haRole: label,
    alteon: alteonFacts.optional(),
    hardware: hardwareSchema.optional().catch(undefined),
    f5: z.object({
      kind: z.literal("bigip-tenant"),
      control: z.literal("pool-member-v1").optional(),
      network: f5Network.optional(),
      hostname: z.string().trim().min(1).max(255),
      requests: z.number().int().min(1).max(600),
      incomplete: z.number().int().min(0).max(600),
    }).refine(f=>f.incomplete<=f.requests).optional(),
    cpu: z.number().min(0).max(100).optional(),
    note: label,
    software: z
      .object({
        version: z.string().max(120),
        volume: z.string().max(50).optional(),
      })
      .optional(),
  })
  .superRefine((data, ctx) => {
    const services = new Set(data.services.map((s) => s.id));
    if (
      services.size !== data.services.length ||
      new Set(data.members.map((m) => m.id)).size !== data.members.length ||
      data.members.some((m) => !services.has(m.serviceId))
    )
      ctx.addIssue({ code: "custom", message: "중복 또는 누락된 연결" });
  });
export type Snapshot = Omit<z.infer<typeof snapshot>, "services"> & {
  services: (z.infer<typeof svc> & { rx?: number; tx?: number })[];
  writable: boolean;
  history: NonNullable<Device["history"]>;
};
export const liveId = (d: string, object: string) => d + "/" + object;
export function expand(d: Device, link: typeof links.$inferSelect | undefined) {
  const ds: Device = { ...d };
  const services: Service[] = [],
    members: Member[] = [];
  if (link) {
    const v: Snapshot | null = link.snapshot ? JSON.parse(link.snapshot) : null;
    ds.paired = true;
    ds.port = link.port;
    ds.writable = v?.writable === true && d.vendor !== "Alteon";
    ds.note = v?.note;
    ds.error = link.error || "";
    ds.checkedAt = link.checkedAt || "";
    ds.busy = link.until > Date.now();
    if (link.job && !ds.busy && ["change","alteon-change-v1","f5-member-v1"].includes(JSON.parse(link.job).kind))
      ds.error =
        "직전 변경 결과를 확인하지 못했습니다. 지금 수집으로 상태를 확인하세요.";
    ds.stale =
      !!v &&
      (!link.checkedAt || Date.now() - Date.parse(link.checkedAt) > 300000);
    ds.history = v?.history || [];
    ds.status = ds.error
      ? "offline"
      : v
        ? ds.stale
          ? "stale"
          : "healthy"
        : "pending";
    if (v) {
      ds.source = "live";
      ds.haRole = v.haRole;
      if (d.vendor === "F5" && v.f5) {
        ds.f5 = v.f5;
        ds.writable = v.writable === true && v.f5.control === "pool-member-v1" && !ds.stale && !ds.error;
      }
      if (d.vendor === "Alteon" && v.alteon) {
        ds.alteon = v.alteon;
        ds.writable = v.writable === true && v.alteon.control === "approved-v1" && !ds.error && !ds.stale;
      }
      if (v.software) {
        ds.version = v.software.version;
        ds.software = v.software;
      }
      ds.cpu = v.cpu ?? null;
      ds.hardware = v.hardware;
      ds.lastSeen = link.checkedAt || d.lastSeen;
      for (const { inBits: _in, outBits: _out, ...s } of v.services)
        services.push({ ...s, id: liveId(d.id, s.id), deviceId: d.id });
      for (const m of v.members)
        members.push({
          ...m,
          id: liveId(d.id, m.id),
          serviceId: liveId(d.id, m.serviceId),
          revision: link.revision,
        });
    }
  }
  return { device: ds, services, members };
}
export async function liveData(db: ReturnType<typeof getDb>, ds: Device[]) {
  const rows = await db.select().from(links);
  const all = ds.map((d) =>
    expand(
      d,
      rows.find((l) => l.deviceId === d.id),
    ),
  );
  return {
    devices: all.map((d) => d.device),
    services: all.flatMap((d) => d.services),
    members: all.flatMap((d) => d.members),
  };
}
