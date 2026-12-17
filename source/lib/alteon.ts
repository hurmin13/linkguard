import { z } from "zod";
import type { Device } from "./types";

const count = z.number().int().nonnegative().safe();
const label = z.string().max(256);
const links = z.object({ down: count, total: count }).refine((x) => x.down <= x.total);

export function scopedLive(devices: Device[], scope: string) {
  return devices.filter(d => d.source !== "demo" && (!scope ||
    (d.vendor === "F5" && !d.restricted && d.f5?.kind === "bigip-tenant" &&
      (scope === "f5" || scope === "f5/" + d.id)) ||
    (d.vendor === "Alteon" && (scope === "alteon" || scope === "device/" + d.id))));
}

export function roleLabel(d: Device) {
  if (d.restricted) return "—";
  if (d.vendor !== "Alteon" || d.source === "demo") return d.haRole;
  if (d.source !== "live" || !d.alteon) return "미확인";
  if (d.stale || d.error || d.status !== "healthy") return "이전 수집 · " + (d.haRole || "미확인");
  return d.haRole || "미확인";
}


const netNumber = z.number().int().nonnegative().max(4294967295);
const netAddress = z.string().max(45).ip();
const netMask = z.union([netAddress, netNumber.max(128)]);
const netExpiry = z.string().max(32).regex(
  /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2} [0-9]{4}(?: GMT| UTC)?$/,
);
function netTable<T extends z.ZodTypeAny>(item: T, max: number) {
  return z.object({
    total: netNumber.max(50000),
    rows: z.array(item).max(max),
  }).refine(t => t.rows.length <= t.total).optional();
}

export const networkFacts = z.object({
  ports: netTable(z.object({
    id: netNumber, link: netNumber, mtu: netNumber,
  }).partial(), 128),
  interfaces: netTable(z.object({
    id: netNumber, address: netAddress, mask: netMask,
    vlan: netNumber, status: netNumber,
  }).partial(), 64),
  vlans: netTable(z.object({
    id: netNumber, status: netNumber,
  }).partial(), 128),
  routes: netTable(z.object({
    destination: netAddress, mask: netMask, gateway: netAddress,
    interface: netNumber, metric: netNumber, type: netNumber,
  }).partial(), 128),
  certificates: netTable(z.object({
    type: z.union([z.literal(3), z.literal(4), z.literal(5)]),
    expires: netExpiry.optional(),
  }), 64),
});

// A deliberately narrow, signed projection. Never persist raw vendor replies.
export const alteonFacts = z.object({
  control: z.literal("approved-v1").optional(),
  network: networkFacts.optional(),
  hostname: label.optional(),
  model: label.optional(),
  uptime: label.optional(),
  switchState: label.optional(),
  vrrpState: label.optional(),
  memory: z.number().min(0).max(100).optional(),
  sessions: count.optional(),
  cps: count.optional(),
  throughput: label.optional(),
  vrrp: z.array(z.object({ index: label, state: label })).max(1024),
  ports: links.optional(),
  interfaces: links.optional(),
});
export type AlteonFacts = z.infer<typeof alteonFacts>;

export function alteonCandidates(devices: Device[]) {
  return devices.filter((d) =>
    d.vendor === "Alteon" && d.source !== "demo" && d.paired &&
    d.port === 443 && !d.busy && !d.restricted
  );
}

export type PcMode = "pc" | "web";
export type Outcome = { id: string; ok: boolean; message: string };

// Status check has no device side effects. Only the PC's approved, web-enabled
// Alteon registrations can proceed to a signed sync. No fallback or retry.
export async function collectAlteon(
  devices: Device[],
  mode: (d: Device) => Promise<PcMode>,
  sync: (d: Device) => Promise<string>,
  inspectOnly = false,
): Promise<Outcome[]> {
  return Promise.all(alteonCandidates(devices).map(async (d) => {
    try {
      const status = await mode(d);
      if (status !== "web")
        return { id: d.id, ok: false, message: "웹 연결 꺼짐 · PC에서 웹 연결을 선택하세요." };
      if (!inspectOnly) await sync(d);
      return { id: d.id, ok: true, message: inspectOnly ? "웹 조회 준비 · 장비 요청 없음" : "웹 수집 및 저장 완료" };
    } catch (e) {
      return { id: d.id, ok: false, message: e instanceof Error ? e.message : "수집 실패" };
    }
  }));
}
