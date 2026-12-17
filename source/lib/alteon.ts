import { z } from "zod";
import type { Device } from "./types";

const count = z.number().int().nonnegative().safe();
const label = z.string().max(256);
const links = z.object({ down: count, total: count }).refine((x) => x.down <= x.total);

// A deliberately narrow, signed projection. Never persist raw vendor replies.
export const alteonFacts = z.object({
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
