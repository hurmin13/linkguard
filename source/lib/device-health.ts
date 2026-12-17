import { z } from "zod";
import type { Device } from "./types";

const name = z.string().trim().min(1).max(64).regex(/^[^\u0000-\u001f\u007f]+$/);
const percent = z.number().finite().min(0).max(100);
const supply = z.object({ name, status: z.enum(["ok", "fault", "absent", "unknown"]) });
const sensor = z.object({
  name, celsius: z.number().finite().min(-273.15).max(1000),
  status: z.enum(["ok", "warning", "critical", "unknown"]).optional(),
});
const distinct = (items: {name:string}[]) => new Set(items.map(i => i.name)).size === items.length;

// Optional fields on a single collector snapshot. Never carry an older sensor into a new sample.
export const hardwareSchema = z.object({
  memoryPct: percent.optional(),
  powerSupplies: z.array(supply).max(16).refine(distinct).optional(),
  temperatures: z.array(sensor).max(64).refine(distinct).optional(),
});
export type Hardware = z.infer<typeof hardwareSchema>;
type Temperature = z.infer<typeof sensor>;
type Reading = {
  source: "demo" | "live" | "previous" | "missing";
  cpu: number | null;
  memory: number | null;
  supplies: z.infer<typeof supply>[];
  temperatures: Temperature[];
  peak: Temperature | null;
  tenant: boolean;
};

// Presentation fixtures are never persisted into the inventory or a live snapshot.
function examples(id: string): Hardware {
  const values: Record<string, [number, number, number]> = {
    d1: [46, 38, 43], d2: [32, 35, 39], d3: [52, 37, 45], d4: [36, 34, 40],
    d5: [81, 44, 68], d6: [38, 33, 42], d7: [43, 36, 44], d8: [30, 32, 39],
  };
  const [memoryPct, board, cpu] = Object.hasOwn(values, id) ? values[id] : [42, 34, 41];
  return {
    memoryPct,
    powerSupplies: [
      { name: "PSU 1", status: "ok" },
      { name: "PSU 2", status: id === "d5" ? "fault" : "ok" },
    ],
    temperatures: [
      { name: "시스템 보드", celsius: board, status: "ok" },
      { name: "CPU", celsius: cpu, status: id === "d5" ? "warning" : "ok" },
    ],
  };
}

export function deviceHealth(d: Device): Reading | null {
  if (d.restricted) return null;
  const demo = d.source === "demo";
  const live = d.source === "live";
  const tenant = live && d.f5?.kind === "bigip-tenant";
  if ((!demo && !live) || d.status === "pending" ||
      (demo && (d.status === "offline" || !!d.error || d.cpu == null))) {
    return {source:"missing", cpu:null, memory:null, supplies:[], temperatures:[], peak:null, tenant};
  }
  const hardware = demo ? examples(d.id) : hardwareSchema.safeParse(d.hardware).data;
  const supplies = tenant ? [] : hardware?.powerSupplies ?? [];
  const temperatures = tenant ? [] : hardware?.temperatures ?? [];
  const peak = temperatures.reduce<Temperature | null>(
    (max, t) => (!max || t.celsius > max.celsius) ? t : max, null);
  const previous = d.stale || d.error || d.status === "stale" || d.status === "offline";
  return {
    source: demo ? "demo" : previous ? "previous" : "live",
    cpu: percent.safeParse(d.cpu).data ?? null,
    memory: (!demo && d.vendor === "Alteon" ? percent.safeParse(d.alteon?.memory).data : undefined)
      ?? hardware?.memoryPct ?? null,
    supplies, temperatures, peak, tenant,
  };
}
