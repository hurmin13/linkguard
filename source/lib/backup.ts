import type { Device } from "./types";

export type Plan = {
  frequency: "off" | "daily" | "weekly";
  clock: string;
  weekday: number;
};
export type BackupAction = "status" | "plan" | "manual" | "verify";
export type BackupRecord = {
  id: string;
  at: string;
  startedAt: string;
  trigger: "manual" | "scheduled" | "verify";
  status: "success" | "failed" | "warning" | "skipped";
  message: string;
  name?: string;
  remote?: string;
  size?: number;
  sha256?: string;
};
export type BackupState = {
  plan: Plan;
  nextAt: string | null;
  folder: string;
  reportedAt: string;
  latest: BackupRecord | null;
  history: BackupRecord[];
  phase: string;
  received: number;
  total: number;
};
export const defaultPlan: Plan = {
  frequency: "off",
  clock: "02:00",
  weekday: 0,
};
export const days = ["월", "화", "수", "목", "금", "토", "일"];
export const planLabel = (p: Plan) =>
  p.frequency === "off"
    ? "예약 꺼짐"
    : (p.frequency === "daily"
        ? "매일 "
        : "매주 " + days[p.weekday] + "요일 ") + p.clock;
export function validPlan(p: unknown): p is Plan {
  if (!p || typeof p !== "object") return false;
  const { frequency, weekday, clock } = p as Plan;
  return (
    ["off", "daily", "weekly"].includes(frequency) &&
    Number.isInteger(weekday) &&
    weekday >= 0 &&
    weekday < 7 &&
    typeof clock === "string" &&
    /^(?:[01]\d|2[0-3]):[0-5]\d$/.test(clock)
  );
}
export function backupTarget(
  d: Pick<Device, "model" | "vendor" | "restricted">,
) {
  return (
    !d.restricted &&
    (d.vendor === "Alteon" || (d.vendor === "F5" && !/f5os/i.test(d.model)))
  );
}
export function backupFormat(vendor: string) {
  return vendor === "F5" ? "UCS" : vendor === "Alteon" ? "CFG" : "";
}
export function fileSize(n?: number) {
  if (!n) return "—";
  if (n < 1024) return n + " B";
  if (n < 1024 ** 2) return (n / 1024).toFixed(1) + " KiB";
  return (n / 1024 ** 2).toFixed(1) + " MiB";
}
export function demoNext(p: Plan, now = Date.now()) {
  if (p.frequency === "off") return null;
  const k = new Date(now + 32400000);
  const [h, m] = p.clock.split(":").map(Number);
  k.setUTCHours(h, m, 0, 0);
  if (p.frequency === "weekly")
    k.setUTCDate(k.getUTCDate() + ((p.weekday + 8 - k.getUTCDay()) % 7));
  if (k.getTime() - 32400000 <= now)
    k.setUTCDate(k.getUTCDate() + (p.frequency === "weekly" ? 7 : 1));
  return new Date(k.getTime() - 32400000).toISOString();
}
