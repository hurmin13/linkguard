import type { Device, Member, Service, State } from "./types";

export type AlteonServiceInsight = {
  service: Service;
  members: Member[];
  up: number;
  down: number;
  unknown: number;
  enabledFailed: number;
  risk: string;
};

export type AlteonDeviceInsight = {
  device: Device;
  services: AlteonServiceInsight[];
  enabledFailed: number;
  /** Nonempty services where every reported member's Health is down. */
  noHealthy: number;
  /** Number of service-member rows without a measured up/down state. */
  unknown: number;
  haReason: string;
  /** Counts describe the last saved snapshot, even if a later check failed. */
  stale: boolean;
};

function known(value?: string) {
  return !!value?.trim() && !/^(?:—|-|미확인|unknown|n\/a|code .+)$/i.test(value.trim());
}

function haReason(device: Device) {
  const facts = device.alteon;
  if (!facts) return "HA 상세 정보 미수집";
  const rows = facts.vrrp ?? [];
  if (!rows.length) return "VRRP 가상 라우터 정보 없음";
  const ids = rows.map((row) => row.index?.trim());
  if (ids.some((id) => !id) || new Set(ids).size !== rows.length)
    return "VRRP 라우터 ID 누락 또는 중복";
  const states = new Set(rows.map((row) => row.state?.trim().toLowerCase()));
  if (states.has("master") && states.has("backup")) return "master와 backup 혼재";
  if (states.has("init") || states.has("holdoff")) {
    const waiting = ["init", "holdoff"].filter((state) => states.has(state));
    return "VRRP 역할 미확정 · " + waiting.join(", ");
  }
  if (states.size !== 1 || (!states.has("master") && !states.has("backup")))
    return "VRRP 역할 미확인";
  const sw = facts.switchState?.trim().toLowerCase();
  const vr = facts.vrrpState?.trim().toLowerCase();
  if (!sw || !vr) return "Switch HA 또는 VRRP HA 미수집";
  if (sw !== vr) return "Switch HA와 VRRP HA 불일치";
  if (sw !== "active" && sw !== "standby") return "HA 요약에서 역할 미확인";
  const expected = sw === "active" ? "master" : "backup";
  if (!states.has(expected)) return "HA 요약과 VRRP 라우터 역할 불일치";
  if (device.haRole?.trim().toLowerCase() !== sw) return "저장된 역할과 HA 요약 대조 필요";
  return "두 HA 요약 일치 · VRRP " + rows.length + "개 모두 " + expected;
}

function analyseService(service: Service, members: Member[]): AlteonServiceInsight {
  let up = 0, down = 0, enabledFailed = 0, enabledUp = 0;
  for (const member of members) {
    // A group can be ENA while its check fails. Global Real admin is separate.
    if (member.health === "up") {
      up++;
      if (member.enabled === 1) enabledUp++;
    } else if (member.health === "down") {
      down++;
      if (member.enabled === 1) enabledFailed++;
    }
  }
  const unknown = members.length - up - down;
  let risk: string;
  if (!known(service.group)) risk = "그룹 미확인";
  else if (!members.length) risk = "멤버 매핑 없음";
  else if (unknown) risk = unknown === members.length ? "Health 미확인" : "일부 Health 미확인";
  else if (!up) risk = "전체 멤버 down";
  else if (!enabledUp) risk = "그룹 ENA 및 up 미확인";
  else if (down) risk = "일부 멤버 down";
  else risk = "전체 멤버 up";
  return { service, members, up, down, unknown, enabledFailed, risk };
}

function append<T>(map: Map<string, T[]>, key: string, item: T) {
  const rows = map.get(key);
  if (rows) rows.push(item);
  else map.set(key, [item]);
}

function eligible(d: Device) {
  return d.vendor === "Alteon" && d.source === "live" && !d.restricted;
}

export function analyseAlteon(
  state: Pick<State, "devices" | "services" | "members">,
): AlteonDeviceInsight[] {
  const now = Date.now();
  const byDevice = new Map<string, Service[]>(), byService = new Map<string, Member[]>();
  for (const s of state.services) append(byDevice, s.deviceId, s);
  for (const m of state.members) append(byService, m.serviceId, m);
  return state.devices.filter(eligible).map((device) => {
    const services = (byDevice.get(device.id) ?? []).map((s) =>
      analyseService(s, byService.get(s.id) ?? []),
    );
    const age = now - Date.parse(device.checkedAt ?? "");
    const stale = !!device.error || !!device.stale || device.status !== "healthy" ||
      !Number.isFinite(age) || age < 0 || age > 300_000;
    return {
      device,
      services,
      enabledFailed: services.reduce((n, s) => n + s.enabledFailed, 0),
      noHealthy: services.filter((s) => s.down > 0 && s.down === s.members.length).length,
      unknown: services.reduce((n, s) => n + s.unknown, 0),
      haReason: haReason(device),
      stale,
    };
  });
}

export type AlteonComparison = {
  vip: string;
  port: number;
  protocol: string;
  left: Service[];
  right: Service[];
  status: "same" | "changed" | "left" | "right" | "ambiguous";
  changes: string[];
  unavailable: string[];
};

const policies = [
  ["group", "그룹"], ["algorithm", "분산 방식"], ["persistence", "지속성"], ["snat", "SNAT"],
] as const;

/** Compare saved VIP policies and mapped endpoints. No assumption that the two devices form a pair. */
export function compareAlteon(
  left: AlteonDeviceInsight,
  right: AlteonDeviceInsight,
): AlteonComparison[] {
  if (!eligible(left.device) || !eligible(right.device) || left.device.id === right.device.id)
    return [];
  const rows = new Map<string, AlteonComparison>();
  const pools = new Map<Service,Member[]>();
  for (const side of ["left", "right"] as const) {
    const device = side === "left" ? left : right;
    for (const { service, members } of device.services) {
      pools.set(service,members);
      const { vip, port, protocol } = service;
      const key = JSON.stringify([vip?.trim().toLowerCase(), port, protocol?.trim().toUpperCase()]);
      let row = rows.get(key);
      if (!row) {
        row = { vip, port, protocol, left: [], right: [], status: "ambiguous", changes: [], unavailable: [] };
        rows.set(key, row);
      }
      row[side].push(service);
    }
  }
  for (const row of rows.values()) {
    if (!known(row.vip) || !known(row.protocol) || !Number.isInteger(row.port) ||
        row.port < 1 || row.port > 65535 || row.left.length > 1 || row.right.length > 1)
      continue;
    const a = row.left[0], b = row.right[0];
    if (!a || !b) {
      row.status = a ? "left" : "right";
      continue;
    }
    for (const [field, label] of policies) {
      if (!known(a[field]) || !known(b[field])) row.unavailable.push(label);
      else if (a[field] !== b[field]) row.changes.push(label);
    }
    const endpoints = (s: Service) => {
      const ms = pools.get(s) || [];
      if (!ms.length || ms.some(m => !known(m.ip) || !Number.isInteger(m.port) || m.port<1 || m.port>65535))
        return null;
      return JSON.stringify(ms.map(m=>JSON.stringify([m.ip.trim().toLowerCase(),m.port])).sort());
    };
    const l=endpoints(a), r=endpoints(b);
    if(l===null || r===null) row.unavailable.push("Real IP·포트");
    else if(l!==r) row.changes.push("Real IP·포트");
    if (!known(a.group) || !known(b.group)) continue;
    row.status = row.changes.length ? "changed" : "same";
  }
  return [...rows.values()];
}
