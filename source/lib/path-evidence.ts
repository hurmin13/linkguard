import type { Device, Member, Service, State } from "./types";

export type SubnetEvidence = {
  kind: "matched" | "missing" | "incomplete" | "ambiguous" | "unsupported" | "unmatched";
  interfaceId: number | null;
  address: string | null;
  subnet: string | null;
  vlan: number | null;
  status: "up" | "down" | "unknown";
  reason: string;
};

export type ServiceEvidence = {
  service: Service;
  vip: SubnetEvidence;
  members: { member: Member; real: SubnetEvidence; enabledFailed: boolean }[];
  enabledFailed: number;
  allDown: boolean;
};

export type DeviceEvidence = {
  device: Device;
  stale: boolean;
  services: ServiceEvidence[];
  enabledFailed: number;
  allDown: number;
  uniqueRealIps: number;
};

export function vipEvidence(report: DeviceEvidence | null) {
  if (!report) return null;
  const groups = new Map<string, {service: Service; vip: SubnetEvidence; count: number}>();
  for(const row of report.services) {
    const key = row.service.vip || "";
    const prior = groups.get(key);
    if(prior) prior.count++;
    else groups.set(key, {service:row.service, vip:row.vip, count:1});
  }
  const rows = [...groups.values()];
  return {rows, matched:rows.filter(r=>r.vip.kind==="matched").length,
    unmatched:rows.filter(r=>r.vip.kind==="unmatched").length,
    unknown:rows.filter(r=>!["matched","unmatched"].includes(r.vip.kind)).length};
}

// Member ids are service-specific. Carry the selected address across groups,
// preferring the same Real identifier, without selecting a different IP.
export function sharedMemberId(row: ServiceEvidence, selected: Member): string | undefined {
  if (!selected.ip) return undefined;
  const candidates = row.members.filter(x => x.member.ip === selected.ip);
  if (candidates.length === 1) return candidates[0].member.id;
  const exact = candidates.filter(x => selected.name && x.member.name === selected.name);
  return exact.length === 1 ? exact[0].member.id : undefined;
}

function unknown(kind: Exclude<SubnetEvidence["kind"], "matched">, reason: string): SubnetEvidence {
  return { kind, interfaceId: null, address: null, subnet: null, vlan: null, status: "unknown", reason };
}

// Arithmetic keeps the full IPv4 range unsigned, including /0 and /32.
function ipv4(text?: string) {
  if (typeof text !== "string") return null;
  const parts = text.split(".");
  if (parts.length !== 4 || parts.some(p => !/^(0|[1-9][0-9]{0,2})$/.test(p) || Number(p) > 255))
    return null;
  return parts.reduce((ip, p) => ip * 256 + Number(p), 0);
}

function prefix(mask?: number | string) {
  if (typeof mask === "number") return Number.isInteger(mask) && mask >= 0 && mask <= 32 ? mask : null;
  if (typeof mask !== "string") return null;
  if (/^\/?(?:0|[1-9]|[12][0-9]|3[0-2])$/.test(mask)) return Number(mask.replace("/", ""));
  const n = ipv4(mask);
  if (n === null) return null;
  const bits = n.toString(2).padStart(32, "0");
  return /^1*0*$/.test(bits) ? bits.lastIndexOf("1") + 1 : null;
}

type Subnet = { base: number; size: number; evidence: SubnetEvidence };

/** Match only observed interface subnets. A match says nothing about actual forwarding. */
function makeLookup(device: Device) {
  const table = device.alteon?.network?.interfaces;
  const count = device.alteon?.interfaces?.total;
  if (!table) return () => unknown("missing", "IP 인터페이스 표 미수집");
  if (table.total !== table.rows.length || (count != null && count !== table.total))
    return () => unknown("incomplete", "인터페이스 표 일부만 확인됨");
  const subnets: Subnet[] = [];
  const ids = new Set<number>();
  for (const row of table.rows) {
    if (row.address?.includes(":")) continue; // Validated IPv6 rows cannot match IPv4.
    const ip = ipv4(row.address), bits = prefix(row.mask);
    if (ip === null || bits === null || !row.address || row.id == null)
      return () => unknown("incomplete", "인터페이스 주소·마스크·ID 확인 필요");
    if (ids.has(row.id)) return () => unknown("ambiguous", "인터페이스 ID 중복");
    ids.add(row.id);
    const size = 2 ** (32 - bits);
    const base = Math.floor(ip / size) * size;
    const subnet = [24,16,8,0].map(shift => (base >>> shift) & 255).join(".") + "/" + bits;
    const status = row.status === 1 ? "up" : row.status === 2 ? "down" : "unknown";
    const vlan = row.vlan != null && row.vlan >= 1 && row.vlan <= 4094 ? row.vlan : null;
    subnets.push({ base, size, evidence: {
      kind: "matched", interfaceId: row.id, address: row.address, subnet, vlan, status,
      reason: "주소 대역 일치" + (status === "unknown" ? " · 인터페이스 상태 미확인" : ""),
    } });
  }
  subnets.sort((a,b) => a.size - b.size);
  return (target: string): SubnetEvidence => {
    const ip = ipv4(target);
    if (ip === null) return unknown("unsupported", "IPv4 주소 확인 필요");
    if (!subnets.length) return unknown("missing", "비교할 IPv4 인터페이스 없음");
    let best: Subnet | undefined;
    for (const item of subnets) {
      if (best && item.size > best.size) break;
      if (ip < item.base || ip >= item.base + item.size) continue;
      if (best) return unknown("ambiguous", "동일한 최장 대역에 인터페이스가 여러 개 있음");
      best = item;
    }
    return best?.evidence ?? unknown("unmatched", "일치하는 인터페이스 대역 없음 · 경로 별도 확인");
  };
}

export function pathEvidence(
  state: Pick<State, "devices" | "services" | "members">, deviceId: string, now = Date.now(),
): DeviceEvidence | null {
  const found = state.devices.filter(d => d.id === deviceId);
  const device = found[0];
  if (!deviceId || found.length !== 1 || device.vendor !== "Alteon" ||
      device.source !== "live" || device.restricted || !device.alteon?.network) return null;
  const age = now - Date.parse(device.checkedAt ?? "");
  const stale = !!device.stale || !!device.error || device.status !== "healthy" ||
    !Number.isFinite(age) || age < 0 || age > 300_000;
  const lookup = makeLookup(device);
  const selected = state.services.filter(s => s.deviceId === deviceId);
  const groups = new Map<string, Member[]>();
  // Members have only a service ID. Ambiguous ownership must not merge devices.
  for (const service of selected) {
    if (!service.id || groups.has(service.id)) return null;
    groups.set(service.id, []);
  }
  if (state.services.some(s => s.deviceId !== deviceId && groups.has(s.id))) return null;
  for (const m of state.members) groups.get(m.serviceId)?.push(m);
  const realIps = new Set<string>();
  const services = selected.map(service => {
    const members = groups.get(service.id)!.map(member => {
      if (ipv4(member.ip) !== null) realIps.add(member.ip);
      return { member, real: lookup(member.ip), enabledFailed: member.enabled === 1 && member.health === "down" };
    });
    return {
      service, vip: lookup(service.vip), members,
      enabledFailed: members.filter(m => m.enabledFailed).length,
      allDown: members.length > 0 && members.every(m => m.member.health === "down"),
    };
  });
  return {
    device, stale, services, uniqueRealIps: realIps.size,
    enabledFailed: services.reduce((n,s) => n + s.enabledFailed, 0),
    allDown: services.filter(s => s.allDown).length,
  };
}
