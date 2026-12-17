import type { Device, Member, Service, State } from "./types";

type Input = Pick<State, "devices" | "services" | "members"> & Partial<Pick<State, "preview" | "account">>;
const labels = {
  system: "장비 정보", ha: "HA · VRRP", services: "가상 서비스", members: "서버 매핑",
  performance: "성능", ports: "물리 포트", interfaces: "IP 인터페이스", vlans: "VLAN",
  routes: "라우팅", certificates: "SSL 인증서",
};
const states = {
  present: "확인", empty: "0건 확인", partial: "일부 항목 누락", truncated: "일부 행만 저장", missing: "미수집",
};
const statuses = {
  pending: "첫 수집 대기", fresh: "웹 저장", stale: "이전 저장본", error: "최근 수집 실패",
};
export type CoverageItem = {
  key: keyof typeof labels;
  label: string;
  state: keyof typeof states;
  stateLabel: string;
  detail: string;
};
export type CollectionCoverage = {
  device: Device;
  checkedAt: string | null;
  status: keyof typeof statuses;
  statusLabel: string;
  /** Counts visible domains, including an explicitly observed empty table. */
  complete: number;
  total: number;
  items: CoverageItem[];
};

function cell(key: CoverageItem["key"], state: CoverageItem["state"], detail: string): CoverageItem {
  return { key, label: labels[key], state, stateLabel: states[state], detail };
}
function known(v: unknown) {
  if (typeof v === "number") return Number.isFinite(v);
  return typeof v === "string" && !!v.trim() && !/^(?:—|-|미확인|unknown|n\/a|code .+)$/i.test(v.trim());
}
type Fields = [string, unknown][];
function fields(key: CoverageItem["key"], entries: Fields) {
  const absent = entries.filter(([, v]) => !known(v)).map(([k]) => k);
  return cell(key, !absent.length ? "present" : absent.length === entries.length ? "missing" : "partial",
    absent.length ? absent.join(" · ") + " 미확인" : entries.map(([k]) => k).join(" · "));
}
function haCoverage(d: Device) {
  const facts = d.alteon;
  if (!facts) return cell("ha", "missing", "HA 요약 및 가상 라우터 미수집");
  const routers = facts.vrrp;
  // INIT and NONE are measured summaries. Neither establishes a HA role or a peer.
  if (!known(facts.switchState) || !known(facts.vrrpState) || !Array.isArray(routers)) {
    const hasAny = known(facts.switchState) || known(facts.vrrpState) || Array.isArray(routers);
    return cell("ha", hasAny ? "partial" : "missing", "Switch HA · VRRP 요약 또는 라우터 정보 누락");
  }
  if (!routers.length) return cell("ha", "empty", "HA 요약 확인 · 가상 라우터 0개");
  if (routers.some(r => !known(r.index) || !known(r.state)) ||
      new Set(routers.map(r => r.index.trim())).size !== routers.length)
    return cell("ha", "partial", "가상 라우터 식별자 또는 상태 확인 필요");
  return cell("ha", "present", "HA 요약 확인 · 가상 라우터 " + routers.length + "개");
}

function network<T>(key: CoverageItem["key"], table: { total: number; rows: T[] } | undefined,
    valid: (row: T) => boolean, summaryTotal?: number) {
  if (!table) return summaryTotal == null
    ? cell(key, "missing", "상세 표 미수집")
    : cell(key, "partial", "요약 " + summaryTotal + "건 · 상세 표 미수집");
  const n = table.rows.length;
  if (n > table.total || (summaryTotal != null && summaryTotal !== table.total))
    return cell(key, "partial", "상세 표와 전체 행 수 불일치");
  if (n < table.total) return cell(key, "truncated", n + " / " + table.total + "건 표시");
  if (!n) return cell(key, "empty", "반환된 행 0건");
  const missing = table.rows.filter(row => !valid(row)).length;
  return missing ? cell(key, "partial", n + "건 중 " + missing + "건에 필수 항목 누락")
    : cell(key, "present", n + "건");
}

function mapping(services: Service[], members: Member[], ambiguous: boolean) {
  const vs = services.filter(s => known(s.vip) && s.port > 0 && known(s.protocol) && known(s.group));
  const vip = new Set(services.map(s => s.vip).filter(known)).size;
  const ips = new Set(members.map(m => m.ip).filter(known)).size;
  const svcText = "VIP " + vip + "개 · 서비스 " + services.length + "개";
  const service = ambiguous ? cell("services", "partial", "서비스 식별자 누락 또는 중복")
    : cell("services", !services.length ? "empty" : vs.length === services.length ? "present" : "partial",
      svcText + (vs.length < services.length ? " · VIP·포트·프로토콜·그룹 확인 필요" : ""));
  if (ambiguous) return [service, cell("members", "partial", "서비스 연결 관계 확인 필요")];
  if (!members.length) return [service, cell("members", "empty", "매핑된 멤버 0건")];
  const missing = members.filter(m => !known(m.ip) || !(m.port > 0) || !known(m.realAdmin) ||
    ![0,1].includes(m.enabled) || !["up","down"].includes(m.health) ||
    !known(m.check) || !known(m.runtimeCheck)).length;
  const mappingText = "Real IP " + ips + "개 · 멤버 " + members.length + "건";
  return [service, cell("members", missing ? "partial" : "present", mappingText +
    (missing ? " · 미확인 항목이 있는 멤버 " + missing + "건" : ""))];
}

/** Pure comparison of web snapshots returned for this viewer. No connection check or role inference. */
export function collectionCoverage(state: Input, now = Date.now()): CollectionCoverage[] {
  const account = state.account;
  if (state.preview || (account && (!account.active || account.demo))) return [];
  const allowed = new Set(account?.scope?.devices ?? []);
  const ids = new Set<string>(), duplicates = new Set<string>();
  for (const d of state.devices) {
    if (ids.has(d.id)) duplicates.add(d.id);
    ids.add(d.id);
  }
  const devices = state.devices.filter(d => d.vendor === "Alteon" && !d.restricted &&
    (d.source === "live" || d.source === "inventory") && d.id && !duplicates.has(d.id) &&
    (!account || account.role === "owner" || account.scope?.all || allowed.has(d.id)));
  const serviceIds = new Set<string>(), conflicts = new Set<string>();
  const byDevice = new Map<string, Service[]>(), byService = new Map<string, Member[]>();
  for (const service of state.services) {
    if (!service.id || serviceIds.has(service.id)) conflicts.add(service.id);
    serviceIds.add(service.id);
    if (!byDevice.has(service.deviceId)) byDevice.set(service.deviceId, []);
    byDevice.get(service.deviceId)!.push(service);
  }
  for (const member of state.members) {
    if (conflicts.has(member.serviceId)) continue;
    if (!byService.has(member.serviceId)) byService.set(member.serviceId, []);
    byService.get(member.serviceId)!.push(member);
  }
  return devices.map((device): CollectionCoverage => {
    const live = device.source === "live";
    const stamp = Date.parse(device.checkedAt ?? "");
    const checkedAt = live && Number.isFinite(stamp) ? device.checkedAt! : null;
    const status = device.error || device.status === "offline" ? "error" : !live ? "pending" :
      !checkedAt || device.stale || device.status !== "healthy" || stamp > now || now - stamp > 300_000
        ? "stale" : "fresh";
    const f = device.alteon, net = f?.network;
    const services = byDevice.get(device.id) ?? [];
    const members = services.flatMap(s => byService.get(s.id) ?? []);
    const items = !live ? (Object.keys(labels) as CoverageItem["key"][]).map(k => cell(k, "missing", "웹 저장본 없음")) : [
      fields("system", [["호스트명",f?.hostname],["모델",f?.model],["OS",device.software?.version],["가동 시간",f?.uptime]]),
      haCoverage(device),
      ...mapping(services, members, services.some(s => conflicts.has(s.id))),
      fields("performance", [["CPU",device.cpu],["메모리",f?.memory],["세션",f?.sessions],["CPS",f?.cps],["처리량",f?.throughput]]),
      network("ports", net?.ports, x => known(x.id) && known(x.link), f?.ports?.total),
      network("interfaces", net?.interfaces, x => [x.id,x.address,x.mask,x.vlan,x.status].every(known), f?.interfaces?.total),
      network("vlans", net?.vlans, x => known(x.id) && known(x.status)),
      network("routes", net?.routes, x => [x.destination,x.mask,x.gateway,x.interface].every(known)),
      network("certificates", net?.certificates, x => known(x.type) && known(x.expires)),
    ];
    const complete = items.filter(c => c.state === "present" || c.state === "empty").length;
    return { device, checkedAt, status, statusLabel: statuses[status], complete, total: items.length, items };
  });
}
