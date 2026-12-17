import type { Account, Device, Member, Service } from "./types";

type Virtual = Pick<Service, "id" | "name" | "vip" | "port" | "protocol" | "group" |
  "algorithm" | "persistence" | "snat" | "f5Policy" | "f5PoolSize" | "f5Monitor">;
type Node = Pick<Member, "id" | "serviceId" | "name" | "ip" | "port" | "health" |
  "enabled" | "blocked" | "f5Path" | "f5Session" | "f5State" | "f5Ephemeral">;
type Snapshot = Pick<Device, "haRole" | "f5"> & { services: Virtual[]; members: Node[] };
type Job = {
  service: string; member: string; pool: string; fullPath: string;
  ip: string; realPort: number; expected: number; enabled: number; affected: string[];
};

const bit = (v: number) => v === 0 || v === 1;
const port = (v: number) => Number.isInteger(v) && v >= 1 && v <= 65535;
const role = (v: string) => v === "Active" || v === "Standalone";
const session = (v?: string) => v === "user-enabled" || v === "monitor-enabled"
  ? 1 : v === "user-disabled" ? 0 : -1;

export function validF5Reason(value: string) {
  return value.length <= 300 && value.trim().length >= 2 && !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value);
}

function completeFacts(f?: Device["f5"]) {
  return f?.kind === "bigip-tenant" && !!f.hostname?.trim() && f.hostname !== "미확인" &&
    Number.isInteger(f.requests) && f.requests > 0 && f.incomplete === 0;
}

// Parse literals locally. Equivalent IPv6 spellings must never count as two
// independent backup servers. No DNS resolution, URL navigation or zone IDs.
export function f5Address(value: string) {
  if (/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(value)) {
    const parts = value.split(".").map(Number);
    if (parts.every(n => n <= 255) && parts.some(n => n !== 0) &&
        (parts[0] < 224 || parts[0] > 239)) return value;
  }
  if (value?.includes(":") && /^[a-f\d:]+$/i.test(value)) {
    try {
      const host = new URL("http://[" + value + "]/").hostname;
      if (host !== "[::]" && !host.startsWith("[ff") && !host.startsWith("[::ffff:")) return host;
    } catch { /* Invalid literal. */ }
  }
  return "";
}

function path(value?: string) {
  if (!value?.startsWith("/")) return false;
  const parts = value.slice(1).split("/");
  return parts.length >= 2 && parts.every(p => p === p.trim() &&
    p !== "." && p !== ".." && /^[a-zA-Z0-9_ .:-]+$/.test(p));
}

function memberPath(m: Node) {
  if (!path(m.f5Path) || !m.name || !port(m.port) || !f5Address(m.ip)) return false;
  const suffix = m.name + (m.name.includes(":") ? "." : ":") + m.port;
  if (!m.f5Path?.endsWith("/" + suffix) || m.name.includes("/") || m.name !== m.name.trim() ||
      m.name === "." || m.name === "..") return false;
  if (m.name.includes(":") || /^\d+\.\d+\.\d+\.\d+$/.test(m.name))
    return f5Address(m.name) === f5Address(m.ip);
  return true;
}

const sameVS = (a: Virtual, b: Virtual) =>
  a.id === b.id && a.name === b.name && a.group === b.group && a.vip === b.vip &&
  a.port === b.port && a.protocol === b.protocol && a.algorithm === b.algorithm &&
  a.persistence === b.persistence && a.snat === b.snat &&
  a.f5PoolSize === b.f5PoolSize && a.f5Policy === b.f5Policy && a.f5Monitor === b.f5Monitor;
const sameNode = (a: Node, b: Node) => a.name === b.name && a.ip === b.ip && a.port === b.port;
const sameMember = (a: Node, b: Node) =>
  sameNode(a, b) && a.id === b.id && a.serviceId === b.serviceId &&
  a.f5Path === b.f5Path && a.f5Ephemeral === b.f5Ephemeral && a.blocked === b.blocked;

// A pool member may appear once per Virtual Server. The same path in a
// different pool is independent. Never use only the selected VS as scope.
function inspect<S extends Virtual, M extends Node>(
  services: S[], members: M[], pool: string | undefined, target: Node,
  prefix: string, enabledFromUnknown = false,
) {
  const vs = new Map(services.map(s => [s.id, s]));
  const nodes = new Map(members.map(m => [m.id, m]));
  const groups = new Map<string, M[]>();
  const rows: { service: S; member: M; alternatives: number }[] = [];
  const affected: string[] = [];
  const validId = (id: string) => id.startsWith(prefix) && /^[\w-]+$/.test(id.slice(prefix.length));
  let mapping = !!pool && path(pool) && vs.size === services.length &&
    nodes.size === members.length && new Set(services.map(s => s.name)).size === services.length;
  let permissions = true, status = true;
  let projection: string | undefined;
  for (const m of members) {
    if (!validId(m.id) || !vs.has(m.serviceId)) mapping = false;
    const list = groups.get(m.serviceId) ?? [];
    list.push(m);
    groups.set(m.serviceId, list);
  }
  for (const s of vs.values()) {
    const peers = groups.get(s.id) ?? [];
    const endpoints = peers.map(m => f5Address(m.ip) + "/" + m.port);
    if (!validId(s.id) || !path(s.name) || !path(s.group) || !f5Address(s.vip) ||
        !port(s.port) || !s.protocol || typeof s.f5Policy !== "boolean" ||
        s.f5PoolSize !== peers.length || peers.some(m => !memberPath(m)) ||
        new Set(peers.map(m => m.f5Path)).size !== peers.length ||
        new Set(endpoints).size !== peers.length) mapping = false;
    if (!pool || s.group !== pool) continue;
    affected.push(s.id);
    if (s.f5Policy !== false) permissions = false;
    // 2.5 read-only records have no path. Allow a name/IP/port preview
    // while keeping the mapping check above mandatory for execution.
    const matches = peers.filter(m => sameNode(m, target) &&
      (!target.f5Path || !m.f5Path || target.f5Path === m.f5Path));
    if (matches.length !== 1) { mapping = false; continue; }
    const row = matches[0];
    const signature = JSON.stringify(peers.map(m =>
      JSON.stringify([m.f5Path, m.name, m.ip, m.port, m.enabled, m.f5Session, m.f5State, m.f5Ephemeral, m.blocked])
    ).sort());
    if (projection !== undefined && projection !== signature) mapping = false;
    projection = signature;
    const backups = new Set<string>();
    let measured = s.f5PoolSize === peers.length;
    for (const m of peers) {
      if (m.f5Ephemeral !== false || m.blocked !== "") permissions = false;
      const normalized = session(m.f5Session);
      const knownHealth = m.f5State === "up" || m.f5State === "down" ||
        (m.f5State === "unknown" && (m.f5Session === "user-disabled" ||
          (enabledFromUnknown && m === row && m.f5Session === "user-enabled")));
      if (!bit(normalized) || m.enabled !== normalized || !knownHealth || m.f5State !== m.health) {
        status = false;
        measured = false;
      }
      if (m !== row && m.enabled === 1 && m.health === "up" && m.f5Ephemeral === false &&
          !m.blocked && f5Address(m.ip) && f5Address(m.ip) !== f5Address(target.ip))
        backups.add(f5Address(m.ip));
    }
    rows.push({ service: s, member: row, alternatives: measured ? backups.size : -1 });
  }
  if (!rows.some(r => sameMember(r.member, target))) mapping = false;
  return { vs, nodes, mapping, permissions, status, rows, affected: affected.sort() };
}

export function f5Plan(
  d: Device, s: Service, m: Member, services: Service[], members: Member[],
  account: Account, now = Date.now(),
) {
  const prefix = d.id + "/";
  const local = services.filter(x => x.deviceId === d.id || x.id.startsWith(prefix));
  const localMembers = members.filter(x => x.id.startsWith(prefix) || x.serviceId.startsWith(prefix));
  const graph = inspect(local, localMembers, s.group, m, prefix);
  const { rows, affected } = graph;
  const expected = bit(m.enabled) ? m.enabled : -1;
  const desired = expected < 0 ? -1 : 1 - expected;
  const blockers: string[] = [];
  const rights = account.active === 1 && account.demo === 0 && (account.role === "owner" ||
    (account.role === "operator" && (account.scope.all || account.scope.devices.includes(d.id))));
  if (!rights || d.restricted) blockers.push("장비 전체와 모든 영향 서비스에 대한 제어 권한이 필요합니다.");
  const label = [d.name, d.model, d.version, d.mgmtIp, d.software?.version, d.f5?.hostname].join(" ");
  if (d.vendor !== "F5" || d.source !== "live" || !d.paired || !d.mgmtIp || d.port !== 443 ||
      /f5[\s_.-]*os|플랫폼[\s_.-]*관리|platform[\s_.-]*(?:mgmt|management)/i.test(label))
    blockers.push("F5OS 관리 주소를 제외한 등록 BIG-IP 장비만 제어할 수 있습니다.");
  if (d.writable !== true || d.f5?.control !== "pool-member-v1" || !completeFacts(d.f5))
    blockers.push("PC의 F5 승인 도우미에서 해당 장비를 연결하고 전체 상태를 다시 수집하세요.");
  const age = now - Date.parse(d.checkedAt ?? "");
  if (d.stale || d.error || d.status !== "healthy" || !Number.isFinite(age) || age < 0 || age > 300_000)
    blockers.push("최근 5분 안에 오류 없이 수집한 결과가 필요합니다.");
  if (d.busy) blockers.push("장비 작업이 진행 중입니다.");
  if (!role(d.haRole)) blockers.push("HA 역할이 Active 또는 Standalone이어야 합니다.");
  const selectedVS = graph.vs.get(s.id), selected = graph.nodes.get(m.id);
  if (!graph.mapping || !selectedVS || !sameVS(selectedVS, s) || s.deviceId !== d.id ||
      local.some(x => x.deviceId !== d.id) || !selected || !sameMember(selected, m) ||
      s.id !== m.serviceId || selected.f5Session !== m.f5Session || selected.f5State !== m.f5State ||
      selected.enabled !== m.enabled || selected.health !== m.health ||
      !Number.isSafeInteger(m.revision) || localMembers.some(x => x.revision !== m.revision))
    blockers.push("가상 서버·Pool·멤버 경로 또는 전체 멤버 구성을 확인할 수 없습니다.");
  if (!graph.permissions)
    blockers.push("iRule·정책, 동적 멤버 또는 제어 잠금 여부를 확인하세요.");
  if (!graph.status || expected < 0 || rows.some(r => r.member.enabled !== expected))
    blockers.push("멤버의 세션 또는 Health가 불명확하거나 강제 중지 상태입니다.");
  if (desired === 0 && rows.some(r => r.alternatives < 1))
    blockers.push("모든 영향 서비스에서 다른 IP의 활성 정상 멤버가 확인되어야 DIS할 수 있습니다.");
  return { allowed: !blockers.length, blockers, affected, expected, desired, rows };
}

export function f5Readback(before: Snapshot, after: Snapshot, job: Job): boolean {
  if (!bit(job.expected) || job.enabled !== 1 - job.expected || !Array.isArray(job.affected) ||
      !role(before.haRole) || before.haRole !== after.haRole ||
      before.f5?.control !== "pool-member-v1" || !completeFacts(before.f5) || !completeFacts(after.f5) ||
      before.f5.hostname !== after.f5?.hostname || before.members.length !== after.members.length ||
      before.services.length !== after.services.length) return false;
  const target = before.members.find(m => m.id === job.member);
  if (!target || target.serviceId !== job.service || target.f5Path !== job.fullPath ||
      target.port !== job.realPort || target.ip !== job.ip || target.enabled !== job.expected ||
      !before.services.some(s => s.id === job.service && s.group === job.pool)) return false;
  const pre = inspect(before.services, before.members, job.pool, target, "");
  const post = inspect(after.services, after.members, job.pool, target, "",
    job.enabled === 1 && target.f5State === "unknown");
  for (const view of [pre, post]) {
    if (!view.mapping || !view.permissions || !view.status ||
        view.affected.length !== job.affected.length || view.affected.some((id, i) => id !== job.affected[i]) ||
        (job.enabled === 0 && view.rows.some(r => r.alternatives < 1))) return false;
  }
  for (const s of before.services) {
    const next = post.vs.get(s.id);
    if (!next || !sameVS(s, next)) return false;
  }
  const changed = new Set(pre.rows.map(r => r.member.id));
  for (const m of before.members) {
    const next = post.nodes.get(m.id);
    if (!next || !sameMember(m, next)) return false;
    if (changed.has(m.id)) {
      if (m.enabled !== job.expected || next.enabled !== job.enabled ||
          next.f5Session !== (job.enabled ? "user-enabled" : "user-disabled")) return false;
    } else if (m.enabled !== next.enabled || m.f5Session !== next.f5Session) return false;
  }
  return true;
}
