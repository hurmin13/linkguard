import type { Account, Device, Member, Service } from "./types";

type Scope = "group" | "real";
// Relay snapshots use short IDs and do not carry the web revision/device ID.
type Path = Pick<Service, "id" | "name" | "vip" | "port" | "protocol" | "group" |
  "algorithm" | "persistence" | "snat">;
type Real = Pick<Member, "id" | "serviceId" | "name" | "ip" | "port" | "enabled" |
  "realAdmin" | "operReal" | "groupRuntime" | "blocked" | "health" | "check">;
type Snapshot = { services: Path[]; members: Real[] };
type Job = {
  scope: Scope; member: string; service: string; enabled: number; expected: number;
  affected: string[]; group: string; real: string; ip: string; realPort: number;
};

const bit = (n: number) => n === 0 || n === 1;
const flag = (s?: string) => s === "ENA" ? 1 : s === "DIS" ? 0 : -1;
const state = (m: Real, scope: Scope) =>
  scope === "real" ? flag(m.operReal) : scope === "group" && bit(m.enabled) ? m.enabled : -1;
const valid = (s?: string) => !!s && /^[a-zA-Z0-9_.:-]{1,128}$/.test(s) &&
  !/^(?:\.|\.\.|-|unknown)$/i.test(s);
const port = (p: number) => Number.isInteger(p) && p > 0 && p <= 65535;
const samePath = (a: Path, b: Path) => a.id === b.id && a.name === b.name &&
  a.vip === b.vip && a.port === b.port && a.protocol === b.protocol && a.group === b.group &&
  a.algorithm === b.algorithm && a.persistence === b.persistence && a.snat === b.snat;
const sameReal = (a: Real, b: Real) => a.id === b.id && a.serviceId === b.serviceId &&
  a.name === b.name && a.ip === b.ip && a.port === b.port;

// Accept canonical IPv4 or normalize literal IPv6 for collision checks only.
// Exact ID and address strings must still match for changes and readback.
function address(ip: string) {
  if (/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(ip) &&
      ip.split(".").every(v => Number(v) <= 255)) {
    const first = Number(ip.split(".")[0]);
    return ip !== "0.0.0.0" && (first < 224 || first > 239) ? ip : "";
  }
  if (ip?.includes(":") && /^[\da-f:]+$/i.test(ip)) {
    try {
      const host = new URL("http://[" + ip + "]/").hostname;
      if (host !== "[::]" && !host.startsWith("[::ffff:") && !host.startsWith("[ff")) return host;
    } catch { /* Invalid literal. */ }
  }
  return "";
}

export function activeAlteon(d: Pick<Device,"haRole"|"alteon">) {
  const a = d.alteon;
  if (d.haRole !== "Active" || a?.switchState?.trim().toLowerCase() !== "active" ||
      a.vrrpState?.trim().toLowerCase() !== "active" || !a.vrrp?.length) return false;
  const ids = new Set<string>();
  for (const v of a.vrrp) {
    if (!valid(v.index) || v.state !== "master") return false;
    const id = v.index.replace(/^0+(?=\d)/, "");
    if (ids.has(id)) return false;
    ids.add(id);
  }
  return true;
}

// A group is one membership list even when projected onto multiple VIPs.
// Keep the projections for previews, but never authorize a partial mapping.
function inspect<S extends Path, M extends Real>(
  services: S[], members: M[], target: Real, group: string | undefined, scope: Scope, prefix: string,
) {
  const paths = new Map(services.map(s => [s.id, s]));
  const reals = new Map(members.map(m => [m.id, m]));
  const byPath = new Map<string, Map<string, M>>();
  const byName = new Map<string, M>();
  const groups = new Map<string, string>();
  const affected: string[] = [];
  const rows: {service: S; member: M; alternatives: number}[] = [];
  const idOK = (id: string) => id.startsWith(prefix) && valid(id.slice(prefix.length));
  const targetIP = address(target.ip);
  let complete = paths.size === services.length && reals.size === members.length &&
    (scope === "group" || scope === "real") && valid(group);
  let admin = true;
  for (const m of members) {
    const same = byName.get(m.name);
    const pool = byPath.get(m.serviceId) ?? new Map<string, M>();
    if (!idOK(m.id) || !paths.has(m.serviceId) || !valid(m.name) || !address(m.ip) ||
        (address(m.ip) === targetIP) !== (m.name === target.name) ||
        !port(m.port) || pool.has(m.name) || (same && same.ip !== m.ip)) complete = false;
    if (!bit(m.enabled) || flag(m.realAdmin) < 0 || flag(m.operReal) < 0 ||
        !["running", "failed", "disabled", "overloaded"].includes(m.groupRuntime ?? "") ||
        (same && (same.realAdmin !== m.realAdmin || same.operReal !== m.operReal))) admin = false;
    byName.set(m.name, m);
    pool.set(m.name, m);
    byPath.set(m.serviceId, pool);
  }
  for (const s of paths.values()) {
    if (!idOK(s.id) || !valid(s.group) || !address(s.vip) || !port(s.port) ||
        !["UDP", "TCP", "TCP/UDP", "Stateless"].includes(s.protocol))
      complete = false;
    const pool = byPath.get(s.id);
    const peers = [...(pool?.values() ?? [])];
    // Real Port and Health may differ between services sharing a group.
    const signature = JSON.stringify(peers.map(m => [m.name, m.ip, m.enabled]).sort(
      (a, b) => String(a[0]) < String(b[0]) ? -1 : 1));
    const key = s.group ?? "";
    if (groups.has(key) && groups.get(key) !== signature) complete = false;
    groups.set(key, signature);
    const row = pool?.get(target.name);
    if (scope === "group" ? s.group !== group : !row) continue;
    affected.push(s.id);
    if (!row || row.ip !== target.ip) {
      complete = false;
      continue;
    }
    if (row.realAdmin !== "ENA" || (scope === "group" && row.operReal !== "ENA")) admin = false;
    const others = peers.filter(m => m.id !== row.id && m.name !== target.name && address(m.ip) !== targetIP);
    const alternatives = new Set(others.filter(m =>
      m.enabled === 1 && m.operReal === "ENA" && m.realAdmin === "ENA" &&
      m.groupRuntime === "running" && m.health === "up" && !m.blocked && port(m.port)
    ).map(m => address(m.ip)));
    alternatives.delete("");
    const unknown = others.some(m => flag(m.operReal) < 0 || !m.groupRuntime);
    rows.push({ service: s, member: row, alternatives: unknown ? -1 : alternatives.size });
  }
  if (!rows.some(r => sameReal(r.member, target))) complete = false;
  return { paths, reals, complete, admin, affected: affected.sort(), rows };
}

export function controlPlan(
  d: Device, s: Service, m: Member, services: Service[], members: Member[],
  scope: Scope, account: Account, now = Date.now(),
) {
  const prefix = d.id + "/";
  const local = services.filter(x => x.deviceId === d.id || x.id.startsWith(prefix));
  const graph = inspect(local, members.filter(x => x.id.startsWith(prefix) ||
    x.serviceId.startsWith(prefix)), m, s.group, scope, prefix);
  const { rows, affected } = graph;
  const expected = state(m, scope);
  const desired = bit(expected) ? 1 - expected : -1;
  const blockers: string[] = [];
  const rights = account.active === 1 && account.demo === 0 && (account.role === "owner" ||
    (account.role === "operator" && (account.scope.all || account.scope.devices.includes(d.id))));
  if (!rights || d.restricted) blockers.push("장비 전체와 모든 영향 서비스에 대한 제어 권한이 필요합니다.");
  if (d.vendor !== "Alteon" || d.source !== "live" || d.paired !== true || d.port !== 443 ||
      d.writable !== true || d.alteon?.control !== "approved-v1")
    blockers.push("승인된 Alteon 제어 모드로 다시 수집해야 합니다.");
  const age = now - Date.parse(d.checkedAt ?? "");
  if (d.status !== "healthy" || d.error || d.stale || !Number.isFinite(age) || age < 0 || age > 300_000)
    blockers.push("최근 5분 이내의 정상 수집이 필요합니다.");
  if (d.busy) blockers.push("장비 작업이 진행 중입니다.");
  if (!activeAlteon(d)) blockers.push("HA 두 요약이 Active이고 모든 VRRP 라우터가 master여야 합니다.");
  const path = graph.paths.get(s.id), row = graph.reals.get(m.id);
  if (!graph.complete || local.some(x => x.deviceId !== d.id) ||
      s.deviceId !== d.id || s.id !== m.serviceId || !path || !samePath(path, s) ||
      !row || !sameReal(row, m) || row.revision !== m.revision || row.enabled !== m.enabled ||
      row.realAdmin !== m.realAdmin || row.operReal !== m.operReal || row.blocked !== m.blocked ||
      row.health !== m.health || row.groupRuntime !== m.groupRuntime ||
      rows.some(r => r.member.revision !== m.revision))
    blockers.push("장비·서비스·그룹·Real 매핑이 누락되거나 일치하지 않습니다.");
  if (!graph.admin || expected < 0 || rows.some(r => state(r.member, scope) !== expected))
    blockers.push("그룹 또는 Real의 후보·운영 관리 상태가 미확인 또는 불일치입니다.");
  if (rows.some(r => r.member.blocked)) blockers.push("영향 서비스에 제어가 잠긴 멤버가 있습니다.");
  if (desired === 0 && rows.some(r => r.alternatives < 1))
    blockers.push("모든 영향 서비스에 다른 IP의 정상 활성 서버가 있어야 DIS할 수 있습니다.");
  return { allowed: blockers.length === 0, blockers, affected, expected, desired, rows };
}

/** Validate complete short-ID snapshots, not just the selected member. */
export function controlReadback(before: Snapshot, after: Snapshot, job: Job): boolean {
  if (!bit(job.expected) || job.enabled !== 1 - job.expected || !Array.isArray(job.affected) ||
      before.services.length !== after.services.length || before.members.length !== after.members.length)
    return false;
  const selected = before.members.find(m => m.id === job.member);
  if (!selected || selected.serviceId !== job.service || selected.ip !== job.ip ||
      selected.name !== job.real || selected.port !== job.realPort ||
      !before.services.some(s => s.id === job.service && s.group === job.group)) return false;
  const graph = (snapshot: Snapshot) =>
    inspect(snapshot.services, snapshot.members, selected, job.group, job.scope, "");
  const pre = graph(before), post = graph(after);
  for (const g of [pre, post]) {
    if (!g.complete || !g.admin || g.rows.some(r => r.member.blocked ||
        (job.enabled === 0 && r.alternatives < 1)) || g.affected.length !== job.affected.length ||
        g.affected.some((id, i) => job.affected[i] !== id)) return false;
  }
  for (const s of before.services) {
    const next = post.paths.get(s.id);
    if (!next || !samePath(s, next)) return false;
  }
  const targets = new Set(pre.rows.map(r => r.member.id));
  for (const m of before.members) {
    const next = post.reals.get(m.id);
    if (!next || !sameReal(m, next) || m.realAdmin !== next.realAdmin ||
        m.check !== next.check || m.blocked !== next.blocked) return false;
    const target = targets.has(m.id);
    if (target && (state(m, job.scope) !== job.expected || state(next, job.scope) !== job.enabled))
      return false;
    if ((!target || job.scope !== "group") && m.enabled !== next.enabled) return false;
    if ((!target || job.scope !== "real") && m.operReal !== next.operReal) return false;
  }
  return true;
}
