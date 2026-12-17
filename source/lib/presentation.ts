import { samples } from "./samples";
import { deviceHealth } from "./device-health";
import { canOperate, canViewDevice, canViewService, validScope } from "./policy";
import { isUp, isDown } from "./operations";
import type { Account, Audit, Device, Member, Scope, Service, State } from "./types";

// Pure, browser-local rehearsal. The path names mirror the console's forms,
// but no request, storage, identity provider or device adapter is involved.
const ownerId = "show-owner";
const iso = (time: number) => new Date(time).toISOString();
const all = (): Scope => ({ all: true, devices: [], services: [] });
const options = (accounts: Account[]) => accounts.filter(a => a.role !== "owner" && a.active);
const num = (n: number) => Math.round(n * 100) / 100;

function users(): Account[] {
  return [
    { id: ownerId, name: "총괄 관리자", email: "admin@example.test", role: "owner",
      scope: all(), active: 1, demo: 0 },
    { id: "show-operator", name: "서울 DC 운영자", email: "seoul@example.test", role: "operator",
      scope: { all: false, devices: ["d1", "d2", "d3", "d4"], services: [] }, active: 1, demo: 1 },
    { id: "show-service", name: "고객 포털 담당자", email: "portal@example.test", role: "operator",
      scope: { all: false, devices: [], services: ["s1"] }, active: 1, demo: 1 },
    { id: "show-viewer", name: "통합 관제 조회자", email: "viewer@example.test", role: "viewer",
      scope: all(), active: 1, demo: 1 },
  ];
}

type Log = Pick<Audit, "action" | "target" | "reason"> &
  Partial<Pick<Audit, "deviceId" | "serviceId" | "memberId" | "before" | "after">>;

function log(state: State, actor: Account, now: number, entry: Log) {
  const n = Number(state.audits[0]?.id.split("-").at(-1) || 0) + 1;
  state.audits.unshift({
    id: "show-log-" + n, at: iso(now), actor: actor.name, actorId: actor.id,
    effectiveRole: actor.role, result: "success", deviceId: null, serviceId: null,
    memberId: null, before: null, after: null, ...entry,
  });
  if (state.audits.length > 500) state.audits.pop();
}

// Never populate device.f5 or device.alteon. In the console those fields
// select the live device approval dialogs rather than the local switches.
function describe(d: Device, s: Service, members: Member[]) {
  const stem = members[0].name.replace(/-app-\d+$/, "").replaceAll("-", "_");
  const monitor = s.protocol.toLowerCase();
  s.group = (d.vendor === "F5" ? "/Common/pool_" : "group_") + stem + "_" + s.port;
  if (d.vendor === "F5") {
    s.f5PoolSize = members.length;
    s.f5Monitor = "/Common/" + monitor;
    for (const m of members) {
      m.f5Path = "/Common/" + m.name + ":" + m.port;
      m.f5Session = m.enabled ? "user-enabled" : "user-disabled";
      m.f5State = m.health;
    }
  } else if (d.vendor === "Alteon") {
    for (const m of members) {
      m.realAdmin = m.operReal = m.enabled ? "ENA" : "DIS";
      m.groupRuntime = m.enabled ? (m.health === "up" ? "running" : "failed") : "disabled";
      m.check = m.runtimeCheck = monitor;
    }
  }
}

// Model a steady load after draining. A disabled member can still pass its
// health check. Its share goes to the other available members in that service.
function snapshot(state: State, d: Device, now: number, seed = false) {
  const services = state.services.filter(s => s.deviceId === d.id);
  const groups = services.map(s => state.members.filter(m => m.serviceId === s.id));
  const members = groups.flat();
  const up = members.filter(isUp).length, down = members.filter(isDown).length;
  const mbps = d.throughput * 1000;
  const rx = num(mbps * 0.27), tx = num(mbps - rx);
  // Rounded cumulative shares keep device, VIP and member counters in sync.
  services.forEach((s, i) => {
    const n = services.length;
    const share = (total: number) => Math.round((i + 1) * total / n) - Math.round(i * total / n);
    const active = groups[i].filter(isUp);
    s.current = active.length ? share(d.connections) : 0;
    s.rx = share(rx * 100) / 100;
    s.tx = share(tx * 100) / 100;
    for (const m of groups[i]) m.sessions = 0;
    const total = s.current;
    active.forEach((m, index) => {
      m.sessions = Math.round((index + 1) * total / active.length) - Math.round(index * total / active.length);
    });
  });
  d.lastSeen = d.checkedAt = iso(now);
  const history = d.history ?? [];
  const current = { at: iso(now), up, down, role: d.haRole, cpu: d.cpu, sessions: d.connections, rx, tx };
  if (seed) {
    for (let i = 23; i > 0; i--) {
      const trend = 0.88 + 0.12 * Math.sin(i / 3 + d.connections) + 0.05 * Math.cos(i * 2);
      history.push({ ...current, at: iso(now - i * 60_000),
        cpu: Math.min(100, Math.round((d.cpu ?? 0) * trend)),
        sessions: Math.round(d.connections * trend), rx: num(rx * trend), tx: num(tx * trend) });
    }
  }
  if (history.at(-1)?.at === current.at) history.pop();
  d.history = [...history, current].slice(-60);
}

export function createShow(now = Date.now()): State {
  const { ds, ss, ms } = samples(iso(now));
  const accounts = users();
  const state: State = {
    account: accounts[0], accounts, actualName: accounts[0].name, isOwner: true,
    preview: false, previewOptions: options(accounts), mode: "demo", fetchedAt: iso(now),
    devices: ds, services: ss, members: ms, audits: [],
  };
  for (const d of state.devices) {
    if (d.vendor === "F5") d.version = "TMOS 17.5.1.3";
    if (d.id === "d5") d.cpu = 84;
    for (const s of state.services.filter(s => s.deviceId === d.id))
      describe(d, s, state.members.filter(m => m.serviceId === s.id));
    if (d.status === "offline") {
      d.cpu = null;
      d.error = "데모 관리 연결이 끊겼습니다. 다시 수집하면 복구됩니다.";
      d.lastSeen = iso(now - 12 * 60_000);
      d.history = [];
    } else snapshot(state, d, now, true);
  }
  log(state, accounts[0], now - 45 * 60_000, {
    action: "구성 백업", deviceId: "d3", target: ds[2].name, reason: "데모 정기 백업",
  });
  log(state, accounts[1], now - 18 * 60_000, {
    action: "서버 DIS", target: "file-app-03 (172.16.3.23:8443)", reason: "파일 서버 정기 점검",
    deviceId: "d1", serviceId: "s3", memberId: "m3-3", before: "ENA", after: "DIS",
  });
  log(state, accounts[0], now - 2 * 60_000, {
    action: "데모 수집", deviceId: "d1", target: ds[0].name, reason: "고객 포털 상태 확인",
  });
  return state;
}

function actorFor(state: State, id: string) {
  if (state.mode !== "demo" || state.preview || state.account.id !== ownerId ||
      state.devices.some(d => d.source !== "demo"))
    throw new Error("발표용 데모 원본에서만 사용할 수 있습니다.");
  const account = state.accounts.find(a => a.id === id && a.active && a.id.startsWith("show-"));
  if (!account) throw new Error("활성화된 데모 계정을 선택하세요.");
  return account;
}

export function viewShow(state: State, accountID = ""): State {
  const account = actorFor(state, accountID || ownerId);
  if (account.role === "owner") return state;
  const services = state.services.filter(s => canViewService(account, s));
  const ids = new Set(services.map(s => s.id));
  const parents = new Set(services.map(s => s.deviceId));
  const devices = state.devices
    .filter(d => canViewDevice(account, d.id) || parents.has(d.id))
    .map(d => canViewDevice(account, d.id) ? d : {
      ...d, cpu: null, connections: 0, throughput: 0, version: "미확인", restricted: true,
      hardware: undefined, alteon: undefined, f5: undefined,
      history: [], software: undefined, writable: false, error: "", note: "",
    });
  return { ...state, account, preview: true, accounts: [], services, devices,
    members: state.members.filter(m => ids.has(m.serviceId)),
    audits: state.audits.filter(a => a.serviceId ? ids.has(a.serviceId)
      : a.deviceId && canViewDevice(account, a.deviceId)),
  };
}

type Input = Record<string, unknown>;
function field(value: unknown, max = 80) {
  if (typeof value !== "string" || !value.trim() || value.trim().length > max)
    throw new Error("필수 항목과 입력 길이를 확인하세요.");
  return value.trim();
}

function register(state: State, b: Input, now: number) {
  const name = field(b.name), vendor = field(b.vendor), mgmtIp = field(b.mgmtIp).toLowerCase();
  if (!["F5", "Alteon", "A10", "NetScaler", "기타"].includes(vendor))
    throw new Error("벤더를 확인하세요.");
  if (!/^[a-z0-9]+(?:[.-][a-z0-9]+)*$/.test(mgmtIp) ||
      (/^[0-9.]+$/.test(mgmtIp) && (mgmtIp.split(".").length !== 4 ||
       mgmtIp.split(".").some(p => Number(p) > 255 || String(Number(p)) !== p))))
    throw new Error("관리 IPv4 또는 DNS 이름을 확인하세요.");
  if (state.devices.some(d => d.name.toLowerCase() === name.toLowerCase() || d.mgmtIp === mgmtIp))
    throw new Error("동일한 이름 또는 관리 주소의 장비가 있습니다.");
  const device: Device = {
    id: "d" + (state.devices.length + 1), name, vendor, mgmtIp, model: field(b.model),
    organization: field(b.organization), zone: field(b.zone), version: "미확인",
    haRole: "미확인", status: "pending", cpu: null, connections: 0, throughput: 0,
    source: "demo", lastSeen: iso(now), history: [],
  };
  state.devices.push(device);
  return device;
}

function collect(state: State, d: Device, now: number) {
  if (d.status === "pending") {
    const n = state.devices.indexOf(d) + 1;
    const versions: Record<string, string> = {
      F5: "TMOS 17.5.1.3", Alteon: "AlteonOS 33.0.15.0", A10: "ACOS 6.0", NetScaler: "NetScaler 14.1",
    };
    d.version = versions[d.vendor] ?? "데모 OS";
    d.haRole = "Standalone";
    d.connections = 1460;
    d.throughput = 0.18;
    d.cpu = 16;
    const subnet = Math.floor(n / 250) + "." + n % 250;
    const s: Service = {
      id: "show-s" + n, deviceId: d.id, name: d.name + " 웹 서비스",
      vip: "10.250." + subnet, port: 443, protocol: "HTTPS",
      algorithm: "Round robin", persistence: "None", snat: "Auto",
    };
    const members = [1, 2].map(j => ({
      id: "show-m" + n + "-" + j, serviceId: s.id, name: "web-" + n + "-app-0" + j,
      ip: "10." + (250 + j) + "." + subnet, port: 8443, enabled: 1,
      health: "up", sessions: 0, revision: 1,
    }));
    describe(d, s, members);
    state.services.push(s);
    state.members.push(...members);
  } else {
    const phase = Math.floor(now / 1000) + state.devices.indexOf(d);
    const ratio = 1 + 0.035 * Math.cos(phase);
    d.cpu = Math.min(96, Math.max(3, (d.cpu ?? 8) + Math.round(3 * Math.sin(phase))));
    d.connections = Math.round(d.connections * ratio);
    d.throughput = num(d.throughput * ratio);
  }
  delete d.error;
  d.status = "healthy";
  const health = deviceHealth(d);
  if ((d.cpu ?? 0) >= 80 || health?.supplies.some(s => s.status === "fault") ||
      health?.temperatures.some(t => t.status === "warning" || t.status === "critical")) {
    d.status = "warning";
  }
  snapshot(state, d, now);
}

function saveAccount(state: State, b: Input): Log {
  const name = field(b.name, 60), email = field(b.email, 150).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || (b.role !== "operator" && b.role !== "viewer") ||
      !validScope(b.scope) || typeof b.active !== "boolean")
    throw new Error("계정 정보와 권한 범위를 확인해 주세요.");
  const old = state.accounts.find(a => a.id === b.id);
  if (b.id && !old) throw new Error("계정을 찾을 수 없습니다.");
  if (old?.role === "owner") throw new Error("총괄 관리자 계정은 변경할 수 없습니다.");
  if (old && email !== old.email) throw new Error("등록된 계정의 이메일은 변경할 수 없습니다.");
  if (state.accounts.some(a => a.email === email && a !== old)) throw new Error("이미 등록된 이메일입니다.");
  const scope = b.scope.all ? all() : { all: false, devices: [...new Set(b.scope.devices)],
    services: [...new Set(b.scope.services)] };
  if (!scope.all && !scope.devices.length && !scope.services.length)
    throw new Error("장비나 서비스를 하나 이상 선택해 주세요.");
  if (scope.devices.some(id => !state.devices.some(d => d.id === id)) ||
      scope.services.some(id => !state.services.some(s => s.id === id)))
    throw new Error("존재하지 않는 장비 또는 서비스입니다.");
  const a: Account = { id: old?.id ?? "show-account-" + (state.accounts.length + 1),
    role: b.role, name, email, scope, active: Number(b.active), demo: 1 };
  if (old) state.accounts[state.accounts.indexOf(old)] = a;
  else state.accounts.push(a);
  state.previewOptions = options(state.accounts);
  const summary = ({ active, role, scope }: Account) => JSON.stringify({ active, role, scope });
  return { action: old ? "계정 권한 수정" : "계정 등록", target: email,
    before: old ? summary(old) : null, after: summary(a), reason: "데모 계정 및 접근 범위 설정" };
}

function toggle(state: State, actor: Account, b: Input, now: number): Log {
  const m = state.members.find(m => m.id === b.id);
  const s = state.services.find(s => s.id === m?.serviceId);
  const d = state.devices.find(d => d.id === s?.deviceId);
  if (!m || !s || !d || !canOperate(actor, s)) throw new Error("이 서버의 제어 권한이 없습니다.");
  if (!["healthy", "warning"].includes(d.status) || !["Active", "Standalone"].includes(d.haRole))
    throw new Error("연결된 Active 또는 Standalone 장비에서만 변경할 수 있습니다.");
  if (m.revision !== b.revision) throw new Error("상태가 변경되었습니다. 다시 확인하세요.");
  if (typeof b.enabled !== "boolean" || Number(b.enabled) === m.enabled)
    throw new Error("변경할 관리 상태를 확인하세요.");
  const reason = field(b.reason, 300);
  if (reason.length < 2) throw new Error("작업 사유를 두 글자 이상 입력하세요.");
  const peers = state.members.filter(x => x.serviceId === s.id);
  if (!b.enabled && !peers.some(x => x.id !== m.id && x.ip !== m.ip && isUp(x)))
    throw new Error("마지막 정상 서버를 보호합니다. 다른 정상 활성 서버가 없어 DIS할 수 없습니다.");
  m.enabled = Number(b.enabled);
  m.revision++;
  describe(d, s, peers);
  snapshot(state, d, now);
  const after = b.enabled ? "ENA" : "DIS";
  return { action: "서버 " + after, target: m.name + " (" + m.ip + ":" + m.port + ")",
    deviceId: d.id, serviceId: s.id, memberId: m.id, before: b.enabled ? "DIS" : "ENA", after, reason };
}

export function changeShow(state: State, path: string, body: unknown, account: Account, now = Date.now()) {
  const actor = actorFor(state, account.id);
  const next = structuredClone(state);
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("요청 항목을 확인하세요.");
  const b = body as Input;
  const owner = actor.role === "owner";
  let message = "";
  if (path === "/api/members") {
    const entry = toggle(next, actor, b, now);
    log(next, actor, now, entry);
    message = entry.target + " 멤버를 " + entry.after + "로 변경했습니다.";
  } else if (path === "/demo/log") {
    const serviceId = b.serviceId == null ? null : field(b.serviceId);
    const service = next.services.find(s => s.id === serviceId);
    const deviceId = b.deviceId == null ? service?.deviceId ?? null : field(b.deviceId);
    if (serviceId) {
      if (!service || service.deviceId !== deviceId || !canViewService(actor, service))
        throw new Error("서비스 조회 범위를 확인하세요.");
    } else if (deviceId && (!next.devices.some(d => d.id === deviceId) || !canViewDevice(actor, deviceId))) {
      throw new Error("장비 조회 범위를 확인하세요.");
    }
    log(next, actor, now, { action: field(b.action), target: field(b.target, 300), deviceId, serviceId,
      reason: b.reason ? field(b.reason, 500) : "발표용 데모",
      before: b.before == null ? null : String(b.before).slice(0, 1000),
      after: b.after == null ? null : String(b.after).slice(0, 1000) });
    message = "데모 이력에 기록했습니다.";
  } else if (!owner) {
    throw new Error("총괄 관리자만 가능합니다.");
  } else if (path === "/api/devices") {
    const d = register(next, b, now);
    log(next, actor, now, { action: "장비 등록", target: d.name, deviceId: d.id, reason: "데모 장비 추가" });
    message = d.name + " 데모 장비를 등록했습니다.";
  } else if (path === "/api/accounts") {
    const entry = saveAccount(next, b);
    log(next, actor, now, entry);
    message = "데모 " + entry.action + "을 완료했습니다.";
  } else if (path === "/demo/collect") {
    const devices = next.devices.filter(d => b.deviceId == null || d.id === b.deviceId);
    if (!devices.length) throw new Error("수집 대상을 확인하세요.");
    for (const d of devices) collect(next, d, now);
    log(next, actor, now, { action: "데모 수집", reason: "장비 및 서비스 상태 갱신",
      target: devices.length === 1 ? devices[0].name : "전체 장비 " + devices.length + "대",
      deviceId: devices.length === 1 ? devices[0].id : null });
    message = "데모 장비 " + devices.length + "대 수집을 완료했습니다.";
  } else throw new Error("데모에서 지원하지 않는 요청입니다.");
  next.fetchedAt = iso(now);
  return { next, message };
}
