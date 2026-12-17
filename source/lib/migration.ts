import type { Device, State } from "./types";
import type { ConfigRow } from "./operations";

export const vendors = ["F5", "Alteon", "A10", "NetScaler"] as const;
export type Vendor = (typeof vendors)[number];
export const names: Record<Vendor, string> = {
  F5: "F5 BIG-IP",
  Alteon: "Radware Alteon",
  A10: "A10 Thunder",
  NetScaler: "NetScaler ADC",
};
export type Backend = { ip: string; port: number; enabled: number };
export type Mapping = {
  name: string;
  vip: string;
  port: number;
  protocol: string;
  pool: string;
  method: string;
  persist: string;
  snat: string;
  members: Backend[];
  flags: string[];
  errors: string[];
};
export type Source = {
  name: string;
  vendor: string;
  at: string;
  items: Mapping[];
  note: string;
  data: string;
};
export const rawMapping = (): Mapping => ({
  name: "",
  vip: "",
  port: 0,
  protocol: "",
  pool: "",
  method: "",
  persist: "",
  snat: "",
  members: [],
  flags: [],
  errors: [],
});
export function address(str: string): [string, number] {
  const m = str.match(/^(?:\[(.+)\]|(.+)):(\d+)$/);
  return m ? [m[1] || m[2], Number(m[3])] : [str, 0];
}
export function fromDevice(
  d: Device,
  state: Pick<State, "services" | "members" | "fetchedAt">,
): Source {
  if (d.restricted) throw Error("장비 전체 조회 권한이 필요합니다.");
  const index = new Map<string, Mapping>();
  for (const s of state.services)
    if (s.deviceId === d.id)
      index.set(s.id, {
        ...rawMapping(),
        name: s.name,
        vip: s.vip,
        port: s.port,
        protocol: s.protocol,
        pool: s.group || "",
        method: s.algorithm,
        persist: s.persistence,
        snat: s.snat,
      });
  for (const m of state.members) {
    const row = index.get(m.serviceId);
    if (!row) continue;
    row.members.push({ ip: m.ip, port: m.port, enabled: m.enabled });
    if (m.blocked && /Forced Offline|동적 멤버/.test(m.blocked))
      row.errors.push("강제 중지 또는 동적 멤버 · 원본 설정 확인 필요");
    if (m.blocked && /iRule|정책/.test(m.blocked) && !row.flags.length)
      row.flags.push("iRule 또는 정책의 추가 분기 확인");
  }
  return {
    name: d.name,
    vendor: d.vendor,
    at: d.checkedAt || (d.source === "demo" ? state.fetchedAt : ""),
    data: d.source,
    items: [...index.values()],
    note:
      (d.note ? clean(d.note) + " · " : "") +
      (d.source === "demo"
        ? "운영 장비 구성에 사용하지 마세요."
        : d.stale || d.status === "offline"
          ? "마지막 저장본입니다. 수집 이후 변경 사항을 확인하세요."
          : "마지막 수집에 포함된 기본 서비스와 멤버만 사용합니다."),
  };
}

export function fromRows(
  rows: ConfigRow[],
  name: string,
  vendor: string,
  at: string,
  data: string,
): Source {
  if (!Array.isArray(rows) || !rows.length || rows.length > 15000)
    throw Error("현재 구성 또는 기준 구성 JSON의 rows 항목을 확인하세요.");
  const map = new Map<string, Mapping>(),
    byName = new Map<string, Mapping[]>();
  const ids = new Set<string>();
  for (const row of rows) {
    if (
      !row ||
      typeof row.key !== "string" ||
      typeof row.name !== "string" ||
      row.name.length > 1024 ||
      !row.fields ||
      !["서비스", "멤버"].includes(row.type) ||
      ids.has(row.key)
    )
      throw Error("구성 항목 형식 또는 중복 ID를 확인하세요.");
    ids.add(row.key);
    if (row.type !== "서비스") continue;
    const f = row.fields,
      [vip, port] = address(String(f.VIP || ""));
    const s = {
      ...rawMapping(),
      name: row.name,
      vip,
      port,
      protocol: String(f["프로토콜"] || ""),
      pool: String(f["서버 그룹"] || ""),
      method: String(f["분산 방식"] || ""),
      persist: String(f["세션 유지"] || ""),
      snat: String(f.SNAT || ""),
    };
    map.set(row.key, s);
    if (!byName.has(row.name)) byName.set(row.name, []);
    byName.get(row.name)!.push(s);
  }
  let legacy = false;
  for (const row of rows)
    if (row.type === "멤버") {
      let s = row.parent ? map.get(row.parent) : undefined;
      if (!row.parent) {
        legacy = true;
        const matches: Mapping[] = [];
        for (
          let pos = row.name.indexOf(" / ");
          pos >= 0;
          pos = row.name.indexOf(" / ", pos + 1)
        ) {
          const found = byName.get(row.name.slice(0, pos));
          if (found) matches.push(...found.slice(0, 2));
          if (matches.length > 1) break;
        }
        if (matches.length === 1) s = matches[0];
      }
      if (!s)
        throw Error(
          "멤버를 단일 서비스에 연결할 수 없습니다. 서비스 ID가 포함된 최신 구성 JSON이나 원본 파일을 사용하세요.",
        );
      const [ip, port] = address(String(row.fields["서버"] || ""));
      const st = row.fields["관리 상태"];
      s.members.push({
        ip,
        port,
        enabled: st === "ENA" ? 1 : st === "DIS" ? 0 : -1,
      });
    }
  if (!map.size || map.size > 4000)
    throw Error("서비스가 없거나 4,000개를 초과했습니다.");
  return {
    name,
    vendor,
    at,
    data,
    items: [...map.values()],
    note: legacy
      ? "구버전 JSON입니다. 고유 서비스 이름으로 멤버를 연결했습니다. 매핑을 확인하세요."
      : "저장된 서비스와 멤버 기준입니다. 원본 장비 전체 백업은 포함되지 않습니다.",
  };
}
const ip4 = (v: string) =>
  /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(v) &&
  v.split(".").every((x) => +x <= 255) &&
  +v.split(".")[0] > 0 &&
  +v.split(".")[0] < 224 &&
  +v.split(".")[0] !== 127;
export const validPort = (n: number) =>
  Number.isInteger(n) && n > 0 && n < 65536;
export function transport(p: string) {
  const x = p.toLowerCase().trim();
  if (
    [
      "tcp",
      "http",
      "https",
      "ssl",
      "ssl_tcp",
      "ssl-tcp",
      "basic-slb",
      "fastl4",
    ].includes(x)
  )
    return "tcp";
  return x === "udp" ? "udp" : "";
}
export function lbClass(method: string) {
  const key = method.toLowerCase().replace(/[\s_-]/g, "");
  if (["roundrobin", "rr"].includes(key)) return "round";
  if (
    [
      "leastconn",
      "leastconns",
      "leastconnections",
      "leastconnectionsmember",
      "serviceleastconnection",
    ].includes(key)
  )
    return "least";
  return "";
}
const methods: Record<Vendor, string[]> = {
  F5: ["round-robin", "least-connections-member"],
  Alteon: ["roundrobin", "leastconns"],
  A10: ["round-robin", "service-least-connection"],
  NetScaler: ["ROUNDROBIN", "LEASTCONNECTION"],
};
export const portKey = (s: { vip: string; port: number }) =>
  s.vip + ":" + s.port;
const memberKey = (m: Backend) => m.ip + ":" + m.port;
const clean = (s: string) =>
  s.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 140);
const known = (s: string) =>
  !["", "unknown", "없음", "—", "미확인", "-"].includes(s.toLowerCase().trim());
export function compareMembers(src: Mapping, dst: Mapping) {
  const details: string[] = [];
  const a = new Map(src.members.map((m) => [memberKey(m), m.enabled])),
    b = new Map(dst.members.map((m) => [memberKey(m), m.enabled]));
  if (!src.members.length || !dst.members.length)
    details.push("비어 있는 서버 그룹");
  if (a.size !== src.members.length || b.size !== dst.members.length)
    details.push("서버 매핑 중복");
  for (const [k, st] of a) {
    if (!b.has(k)) details.push("누락 " + k);
    else if (st === -1 || b.get(k) === -1) details.push("상태 미확인 " + k);
    else if (b.get(k) !== st) details.push("ENA/DIS 차이 " + k);
  }
  for (const k of b.keys()) if (!a.has(k)) details.push("추가 " + k);
  return details;
}
export type PlanRow = {
  s: Mapping;
  index: number;
  portId: string;
  serviceId: string;
  poolId: string;
  targetMethod: string;
  protocol: string;
  errors: string[];
  flags: string[];
  conflict: string;
  diff: string[];
};
export function compile(
  source: Source,
  to: Vendor,
  prefix: string,
  start: number,
  dest?: Source,
): PlanRow[] {
  const inventory = new Map<string, Mapping[]>(),
    counts = new Map<string, number>(),
    vips = new Map<string, number>(),
    reals = new Map<string, number>(),
    admin = new Map<string, Set<number>>(),
    groups = new Map<string, number>();
  if (
    !/^[a-z][a-z0-9_]{0,14}$/.test(prefix) ||
    !Number.isInteger(start) ||
    start < 1 ||
    start > 9999
  )
    throw Error("접두어와 시작 번호를 확인하세요.");
  const targetIds = new Set<string>(),
    targetVips = new Set<string>(),
    targetReals = new Set<string>();
  for (const s of dest?.items || []) {
    targetVips.add(s.vip);
    if (to === "Alteon" && /^\d+ \/ /.test(s.name))
      targetIds.add(s.name.split(" / ")[0]);
    for (const m of s.members) targetReals.add(m.ip);
    for (const x of [s.name, s.pool])
      targetIds.add((x || "").split("/").at(-1)!);
    const k = portKey(s);
    if (!inventory.has(k)) inventory.set(k, []);
    inventory.get(k)!.push(s);
  }
  for (const s of source.items) {
    const k = portKey(s) + transport(s.protocol);
    counts.set(k, 1 + (counts.get(k) || 0));
    groups.set(s.pool, 1 + (groups.get(s.pool) || 0));
    if (!vips.has(s.vip)) vips.set(s.vip, start + vips.size);
    for (const m of s.members) {
      if (!reals.has(m.ip)) reals.set(m.ip, start + reals.size);
      if (!admin.has(m.ip)) admin.set(m.ip, new Set());
      admin.get(m.ip)!.add(m.enabled);
    }
  }
  return source.items.map((s, index) => {
    const proto = transport(s.protocol),
      lb = lbClass(s.method),
      portId = portKey(s);
    const errors = [...s.errors],
      flags = [...s.flags];
    const num = start + index,
      vid = vips.get(s.vip)!,
      stem = prefix + "_" + num;
    const serviceId =
        to === "Alteon"
          ? String(vid)
          : to === "A10"
            ? prefix + "_vs_" + vid
            : stem + "_vs",
      poolId = to === "Alteon" ? String(num) : stem + "_pool";
    const targetMethod = lb ? methods[to][lb === "round" ? 0 : 1] : "";
    if (!ip4(s.vip) || !validPort(s.port))
      errors.push("VIP 또는 포트 확인 · 단일 IPv4와 고정 포트만 지원");
    if (!proto) errors.push("TCP/UDP 프로토콜을 확정할 수 없음");
    if (!s.members.length) errors.push("Real Server 매핑 누락");
    if (!known(s.pool)) errors.push("원본 Pool / Group 누락");
    if (counts.get(portId + proto)! > 1)
      errors.push("같은 VIP·포트·프로토콜이 여러 서비스에 존재");
    if (new Set(s.members.map(memberKey)).size !== s.members.length)
      errors.push("중복된 Real IP·포트");
    if (s.members.some((m) => !ip4(m.ip) || !validPort(m.port)))
      errors.push("Real IP·포트 누락 또는 미지원 주소 형식");
    if (s.members.some((m) => m.enabled !== 1 && m.enabled !== 0))
      errors.push("멤버 ENA/DIS 미확인");
    if (s.members.length && s.members.every((m) => m.enabled === 0))
      flags.push("모든 멤버가 DIS · 활성화 계획 재확인");
    if (to === "Alteon") {
      if (new Set(s.members.map((m) => m.port)).size > 1)
        errors.push("그룹 내 서로 다른 Real Port · 서비스 분리 필요");
      if (s.members.some((m) => admin.get(m.ip)!.size > 1))
        errors.push("동일 IP의 멤버 상태가 달라 전역 Real로 병합 불가");
      if (proto === "udp")
        errors.push("Alteon UDP 서비스는 대상 버전에서 수동 구성");
      if (
        num > 65535 ||
        vid > 65535 ||
        s.members.some((m) => reals.get(m.ip)! > 65535)
      )
        errors.push("숫자 ID 범위 초과");
    }
    if (!lb)
      flags.push(
        "분산 방식 " +
          (known(s.method) ? clean(s.method) : "미수집") +
          " · 초안에서 생략, 대상 정책 직접 선택",
      );
    if (lb === "least") flags.push("최소 연결 수 집계 단위와 가중치 대조");
    if (!known(s.persist) || !/^none$/i.test(s.persist))
      flags.push(
        "세션 유지 " +
          (clean(s.persist) || "미수집") +
          " · 방식과 타임아웃 확인",
      );
    if (!known(s.snat) || !/^none$/i.test(s.snat))
      flags.push(
        "SNAT/PIP " + (clean(s.snat) || "미수집") + " · 응답 경로 확인",
      );
    if (!["tcp", "udp"].includes(s.protocol.toLowerCase()))
      flags.push("L7 또는 기본 프로필 · 하위 전송 계층만 변환");
    if ([443, 8443].includes(s.port) || /ssl|https/i.test(s.protocol))
      flags.push("TLS 종료 위치, 인증서·개인키 및 프로필 확인");
    if (s.pool && groups.get(s.pool)! > 1)
      flags.push("공유 그룹을 서비스별로 분리 · 의존 관계 확인");
    const candidates = inventory.get(portId) || [],
      same = candidates.filter((x) => transport(x.protocol) === proto && proto);
    const diff = same.length === 1 ? compareMembers(s, same[0]) : [];
    let conflict = "";
    if (candidates.length) {
      conflict =
        same.length === 1 && candidates.length === 1
          ? diff.length
            ? "매핑 차이"
            : "멤버 일치"
          : "포트 중복";
      errors.push("대상에 동일 VIP·포트 존재 · 생성 제외");
    }
    if (!candidates.length && targetVips.has(s.vip)) {
      if (to === "Alteon" || to === "A10")
        errors.push(
          "대상에 같은 VIP의 다른 포트 존재 · 기존 가상 서버에 수동 병합",
        );
      else flags.push("대상에 같은 VIP의 다른 포트 존재 · 소유권 확인");
    }
    if (s.members.some((m) => targetReals.has(m.ip)))
      flags.push("대상에 같은 Real IP 존재 · 기존 객체 및 상태 공유 확인");
    if (targetIds.has(serviceId) || targetIds.has(poolId))
      errors.push("대상에 동일 이름 또는 ID 존재");

    return {
      s,
      index,
      portId,
      serviceId,
      poolId,
      protocol: proto,
      targetMethod,
      errors: [...new Set(errors)],
      flags: [...new Set(flags)],
      diff,
      conflict,
    };
  });
}

// Output identifiers are generated from a validated prefix and integers only.
// Source names, config lines, secrets and prompts never enter command text.
export function renderDraft(
  plans: PlanRow[],
  to: Vendor,
  prefix: string,
  start: number,
  selected: Set<number>,
) {
  if (
    !/^[a-z][a-z0-9_]{0,14}$/.test(prefix) ||
    !Number.isInteger(start) ||
    start < 1 ||
    start > 9999
  )
    return "";
  const chosen = plans.filter((p) => selected.has(p.index) && !p.errors.length);
  if (!chosen.length) return "";
  const lines: string[] = [],
    realIds = new Map<string, number>(),
    vips = new Set<string>(),
    added = new Set<string>();
  for (const { s } of plans)
    for (const m of s.members)
      if (!realIds.has(m.ip)) realIds.set(m.ip, start + realIds.size);
  const out: unknown[] = [];
  for (const {
    s,
    serviceId: vs,
    poolId: pool,
    protocol: proto,
    targetMethod: lb,
  } of chosen) {
    if (to === "F5") {
      const members = s.members
        .map(
          (m) =>
            m.ip +
            ":" +
            m.port +
            " { address " +
            m.ip +
            " session " +
            (m.enabled ? "user-enabled" : "user-disabled") +
            " }",
        )
        .join(" ");
      lines.push(
        "create ltm pool /Common/" +
          pool +
          (lb ? " load-balancing-mode " + lb : "") +
          " members add { " +
          members +
          " }",
        "create ltm virtual /Common/" +
          vs +
          " disabled destination /Common/" +
          s.vip +
          ":" +
          s.port +
          " mask 255.255.255.255 ip-protocol " +
          proto +
          " profiles add { /Common/" +
          proto +
          " } pool /Common/" +
          pool,
        "",
      );
    } else if (to === "Alteon") {
      for (const m of s.members)
        if (!added.has(m.ip)) {
          lines.push(
            "/c/slb/real " + realIds.get(m.ip),
            "    " + (m.enabled ? "ena" : "dis"),
            "    rip " + m.ip,
          );
          added.add(m.ip);
        }
      lines.push("/c/slb/group " + pool);
      if (lb) lines.push("    metric " + lb);
      for (const m of s.members) lines.push("    add " + realIds.get(m.ip));
      if (!vips.has(vs)) {
        lines.push("/c/slb/virt " + vs, "    dis", "    vip " + s.vip);
        vips.add(vs);
      }
      lines.push(
        "/c/slb/virt " + vs + "/service " + s.port + " basic-slb",
        "    group " + pool,
        "    rport " + s.members[0].port,
        "",
      );
    } else if (to === "A10") {
      const members = s.members.map((m) => {
        const name = prefix + "_rs_" + realIds.get(m.ip);
        if (!added.has(m.ip)) {
          out.push({ server: { name, host: m.ip } });
          added.add(m.ip);
        }
        return {
          name,
          port: m.port,
          "member-state": m.enabled ? "enable" : "disable",
        };
      });
      out.push({
        "service-group": {
          name: pool,
          protocol: proto,
          ...(lb ? { "lb-method": lb } : {}),
          "member-list": members,
        },
      });
    } else {
      out.push({
        servicegroup: {
          servicegroupname: pool,
          servicetype: proto.toUpperCase(),
        },
      });
      for (const m of s.members)
        out.push({
          servicegroup_servicegroupmember_binding: {
            servicegroupname: pool,
            ip: m.ip,
            port: m.port,
            state: m.enabled ? "ENABLED" : "DISABLED",
          },
        });
      out.push(
        {
          lbvserver: {
            name: vs,
            servicetype: proto.toUpperCase(),
            ipv46: s.vip,
            port: s.port,
            state: "DISABLED",
            ...(lb ? { lbmethod: lb } : {}),
          },
        },
        {
          lbvserver_servicegroup_binding: { name: vs, servicegroupname: pool },
        },
      );
    }
  }
  if (to === "A10") {
    const grouped = new Map<
      string,
      {
        name: string;
        "ip-address": string;
        "enable-disable-action": string;
        "port-list": unknown[];
      }
    >();
    for (const p of chosen) {
      const name = p.serviceId;
      if (!grouped.has(name))
        grouped.set(name, {
          name,
          "ip-address": p.s.vip,
          "enable-disable-action": "disable",
          "port-list": [],
        });
      grouped
        .get(name)!
        ["port-list"].push({
          "port-number": p.s.port,
          protocol: p.protocol,
          "service-group": p.poolId,
        });
    }
    for (const v of grouped.values()) out.push({ "virtual-server": v });
  }
  const caution =
    "REVIEW ONLY | L4 mapping, not a full backup | VIP disabled | validate IDs, routes, ARP, LB, SNAT, persistence, monitors, TLS and HA before staging";
  if (out.length)
    return JSON.stringify(
      {
        reviewOnly: true,
        notice: caution,
        format: to === "A10" ? "aXAPI v3 objects" : "NITRO objects",
        objects: out,
      },
      null,
      2,
    );
  return (
    "# " +
    caution +
    "\n# " +
    (to === "F5" ? "BIG-IP tmsh" : "Alteon candidate") +
    " / " +
    chosen.length +
    " service(s) / no apply or save\n\n" +
    lines.join("\n")
  );
}

// Accept text dumps only. Parse a bounded subset of object fields. Never evaluate config.
const MAX_LINKS = 18000;
function linkBudget() {
  let count = 0;
  return (size: number) => {
    count += size;
    if (count > MAX_LINKS)
      throw Error("멤버 연결이 너무 많습니다. 서비스별로 나눠 주세요.");
  };
}
const namedPorts = new Map([
  ["http", 80],
  ["https", 443],
  ["dns", 53],
  ["domain", 53],
  ["ssh", 22],
]);
const fixedPort = (port: string = "") =>
  /^\d+$/.test(port) ? Number(port) : namedPorts.get(port.toLowerCase()) || 0;
function parseAlteon(text: string): Mapping[] {
  type Block = {
    kind: string;
    id: string;
    port?: string;
    app?: string;
    values: Map<string, string[]>;
  };
  const blocks: Block[] = [],
    refs = new Map<string, Block>(),
    repeated = new Set<string>();
  let block: Block | undefined,
    virt = "";
  const budget = linkBudget();
  for (const ln of text.split(/\r?\n/)) {
    const line = ln.trim();
    if (!line || /^[(#!]/.test(line)) continue;
    if (line.startsWith("/")) {
      const path =
        /^\/(?:serv|service)\s/i.test(line) && virt
          ? "/c/slb/virt " + virt + line
          : line;
      const m = path.match(
        /^\/(?:c|cfg)\/slb\/(real|group|virt)\s+([^\s/]+)(?:\/(?:service|serv)\s+([^\s/]+)(?:\s+([^\s/]+))?)?\s*$/i,
      );
      block = undefined;
      if (!m) {
        if (
          /^\/(?:c|cfg)\/slb\/virt\s+[^/]+\/(?:service|serv)(?:\s|$)/i.test(
            path,
          ) &&
          !path
            .split(/\s+/)
            .slice(2)
            .some((x) => x.includes("/"))
        )
          throw Error(
            "해석할 수 없는 Alteon 서비스 경로입니다. 표준 CLI 덤프를 확인하세요.",
          );
        continue;
      }
      const kind = m[1].toLowerCase(),
        id = m[2].replace(/^"|"$/g, "");
      if (kind === "virt") virt = id;
      block = {
        kind,
        id,
        port: m[3],
        app: m[4]?.toLowerCase(),
        values: new Map(),
      };
      if (m[3]) {
        if (blocks.length >= 4000)
          throw Error("서비스가 4,000개를 초과했습니다.");
        blocks.push(block);
      } else {
        const key = kind + "/" + id;
        if (refs.has(key)) repeated.add(key);
        refs.set(key, block);
      }
      continue;
    }
    if (!block) continue;
    const [k, v, extra] = line.split(/\s+/, 3),
      key = k.toLowerCase();
    if (key === "add" && extra && !extra.startsWith("#"))
      block.values.set("complex", ["1"]);
    if (
      ![
        "ena",
        "dis",
        "rip",
        "vip",
        "add",
        "metric",
        "rport",
        "group",
        "pbind",
        "dbind",
        "pip",
        "udp",
        "proto",
        "protocol",
        "health",
        "ptmout",
        "tmout",
        "weight",
        "backup",
        "rem",
        "del",
        "cont",
        "ssl",
        "proxy",
      ].includes(key)
    )
      continue;
    if (!block.values.has(key)) block.values.set(key, []);
    block.values.get(key)!.push((v || "").replace(/^"|"$/g, ""));
  }
  const val = (b: Block | undefined, k: string) => b?.values.get(k)?.[0] || "";
  return blocks.map((b) => {
    const s = rawMapping(),
      v = refs.get("virt/" + b.id);
    s.name = "virt " + b.id + " / " + b.port;
    s.port = fixedPort(b.port);
    s.vip = val(v, "vip");
    s.pool = val(b, "group");
    const group = refs.get("group/" + s.pool);
    s.method = val(group, "metric");
    const udp = (val(b, "udp") || "").toLowerCase();
    s.protocol =
      val(b, "proto") ||
      val(b, "protocol") ||
      (udp
        ? /^(ena|enabled|on|e|yes|true|1)$/.test(udp)
          ? "udp"
          : /^(dis|disabled|off|d|no|false|0)$/.test(udp)
            ? "tcp"
            : ""
        : b.app === "udp"
          ? "udp"
          : !b.app ||
              ["tcp", "basic-slb", "http", "https", "ssl"].includes(b.app)
            ? "tcp"
            : "");
    if (!b.values.has("udp") && !val(b, "proto") && !val(b, "protocol"))
      s.flags.push("전송 프로토콜 추정 · " + (b.app || "기본값") + " 확인");
    s.persist = val(b, "pbind");
    s.snat = val(b, "pip") || val(v, "pip");
    if (b.values.has("dbind")) s.flags.push("dbind 동작과 프록시 방식 대조");
    if (b.values.has("ptmout") || b.values.has("tmout"))
      s.flags.push("세션 및 지속성 타임아웃 단위 확인");
    if (b.app && !["basic-slb", "tcp", "udp"].includes(b.app))
      s.flags.push("애플리케이션 처리와 프로필 수동 변환");
    if (v?.values.has("dis") || b.values.has("dis"))
      s.flags.push("원본 VIP 또는 서비스 비활성 · 활성화 금지");
    if (group?.values.has("health")) s.flags.push("원본 헬스 체크 조건 재작성");
    if (group?.values.has("backup"))
      s.flags.push("백업 서버 그룹 우선순위 재설계");
    if (group?.values.has("complex"))
      s.errors.push("확장 add 구문 · Real 목록 수동 확인");
    if (!group) s.errors.push("연결된 Group 정의 없음");
    if (
      repeated.has("virt/" + b.id) ||
      repeated.has("group/" + s.pool) ||
      [
        v?.values.get("vip"),
        b.values.get("group"),
        b.values.get("rport"),
        b.values.get("udp"),
      ].some((x) => x && x.length > 1) ||
      group?.values.has("rem") ||
      group?.values.has("del")
    )
      s.errors.push("중복 정의 또는 증분 설정 · 전체 덤프 필요");
    const rp = b.values.has("rport") ? fixedPort(val(b, "rport")) : s.port;
    if (!b.values.has("rport")) s.flags.push("rport 생략 · 서비스 포트로 가정");
    const ids = group?.values.get("add") || [];
    budget(ids.length);
    for (const rid of ids) {
      const r = refs.get("real/" + rid);
      if (
        !r ||
        repeated.has("real/" + rid) ||
        r.values.get("rip")?.length !== 1
      ) {
        s.errors.push("Real 정의 누락 또는 중복");
        continue;
      }
      const on = r.values.has("ena"),
        off = r.values.has("dis");
      s.members.push({
        ip: val(r, "rip"),
        port: rp,
        enabled: on === off ? -1 : on ? 1 : 0,
      });
      if (r.values.has("weight")) s.flags.push("Real 가중치 확인");
    }
    return s;
  });
}
type Tree = Array<string | Tree>;
function f5Tree(text: string) {
  const root: Tree = [],
    stack = [root];
  let n = 0;
  for (const match of text.matchAll(
    /#[^\n]*|"(?:\\[\s\S]|[^"\\])*"|[{}]|[^\s{}"#]+|"/g,
  )) {
    const t = match[0];
    if (t.startsWith("#")) continue;
    if (++n > 360000 || t === '"')
      throw Error("F5 덤프가 너무 크거나 따옴표가 닫히지 않았습니다.");
    const now = stack[stack.length - 1];
    if (t === "{") {
      const child: Tree = [];
      now.push(child);
      stack.push(child);
    } else if (t === "}") stack.pop();
    else now.push(t.startsWith('"') ? t.slice(1, -1) : t);
    if (!stack.length || stack.length > 100)
      throw Error("중괄호 구조를 확인하세요.");
  }
  if (stack.length !== 1) throw Error("F5 설정 블록이 닫히지 않았습니다.");
  return root;
}
const item = (t: Tree | undefined, name: string) => {
  if (!t) return;
  const i = t.indexOf(name);
  if (i !== -1) return t[i + 1];
};
const prop = (t: Tree | undefined, name: string) => {
  const v = item(t, name);
  return typeof v === "string" ? v : "";
};
const child = (t: Tree | undefined, name: string) => {
  const v = item(t, name);
  return Array.isArray(v) ? v : undefined;
};
function parseF5(text: string) {
  const root = f5Tree(text),
    nodes = new Map<string, Tree>(),
    pools = new Map<string, Tree>(),
    services: Array<[string, Tree]> = [],
    budget = linkBudget();
  for (let i = 0; i < root.length; i++) {
    if (root[i] !== "ltm") continue;
    const kind = root[i + 1],
      name = root[i + 2],
      b = root[i + 3];
    if (!["pool", "virtual", "node"].includes(String(kind))) continue;
    if (typeof name !== "string" || !Array.isArray(b))
      throw Error("표준 bigip.conf 형식의 설정이 필요합니다.");
    if (kind === "virtual") {
      if (services.length >= 4000)
        throw Error("서비스가 4,000개를 초과했습니다.");
      services.push([name, b]);
    } else {
      const map = kind === "pool" ? pools : nodes;
      if (map.has(name))
        throw Error("Pool 또는 Node가 중복됩니다. 단일 구성으로 확인하세요.");
      map.set(name, b);
    }
    i += 3;
  }
  const lookup = (dict: Map<string, Tree>, v: string, owner: string) =>
    dict.get(v) ??
    (!v.startsWith("/")
      ? dict.get(owner.slice(0, owner.lastIndexOf("/") + 1) + v)
      : undefined);
  return services.map(([name, b]) => {
    const s = rawMapping(),
      destination = prop(b, "destination").split("/").at(-1) || "";
    s.name = name;
    [s.vip, s.port] = address(destination);
    s.pool = prop(b, "pool");
    s.protocol = prop(b, "ip-protocol");
    const pool = lookup(pools, s.pool, name),
      members = child(pool, "members") || [];
    s.method = prop(pool, "load-balancing-mode") || "round-robin";
    if (!prop(pool, "load-balancing-mode"))
      s.flags.push("분산 방식 생략 · Round Robin 가정");
    s.persist = child(b, "persist")?.length
      ? "프로필 사용"
      : prop(b, "persist") || "none";
    s.snat = prop(child(b, "source-address-translation"), "type") || "none";
    if (!pool) s.errors.push("참조하는 Pool 정의 없음");
    if (
      ["destination", "pool", "ip-protocol"].some(
        (k) => b.indexOf(k) !== b.lastIndexOf(k),
      ) ||
      (pool && pool.indexOf("members") !== pool.lastIndexOf("members"))
    )
      s.errors.push("중복된 VIP, Pool 또는 멤버 정의 확인");
    if (b.includes("fallback-persistence"))
      s.flags.push("보조 지속성 프로필 확인");
    if (b.includes("disabled")) s.flags.push("원본 VIP 비활성 · 활성화 금지");
    if (b.includes("rules") || b.includes("policies"))
      s.flags.push("iRule / LTM 정책 분기와 추가 Pool 수동 매핑");
    if (b.includes("profiles"))
      s.flags.push("TCP, FastL4, HTTP, SSL 프로필 대조");
    if (pool?.includes("monitor"))
      s.flags.push("헬스 모니터와 성공 조건 재작성");
    if (b.includes("mirror")) s.flags.push("세션 미러링 및 HA 재설계");
    if (
      (prop(b, "mask") &&
        !["255.255.255.255", "32"].includes(prop(b, "mask"))) ||
      b.includes("ip-forward") ||
      b.includes("reject") ||
      prop(b, "translate-address") === "disabled" ||
      prop(b, "translate-port") === "disabled" ||
      b.includes("ip-other") ||
      b.includes("l2-forward")
    )
      s.errors.push("네트워크 VIP, 포워딩 또는 주소·포트 변환 예외");
    if (
      (prop(b, "source") && prop(b, "source") !== "0.0.0.0/0") ||
      b.includes("vlans-enabled") ||
      b.includes("vlans-disabled")
    )
      s.flags.push("소스 대역과 허용 VLAN 재구성");
    budget(Math.ceil(members.length / 2));
    for (let i = 0; i < members.length; i += 2) {
      const id = members[i],
        fields = members[i + 1];
      if (typeof id !== "string" || !Array.isArray(fields)) {
        s.errors.push("Pool Member 구문 확인");
        break;
      }
      const [node, port] = address(id),
        nodeDef = lookup(nodes, node, s.pool);
      const ip =
        prop(fields, "address") ||
        prop(nodeDef, "address") ||
        node.split("/").at(-1) ||
        "";
      const session = prop(fields, "session"),
        state = prop(fields, "state");
      const down =
        state === "user-down" || prop(nodeDef, "state") === "user-down";
      const disabled =
        down ||
        session === "user-disabled" ||
        prop(nodeDef, "session") === "user-disabled";
      if (
        fields.includes("fqdn") ||
        nodeDef?.includes("fqdn") ||
        fields.includes("ephemeral")
      )
        s.errors.push("동적 멤버 · DNS 재구성 필요");
      if (down)
        s.flags.push("Forced Offline을 DIS로 표시 · 연결 처리 차이 확인");
      if (fields.includes("priority-group") || fields.includes("ratio"))
        s.flags.push("멤버 우선순위 및 가중치 수동 구성");
      if (!session) s.flags.push("멤버 session 생략 · 기본 ENA 가정");
      s.members.push({
        ip,
        port,
        enabled: disabled
          ? 0
          : ["", "user-enabled", "monitor-enabled"].includes(session)
            ? 1
            : -1,
      });
    }
    return s;
  });
}
export function parseBackup(raw: string, fileName: string): Source {
  const text = raw.trim();
  if (!text || text.length > 5242880 || /[\x00\ufffd]/.test(text))
    throw Error(
      "UTF-8 텍스트 파일을 확인하세요. 압축 파일과 UCS는 지원하지 않습니다.",
    );
  if (/-----BEGIN [^-\n]*PRIVATE KEY-----/.test(text))
    throw Error(
      "개인키가 포함된 파일은 사용할 수 없습니다. 필요한 L4 설정만 추출하세요.",
    );
  if (text.startsWith("{")) {
    let obj;
    try {
      obj = JSON.parse(text);
    } catch {
      throw Error("구성 JSON 형식이 올바르지 않습니다.");
    }
    const str = (v: unknown) => (typeof v === "string" ? clean(v) : "");
    return fromRows(
      obj?.rows,
      str(obj?.device) || fileName,
      str(obj?.vendor) || "L4 Unify",
      str(obj?.at),
      obj?.source === "demo" ? "demo" : "json",
    );
  }
  if (
    /^\s*ltm\s+(virtual|pool|node)\s+/m.test(text) &&
    /^\s*\/(?:cfg|c)\/slb\//m.test(text)
  )
    throw Error("벤더별로 파일을 분리해 주세요.");
  const vendor = /^\s*ltm\s+(virtual|pool|node)\s+/m.test(text)
    ? "F5"
    : "Alteon";
  const items = vendor === "F5" ? parseF5(text) : parseAlteon(text);
  if (!items.length || items.length > 4000)
    throw Error(
      "서비스를 찾지 못했거나 4,000개를 초과했습니다. Alteon CLI, bigip.conf 또는 구성 비교 JSON을 사용하세요.",
    );
  return {
    name: fileName,
    vendor,
    at: "",
    items,
    data: "file",
    note: "지원하는 L4 구문만 읽었습니다. 원본 서비스 수와 비교하세요. 백업 시각은 파일에서 직접 확인하세요.",
  };
}

export const examples = {
  Alteon:
    "/c/slb/real 1\n    ena\n    rip 198.51.100.11\n/c/slb/real 2\n    dis\n    rip 198.51.100.12\n/c/slb/group 10\n    metric roundrobin\n    add 1\n    add 2\n/c/slb/virt 7\n    ena\n    vip 192.0.2.10\n/c/slb/virt 7/service 443 basic-slb\n    group 10\n    rport 8443\n    pbind clientip\n    dbind forceproxy\n/c/slb/virt 7/service 80 basic-slb\n    group 10\n    rport 8080\n/c/slb/virt 7/service 9999 basic-slb\n    group 99\n",
  F5: "ltm pool /Common/web {\n    members {\n        /Common/web01:8443 { address 198.51.100.11 session user-enabled }\n        /Common/web02:8443 { address 198.51.100.12 session user-disabled }\n    }\n    monitor /Common/https\n    load-balancing-mode round-robin\n}\nltm virtual /Common/portal {\n    destination /Common/192.0.2.10:443\n    ip-protocol tcp\n    pool /Common/web\n    persist { /Common/source_addr { default yes } }\n    profiles { /Common/clientssl { context clientside } }\n    source-address-translation { type automap }\n}\n",
};
