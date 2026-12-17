import type { Device, Member, Service, State } from "./types";

export type Rules = { cpu: number; minimum: number; sessions: number };
export const defaults: Rules = { cpu: 80, minimum: 2, sessions: 50000 };
export type Incident = {
  id: string;
  level: "긴급" | "주의" | "정보";
  device: Device;
  service?: Service;
  title: string;
  detail: string;
  at?: string;
};
export function indexMembers(ms: Member[]) {
  const byService = new Map<string, Member[]>();
  for (const m of ms) {
    if (!byService.has(m.serviceId)) byService.set(m.serviceId, []);
    byService.get(m.serviceId)!.push(m);
  }
  return byService;
}
type Observation = Pick<Member, "enabled" | "health" | "operReal" | "groupRuntime" | "realAdmin">;
export function availability(m: Observation) {
  if (m.enabled === 0 || m.operReal === "DIS") return "disabled";
  if (m.enabled !== 1) return "unknown";
  if (m.realAdmin != null || m.groupRuntime != null || m.operReal != null) {
    if (m.operReal !== "ENA") return "unknown";
    if (m.health === "down" || m.groupRuntime === "failed") return "down";
    return m.health === "up" && m.groupRuntime === "running" ? "up" : "unknown";
  }
  return m.health === "up" || m.health === "down" ? m.health : "unknown";
}
export const isUp = (m: Observation) => availability(m) === "up";
export const isDown = (m: Observation) => availability(m) === "down";
export const endpoint = (ip: string, port: number) =>
  (ip.includes(":") ? "[" + ip + "]" : ip) + ":" + (port || "*");
export function currentSessions(s: Service, members: Member[]) {
  if (s.current != null) return s.current;
  if (!members.length || members.some((m) => m.sessions == null)) return null;
  return members.reduce((n, m) => n + (m.sessions ?? 0), 0);
}
export function mbps(now?: string, before?: string, ms = 0) {
  if (!now || !before || ms < 1000 || ms > 900000) return undefined;
  const diff = Number(BigInt(now) - BigInt(before));
  return diff < 0 ? undefined : diff / ms / 1000;
}

export function incidents(
  state: Pick<State, "devices" | "services" | "members">,
  rules: Rules,
): Incident[] {
  const by = indexMembers(state.members),
    ds = new Map(state.devices.map((d) => [d.id, d]));
  const out: Incident[] = [];
  for (const device of state.devices) {
    const add = (
      tag: string,
      level: Incident["level"],
      title: string,
      detail: string,
      at?: string,
    ) =>
      out.push({ id: device.id + ":" + tag, device, level, title, detail, at });
    if (device.status === "offline")
      add(
        "offline",
        "긴급",
        "장비 연결 실패",
        device.error || "관리 연결과 최근 수집 결과를 확인하세요.",
      );
    else if (device.stale || device.status === "stale")
      add(
        "stale",
        "주의",
        "수집 지연",
        "최근 5분 동안 정상 수집된 데이터가 없습니다.",
      );
    else if (device.status === "pending")
      add(
        "pending",
        "정보",
        "연결 대기",
        "연결 파일과 최초 수집 상태를 확인하세요.",
      );
    else if (!device.restricted) {
      const facts = device.alteon;
      if (device.f5) {
        if (device.f5.incomplete) add("f5-partial","주의","BIG-IP 일부 조회 실패",
          "관리 API "+device.f5.requests+"건 중 "+device.f5.incomplete+"건 실패 · PC 진단 확인");
        if (!["Active","Standby","Standalone"].includes(device.haRole))
          add("f5-role","주의","BIG-IP 역할 확인 필요","역할 "+(device.haRole||"미확인")+" · 멤버 제어 잠금");
        if (!state.services.some(s=>s.deviceId===device.id))
          add("f5-empty","정보","기본 Pool 매핑 없음","조회 계정에 보이는 Virtual Server와 기본 Pool 연결을 확인하세요.");
        const certs=device.f5.network?.certificates;
        if (certs) {
          const now=Date.now();
          const dates=certs.rows.map(c=>c.expirationDate).filter((v):v is string=>
            !!v && /^[1-9]\d{8,11}$/.test(v) && Number(v)<=253402300799).map(v=>Number(v)*1000);
          const expired=dates.filter(t=>t<=now).length;
          const soon=dates.filter(t=>t>now && t<=now+30*86400000).length;
          if (expired) add("f5-expired","주의","BIG-IP 만료 인증서", "수집 범위에서 "+expired+"건 만료 · 실제 서비스 사용 여부 확인");
          if (soon) add("f5-soon","주의","BIG-IP 인증서 만료 예정","30일 이내 "+soon+"건 · 장비 상세에서 경로 확인");
          if (dates.length!==certs.total)
            add("f5-cert-gap","정보","인증서 만료일 일부 미확인","전체 "+certs.total+"건 중 해석 가능한 만료일 "+dates.length+"건");
        }
      }
      if (facts) {
        if (facts.vrrp.length && !["Active","Standby"].includes(device.haRole)) {
          const initialized=facts.vrrp.filter(r=>r.state==="init").length;
          add("ha-unknown", "정보", "HA 역할 미확인",
            "Switch HA " + (facts.switchState || "—") + " · VRRP " + (facts.vrrpState || "—") +
            " · init " + initialized + "/" + facts.vrrp.length + "개 · 피어 관계 확인 필요");
        }
        for (const [tag, label, ports] of [
          ["ports", "물리 포트", facts.ports],
          ["interfaces", "IP 인터페이스", facts.interfaces],
        ] as const) {
          if (ports?.total && ports.down === ports.total)
            add(tag, "주의", label + " 전체 down", ports.total + "개 · 관리 API는 응답함");
        }
        if (facts.memory != null && facts.memory >= 90)
          add("memory", "주의", "MP 메모리 90% 이상", facts.memory + "%");
        if (facts.sessions != null && facts.sessions >= rules.sessions)
          add("sessions", "주의", "SLB 세션 임계치", facts.sessions.toLocaleString("ko-KR"));
      }
      if (device.cpu != null && device.cpu >= rules.cpu)
        add(
          "cpu",
          "주의",
          "CPU 임계치 초과",
          device.cpu + "% · 기준 " + rules.cpu + "% 이상",
        );
      else if (device.status === "warning")
        add(
          "warning",
          "주의",
          "장비 주의 상태",
          "장비가 보고한 상태를 확인하세요.",
        );
      if (device.source === "demo" && device.connections >= rules.sessions)
        add(
          "connections",
          "주의",
          "장비 세션 임계치",
          device.connections.toLocaleString("ko-KR") + "개 연결",
        );
    }
    const h = device.history || [];
    for (let i = h.length - 1; i >= 1; i--) {
      const a = h[i - 1].role,
        b = h[i].role;
      if (
        a &&
        b &&
        a !== b &&
        ![a, b].some((x) => /미확인|unknown|^—$/i.test(x))
      ) {
        if (Date.now() - Date.parse(h[i].at) < 86400000)
          add("ha:" + h[i].at, "주의", "HA 역할 변경", a + " → " + b, h[i].at);
        break;
      }
    }
  }
  for (const service of state.services) {
    const device = ds.get(service.deviceId);
    if (
      !device ||
      device.stale ||
      ["offline", "pending", "stale"].includes(device.status)
    )
      continue;
    const ms = by.get(service.id) || [],
      up = ms.filter(isUp).length,
      down = ms.filter(isDown);
    const unknown = ms.filter(
      (m) => availability(m) === "unknown",
    ).length;
    const add = (
      tag: string,
      level: Incident["level"],
      title: string,
      detail: string,
    ) =>
      out.push({
        id: device.id + ":" + service.id + ":" + tag,
        level,
        device,
        service,
        title,
        detail,
      });
    if (!ms.length)
      add(
        "empty",
        "주의",
        "멤버 매핑 없음",
        "그룹 연결과 수집 범위를 확인하세요.",
      );
    else if (!up && !unknown)
      add(
        "none",
        "긴급",
        "정상 활성 서버 없음",
        (device.vendor === "Alteon" && device.source==="live" ? "그룹 ENA 중 Health down " : "장애 ") +
          down.length +
          "개 · 비활성 " +
          ms.filter((m) => availability(m) === "disabled").length +
          "개",
      );
    else if (down.length)
      add(
        "down:" +
          down
            .map((m) => m.id)
            .sort()
            .join(","),
        "주의",
        "서버 헬스 체크 실패",
        down
          .slice(0, 3)
          .map((m) => endpoint(m.ip, m.port))
          .join(", ") +
          " · 정상 활성 " +
          up +
          "개",
      );
    else if (unknown)
      add(
        "unknown",
        "주의",
        "멤버 상태 미확인",
        unknown + "개 미확인 · 정상 활성 " + up + "개",
      );
    else if (up < rules.minimum)
      add(
        "redundancy",
        "주의",
        "이중화 여유 부족",
        "정상 활성 " + up + "개 · 기준 " + rules.minimum + "개",
      );
    const conn = currentSessions(service, ms);
    if (conn != null && conn >= rules.sessions)
      add(
        "connections",
        "주의",
        "서비스 세션 임계치",
        conn.toLocaleString("ko-KR") + "개 연결",
      );
  }
  const order = { 긴급: 0, 주의: 1, 정보: 2 };
  return out.sort((a, b) => order[a.level] - order[b.level]);
}

// Only normalized config. Exclude performance counters, health, clocks, names of
// operators, pairing data and raw vendor responses from the saved reference.
export type ConfigRow = {
  parent?: string;
  key: string;
  type: string;
  name: string;
  fields: Record<string, string>;
};
export type Baseline = {
  id: string;
  at: string;
  by: string;
  rows: ConfigRow[];
};
export function configRows(
  state: Pick<State, "services" | "members">,
  deviceId: string,
): ConfigRow[] {
  const rows: ConfigRow[] = [],
    by = indexMembers(state.members);
  for (const s of state.services) {
    if (s.deviceId !== deviceId) continue;
    rows.push({
      key: "s/" + s.id,
      type: "서비스",
      name: s.name,
      fields: {
        VIP: endpoint(s.vip, s.port),
        프로토콜: s.protocol,
        "서버 그룹": s.group || "—",
        "분산 방식": s.algorithm,
        "세션 유지": s.persistence,
        SNAT: s.snat,
        ...(s.f5Monitor!=null ? {"Pool 모니터":s.f5Monitor} : {}),
      },
    });
    for (const m of by.get(s.id) || []) {
      rows.push({
        key: "m/" + m.id,
        parent: "s/" + s.id,
        type: "멤버",
        name: s.name + " / " + m.name,
        fields: {
          서버: endpoint(m.ip, m.port),
          ...(m.f5Path ? {"Pool 멤버 경로":m.f5Path} : {}),
          "관리 상태":
            m.enabled === 1 ? "ENA" : m.enabled === 0 ? "DIS" : "미확인",
        },
      });
    }
  }
  return rows.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}
export async function configHash(rows: ConfigRow[]) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(JSON.stringify(rows)),
  );
  return Array.from(new Uint8Array(hash), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
}
export function differences(old: ConfigRow[], now: ConfigRow[]) {
  const a = new Map(old.map((r) => [r.key, r])),
    b = new Map(now.map((r) => [r.key, r]));
  const changes: {
    kind: string;
    name: string;
    field: string;
    before: string;
    after: string;
  }[] = [];
  for (const key of new Set([...a.keys(), ...b.keys()])) {
    const before = a.get(key),
      after = b.get(key);
    if (!before || !after) {
      const row = (before || after)!;
      const val = Object.values(row.fields).join(" · ");
      changes.push({
        kind: after ? "추가" : "삭제",
        name: row.name,
        field: row.type,
        before: before ? val : "—",
        after: after ? val : "—",
      });
    } else {
      const prev = { 이름: before.name, ...before.fields } as Record<
        string,
        string
      >;
      for (const [field, value] of Object.entries({
        이름: after.name,
        ...after.fields,
      }))
        if (prev[field] !== value)
          changes.push({
            kind: "변경",
            name: after.name,
            field,
            before: prev[field],
            after: value,
          });
    }
  }
  return changes;
}

export function report(state: Pick<State, "devices" | "services" | "members">) {
  const ms = indexMembers(state.members),
    ds = new Map(state.devices.map((d) => [d.id, d]));
  return state.services.map((s) => {
    const d = ds.get(s.deviceId)!,
      rows = ms.get(s.id) || [];
    const up = rows.filter(isUp).length,
      down = rows.filter(isDown).length,
      disabled = rows.filter((m) => availability(m) === "disabled").length;
    return {
      device: d.name,
      deviceId: d.id,
      vendor: d.vendor,
      role: d.haRole,
      status: d.status,
      at: d.checkedAt || d.lastSeen,
      service: s.name,
      serviceId: s.id,
      vip: s.vip,
      port: s.port,
      protocol: s.protocol,
      group: s.group || null,
      up,
      down,
      disabled,
      unknown: rows.length - up - down - disabled,
      sessions: currentSessions(s, rows),
      rxMbps: s.rx ?? null,
      txMbps: s.tx ?? null,
    };
  });
}

export function prometheus(rows: ReturnType<typeof report>) {
  const esc = (s: string) =>
    s
      .replaceAll("\\", "\\\\")
      .replaceAll('"', '\\"')
      .replace(/\r?\n/g, "\\n")
      .replaceAll("\r", "\\n");
  const result = ["# L4 Unify · latest service observations"];
  const cols = {
    up: "members_up",
    down: "members_down",
    disabled: "members_disabled",
    unknown: "members_unknown",
    sessions: "current_connections",
    rxMbps: "rx_mbps",
    txMbps: "tx_mbps",
  } as const;
  for (const k of Object.keys(cols) as (keyof typeof cols)[]) {
    result.push("# TYPE l4_" + cols[k] + " gauge");
    for (const r of rows) {
      if (r[k] == null || !["healthy", "warning"].includes(r.status)) continue;
      result.push(
        `l4_${cols[k]}{device="${esc(r.device)}",service_id="${esc(r.serviceId)}",service="${esc(r.service)}",vendor="${esc(r.vendor)}"} ${r[k]}`,
      );
    }
  }
  return result.join("\n") + "\n";
}
