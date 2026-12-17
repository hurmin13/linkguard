import { z } from "zod";
import type { Device, State } from "./types";

const field = z.string().max(256).optional();
function table<T extends z.ZodTypeAny>(row: T) {
  return z.object({
    total: z.number().int().nonnegative().safe(),
    rows: z.array(row).max(128),
  }).refine(t => t.rows.length <= t.total).optional();
}

// Allow only the projected properties, including within each row.
export const f5Network = z.object({
  vlans: table(z.object({ fullPath: field, tag: field })),
  selfIps: table(z.object({ fullPath: field, address: field, vlan: field })),
  routes: table(z.object({ fullPath: field, network: field, gw: field })),
  certificates: table(z.object({ fullPath: field, expirationDate: field })),
});
export type F5Network = z.infer<typeof f5Network>;

const fields = [
  { id: "vlans", title: "VLAN", columns: [["tag", "태그"]] },
  { id: "selfIps", title: "Self IP", columns: [["address", "주소"], ["vlan", "VLAN"]] },
  { id: "routes", title: "라우팅", columns: [["network", "목적지"], ["gw", "게이트웨이"]] },
  { id: "certificates", title: "SSL 인증서", columns: [["expirationDate", "만료 시각 원문"]] },
] as const;

type Spec = typeof fields[number];
type Row = Record<string, string | undefined>;
type Coverage = "missing" | "invalid" | "truncated" | "partial" | "complete";
export type F5Table = Spec & {
  state: Coverage;
  total: number | null;
  rows: Row[];
};
type Difference = { path: string; field: string; left?: string; right?: string };

export function isF5Tenant(d: Device) {
  return !!d.id && d.vendor === "F5" && d.source === "live" && !d.restricted &&
    d.f5?.kind === "bigip-tenant";
}

export function f5CompareDevices({ devices, account, preview }: State) {
  if (preview || account.active !== 1 || account.demo !== 0) return [];
  return devices.filter(d => isF5Tenant(d) && (account.role === "owner" ||
    account.scope.all || account.scope.devices.includes(d.id)));
}

// Only display a conversion for unambiguous, positive Unix seconds. Keep the
// original text for unknown encodings, date-like strings and millisecond values.
export function f5ExpiryUTC(value?: string) {
  if (!value || !/^[1-9]\d{8,11}$/.test(value)) return null;
  const seconds = Number(value);
  if (seconds > 253402300799) return null;
  return new Date(seconds * 1000).toISOString().slice(0, 19).replace("T", " ") + " UTC";
}

function known(v?: string) {
  return !!v?.trim() && !/^(?:-|—|unknown|n\/a|미확인|미수집)$/i.test(v.trim());
}

function inspect(network: F5Network | undefined, spec: Spec): F5Table {
  const parsed = f5Network.shape[spec.id].safeParse(network?.[spec.id]);
  if (!parsed.success) return { ...spec, state: "invalid", rows: [], total: null };
  if (!parsed.data) return { ...spec, state: "missing", rows: [], total: null };
  const { rows, total }: { rows: Row[]; total: number } = parsed.data;
  const paths = new Set<string>();
  const partial = rows.some(row => {
    const key = row.fullPath;
    if (!key || !known(key) || paths.has(key)) return true;
    paths.add(key);
    return spec.columns.some(([field]) => !known(row[field]));
  });
  const state = rows.length < total ? "truncated" : partial ? "partial" : "complete";
  return { ...spec, state, rows, total };
}

export function f5NetworkTables(device: Device, preview = false) {
  if (preview || !isF5Tenant(device)) return [];
  return fields.map(spec => inspect(device.f5?.network, spec));
}

function differences(a: F5Table, b: F5Table) {
  const left = new Map(a.rows.map(row => [row.fullPath!, row]));
  const right = new Map(b.rows.map(row => [row.fullPath!, row]));
  const out: Difference[] = [];
  for (const path of [...new Set([...left.keys(), ...right.keys()])].sort()) {
    const x = left.get(path), y = right.get(path);
    if (!x || !y) {
      out.push({ path, field: "경로", left: x ? "있음" : "없음", right: y ? "있음" : "없음" });
      continue;
    }
    for (const [field, label] of a.columns) {
      if (x[field] !== y[field]) out.push({ path, field: label, left: x[field], right: y[field] });
    }
  }
  return out;
}

export function f5Stamp(device: Device, now = Date.now()) {
  const value = Date.parse(device.checkedAt || "");
  const time = Number.isFinite(value) && value <= now ? value : null;
  const stale = time === null || !!device.stale || !!device.error ||
    device.status !== "healthy" || now - time > 300_000;
  return { time, stale };
}

export function f5Diff(a: Device, b: Device, now = Date.now()) {
  if (a.id === b.id || !isF5Tenant(a) || !isF5Tenant(b)) return null;
  const left = f5Stamp(a, now), right = f5Stamp(b, now);
  const gap = left.time === null || right.time === null ? null : Math.abs(left.time - right.time);
  const other = f5NetworkTables(b);
  const tables = f5NetworkTables(a).map((x, i) => {
    const y = other[i];
    const comparable = gap !== null && x.state === "complete" && y.state === "complete";
    const changes = comparable ? differences(x, y) : [];
    const verdict = !comparable ? "unknown" : changes.length ? "different" :
      x.total === 0 ? "empty" : "same";
    return { id: x.id, title: x.title, left: x, right: y, verdict, changes } as const;
  });
  return { left, right, gap, tables };
}
