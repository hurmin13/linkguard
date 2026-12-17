import type { Device } from "./types";

export const choices = {
  mode: ["0.0", "0.0:n", "0.0:nn", "0.0:nnn", "vlan"],
  proto: ["tcp", "udp", "icmp", "ip"],
  direction: ["both", "src", "dst"],
  flag: ["any", "syn", "rst", "fin", "syn-rst"],
  seconds: [60, 300, 600, 1800, 3600],
  count: [100, 500, 1000, 5000],
  snap: [96, 256, 0],
} as const;
export type BigIPPlan = {
  [K in keyof typeof choices]: (typeof choices)[K][number];
} & { host: string; peer: string; vlan: string; port: string };
export type AlteonOptions = {
  ingress: "all" | "1" | "2" | "1-2" | "vlan";
  portDirection: "both" | "src" | "dst";
  extra: boolean;
  excludeMp: boolean;
  optimize: boolean;
};
export const altDefaults: AlteonOptions = {
  ingress: "all",
  portDirection: "both",
  extra: false,
  excludeMp: false,
  optimize: false,
};
export const altSnap = [96, 256, 1518, 9100] as const;
export type CapturePlan = Omit<BigIPPlan, "mode" | "snap"> & {
  mode: BigIPPlan["mode"] | "alteon";
  snap: BigIPPlan["snap"] | (typeof altSnap)[number];
  alteon?: AlteonOptions;
};
export const initialPlan: BigIPPlan = {
  mode: "0.0",
  proto: "tcp",
  direction: "both",
  flag: "any",
  seconds: 60,
  count: 500,
  snap: 96,
  host: "",
  peer: "",
  vlan: "",
  port: "",
};
export function captureDuration(seconds: number) {
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  return minutes
    ? minutes + "분" + (rest ? " " + rest + "초" : "")
    : rest + "초";
}
export const isTarget = (d: Pick<Device, "vendor" | "model" | "restricted">) =>
  !d.restricted &&
  (d.vendor === "Alteon" || (d.vendor === "F5" && !/f5os/i.test(d.model)));
export function isIP(s: string) {
  return (
    typeof s === "string" &&
    s.split(".").length === 4 &&
    s
      .split(".")
      .every((x) => /^(0|[1-9][0-9]{0,2})$/.test(x) && Number(x) < 256)
  );
}
export function invalidPlan(plan: unknown, vendor?: string): string {
  if (!plan || typeof plan !== "object" || Array.isArray(plan))
    return "수집 조건을 확인하세요.";
  const p = plan as CapturePlan;
  if (vendor && vendor !== (p.mode === "alteon" ? "Alteon" : "F5"))
    return "등록 벤더와 수집 방식이 다릅니다.";
  if (p.mode !== "alteon") return invalidBigIP(p);
  const { alteon: a, ...common } = p;
  if (
    !a ||
    Array.isArray(a) ||
    typeof a !== "object" ||
    Object.keys(a).length !== Object.keys(altDefaults).length ||
    !["all", "1", "2", "1-2", "vlan"].includes(a.ingress) ||
    !choices.direction.includes(a.portDirection) ||
    [a.extra, a.excludeMp, a.optimize].some((x) => typeof x !== "boolean") ||
    p.flag !== "any" ||
    !altSnap.some((v) => v === p.snap)
  )
    return "지원하지 않는 Alteon 옵션입니다.";
  if (
    a.ingress === "vlan"
      ? typeof p.vlan !== "string" ||
        !/^[1-9][0-9]{0,3}$/.test(p.vlan) ||
        Number(p.vlan) > 4090
      : p.vlan !== ""
  )
    return "Alteon VLAN은 1~4090 사이의 숫자를 입력하세요.";
  if (!p.port && a.portDirection !== "both")
    return "포트를 입력한 뒤 포트 방향을 지정하세요.";
  return invalidBigIP({ ...common, mode: "0.0", snap: 96, vlan: "" });
}
function invalidBigIP(plan: unknown): string {
  if (!plan || typeof plan !== "object" || Array.isArray(plan))
    return "수집 조건을 확인하세요.";
  const p = plan as CapturePlan;
  if (
    Object.keys(p).length !== Object.keys(initialPlan).length ||
    Object.keys(initialPlan).some((k) => !Object.hasOwn(p, k)) ||
    Object.entries(choices).some(
      ([k, items]) =>
        !(items as readonly unknown[]).includes(p[k as keyof CapturePlan]),
    )
  )
    return "허용되지 않은 수집 옵션입니다.";
  if (!isIP(p.host)) return "대상 IPv4 주소를 지정하세요.";
  if (
    typeof p.peer !== "string" ||
    (p.peer && (!isIP(p.peer) || p.peer === p.host))
  )
    return "상대 주소에는 대상과 다른 IPv4 주소를 입력하세요.";
  if (
    typeof p.port !== "string" ||
    (p.port &&
      (!/^[1-9]\d{0,4}$/.test(p.port) ||
        Number(p.port) > 65535 ||
        p.proto === "icmp"))
  )
    return "포트 범위는 1~65535입니다. ICMP에는 포트를 사용할 수 없습니다.";
  if (p.proto !== "tcp" && p.flag !== "any")
    return "플래그는 TCP에서만 지정할 수 있습니다.";
  if (
    typeof p.vlan !== "string" ||
    (p.mode === "vlan"
      ? !/^[A-Za-z][A-Za-z0-9_.-]{0,31}$/.test(p.vlan) ||
        /^(any|mgmt|eth\d+|lo)$/i.test(p.vlan)
      : p.vlan !== "")
  )
    return "TMM VLAN 이름을 영문으로 시작하는 32자 이내의 영문, 숫자, 점, 밑줄, 하이픈으로 입력하세요.";
  return "";
}
export function captureCommand(p: CapturePlan) {
  if (invalidPlan(p)) return "";
  if (p.mode === "alteon" && p.alteon) {
    const a = p.alteon;
    const args = ["/maint/pktcap/data/capture"];
    if (a.ingress === "vlan") args.push("-v", p.vlan);
    else if (a.ingress !== "all") args.push("-p", a.ingress);
    args.push("-s", String(p.snap), "-c", String(p.count));
    if (a.extra) args.push("-E");
    if (a.excludeMp) args.push("-m");
    if (a.optimize) args.push("-O");
    const filters = [
      (p.direction === "both" ? "" : p.direction + " ") + "host " + p.host,
    ];
    if (p.peer) filters.push("host " + p.peer);
    if (p.proto !== "ip") filters.unshift(p.proto);
    if (p.port)
      filters.push(
        (a.portDirection === "both" ? "" : a.portDirection + " ") +
          "port " +
          p.port,
      );
    return [...args, filters.join(" and ")].join(" ");
  }
  const parts = [
    p.proto,
    (p.direction === "both" ? "" : p.direction + " ") + "host " + p.host,
  ];
  if (p.peer) parts.push("host " + p.peer);
  if (p.port) parts.push("port " + p.port);
  const mask = { any: 0, syn: 2, rst: 4, fin: 1, "syn-rst": 6 }[p.flag];
  if (mask) parts.push("(tcp[13] & " + mask + " != 0)");
  return (
    "timeout -s INT -k 3s " +
    p.seconds +
    "s tcpdump -U -nn -i " +
    (p.mode === "vlan" ? p.vlan : p.mode) +
    " -s " +
    p.snap +
    " -c " +
    p.count +
    " -w - '" +
    parts.join(" and ") +
    "'"
  );
}
export type CaptureStatus = {
  id: string;
  phase:
    | "idle"
    | "starting"
    | "running"
    | "stopping"
    | "exporting"
    | "buffer"
    | "done"
    | "failed";
  size: number;
  count: number;
  name: string;
  message: string;
  seconds: number;
  limit: number;
  sha256?: string;
  probe?: string;
  transfer?: "manual" | "scp";
  deviceCount?: number;
};
