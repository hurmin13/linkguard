import type { Account, Device } from "./types";

type Address = Pick<Device, "id" | "mgmtIp" | "source" | "restricted">;
type Access = Pick<Account, "active" | "role" | "scope">;
export type PortOptions = { https: string; ssh: string; user: string };

export function defaultPorts(d: Pick<Device, "port">): PortOptions {
  return { https: String(d.port ?? 443), ssh: "22", user: "" };
}

// Reject URL syntax, shell options and hosts that a browser would silently rewrite.
function validHost(host: string) {
  if (!host || host.length > 80 || !/^[a-z0-9.-]+$/.test(host)) return false;
  if (
    host
      .split(".")
      .some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
  )
    return false;
  try {
    return new URL("https://" + host + "/").hostname === host;
  } catch {
    return false;
  }
}

export function connectionBlock(d: Address, account: Access, preview: boolean) {
  if (preview || d.source === "demo")
    return "데모에서는 접속할 수 없습니다. 실장비를 선택하세요.";
  if (
    !account.active ||
    d.restricted ||
    !(
      account.role === "owner" ||
      (account.role === "operator" &&
        (account.scope.all || account.scope.devices.includes(d.id)))
    )
  )
    return "총괄 관리자와 이 장비 전체를 할당받은 운영자만 접속할 수 있습니다.";
  if (
    !["inventory", "live"].includes(d.source) ||
    !validHost(d.mgmtIp.toLowerCase())
  )
    return "등록한 관리 IP 또는 DNS 이름을 확인하세요.";
  return "";
}

export const validPort = (port: string) =>
  /^[1-9]\d{0,4}$/.test(port) && Number(port) <= 65535;
export const validUser = (user: string) =>
  !user || /^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,63}$/.test(user);

export function connectionLinks(
  d: Address,
  account: Access,
  preview: boolean,
  options: PortOptions,
) {
  const blocked = connectionBlock(d, account, preview);
  const host = d.mgmtIp.toLowerCase();
  const https =
    !blocked && validPort(options.https)
      ? "https://" +
        host +
        (options.https === "443" ? "" : ":" + options.https) +
        "/"
      : "";
  if (blocked || !validPort(options.ssh) || !validUser(options.user))
    return { blocked, https, ssh: "", command: "" };
  const target = (options.user ? options.user + "@" : "") + host;
  return {
    blocked,
    https,
    ssh: "ssh://" + target + ":" + options.ssh,
    command:
      "ssh " + (options.ssh === "22" ? "" : "-p " + options.ssh + " ") + target,
  };
}
