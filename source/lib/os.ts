import type { Device } from "./types";

export const OS_ACTION = "OS 이미지 전송";
export const OS_LIMIT = 3 * 60 * 60 * 1000;
export type ImageInfo = {
  name: string;
  size: number;
  sha256: string;
  manifest?: boolean;
};
export const isoVersion = (name: string) =>
  /^BIGIP-(\d+(?:\.\d+){2,4})-[a-zA-Z0-9][a-zA-Z0-9._-]{0,96}\.iso$/.exec(
    name,
  )?.[1];
export function validImage(v: unknown): v is ImageInfo {
  if (!v || typeof v !== "object") return false;
  const i = v as ImageInfo;
  return (
    typeof i.name === "string" &&
    !!isoVersion(i.name) &&
    !i.name.includes("..") &&
    Number.isSafeInteger(i.size) &&
    i.size > 0 &&
    i.size <= 32 * 1024 ** 3 &&
    typeof i.sha256 === "string" &&
    /^[a-f0-9]{64}$/.test(i.sha256)
  );
}
export function targetBlock(d: Device, demo: boolean) {
  if (d.restricted) return "장비 권한 확인";
  if (d.vendor !== "F5") return "조회 전용";
  if (/f5os/i.test(d.model)) return "F5OS 제외";
  if (demo) return d.source === "demo" ? "" : "환경 확인";
  if (d.source === "demo") return "예제 장비";
  if (!d.paired) return "연결 파일 필요";
  if (d.busy) return "작업 중";
  return "";
}
export function percent(sent: number, size: number) {
  return Math.max(
    0,
    Math.min(100, Math.floor((100 * sent) / Math.max(size, 1))),
  );
}
