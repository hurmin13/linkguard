import type { Device, Member } from "./types";
export function blockChange(d: Device, m: Member, ms: Member[]) {
  if (d.source === "demo") return "";
  if (d.f5) return "BIG-IP 테넌트 조회 전용 · 장비 변경 잠금";
  if (d.alteon || d.vendor === "Alteon") return "Alteon 일반 변경 잠금 · 전용 영향 확인을 이용하세요.";
  if (d.busy) return "이미 장비 작업이 진행 중입니다.";
  if (d.status !== "healthy" || d.stale)
    return "최근 5분 이내의 정상 수집이 필요합니다.";
  if (!d.writable)
    return "조회 전용입니다. Start-Control.cmd 실행 후 다시 수집하세요.";
  if (m.blocked || m.enabled === -1)
    return m.blocked || "관리 상태를 확인할 수 없습니다.";
  if (
    m.enabled === 1 &&
    !ms.some(
      (x) =>
        x.id !== m.id &&
        x.serviceId === m.serviceId &&
        x.enabled === 1 &&
        x.health === "up",
    )
  )
    return "다른 정상 활성 서버가 없어 DIS할 수 없습니다.";
  return "";
}
