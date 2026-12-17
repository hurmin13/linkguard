import type { Device } from "./types";

export function acceptsNote(d: Device) {
  return d.vendor === "Alteon" && (d.source === "inventory" || d.source === "live") && !d.restricted;
}

// The browser stores a per-account hint keyed only by the stable registration ID.
export function wiringKey(accountId: string, deviceId: string) {
  return "l4-wiring-1/" + encodeURIComponent(accountId) + "/" + encodeURIComponent(deviceId);
}

export function wiringStatus(d: Device, marked: boolean) {
  if (!marked || !acceptsNote(d)) return null;
  const facts = d.alteon;
  const ports = facts?.ports, interfaces = facts?.interfaces;
  // "Not down" by itself is not the same as "up".
  const observedUp = facts?.network?.ports?.rows.some(row=>row.link===1) ||
    facts?.network?.interfaces?.rows.some(row=>row.status===1);
  const allDown = !!ports?.total && ports.down===ports.total &&
    !!interfaces?.total && interfaces.total===interfaces.down;
  if (observedUp) return "저장본에서 up 링크가 관측됐습니다. 실습 배선 표시를 확인하세요.";
  if (allDown) return "저장본의 포트와 IP 인터페이스가 모두 down입니다. 관리망만 연결한 환경에서 예상되는 상태입니다.";
  return "관리망 연결 여부와 서비스망 상태는 별개입니다. 포트 및 IP 인터페이스 수집값을 확인하세요.";
}
