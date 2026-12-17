import type { AlteonFacts } from "@/lib/alteon";

export function AlteonDetails({ facts }: { facts: AlteonFacts }) {
  const rows: [string, string | number | undefined][] = [
    ["실제 호스트명", facts.hostname],
    ["장비 응답 모델", facts.model],
    ["가동 시간", facts.uptime],
    ["MP 메모리 사용률", facts.memory == null ? "—" : facts.memory + "%"],
    ["SLB 세션", facts.sessions],
    ["CPS", facts.cps],
    ["처리량 (장비 원값)", facts.throughput],
    ["Switch HA / VRRP", (facts.switchState || "—") + " / " + (facts.vrrpState || "—")],
    ["포트 down / 전체", facts.ports && facts.ports.down + " / " + facts.ports.total],
    ["인터페이스 down / 전체", facts.interfaces && facts.interfaces.down + " / " + facts.interfaces.total],
    ["VRRP 라우터", facts.vrrp.map((r) => r.index + " · " + r.state).join(", ") || "—"],
  ];
  return (
    <details className="alteon-summary" open>
      <summary>Alteon 운영 정보 · 마지막 정상 수집본</summary>
      <div className="detail-grid">
        {rows.map(([key, value]) => (
          <div key={key}><span>{key}</span><strong>{value ?? "—"}</strong></div>
        ))}
      </div>
    </details>
  );
}
