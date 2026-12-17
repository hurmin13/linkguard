import type { ReactNode } from "react";
import type { AlteonFacts } from "@/lib/alteon";
import "./alteon-network.css";

function link(code?: number) {
  if (code == null) return null;
  if (code === 1 || code === 2)
    return <span className={code === 1 ? "net-up" : "net-down"}>{code === 1 ? "up" : "down"}</span>;
  return "코드 " + code;
}

function NetworkTable<T>({
  title, data, headers, cells, note,
}: {
  title: string;
  data?: { rows: T[]; total: number };
  headers: string[];
  cells: (row: T) => ReactNode[];
  note?: string;
}) {
  if (!data) return null;
  const { rows, total } = data;
  return (
    <details className="net-table">
      <summary>
        {title}
        <span>{rows.length < total ? rows.length + " / " : ""}{total}건</span>
      </summary>
      {total === 0 && <p>수집된 항목이 없습니다.</p>}
      {rows.length < total && <p>표시 한도와 필드 검증에 따라 일부 행을 제외했습니다.</p>}
      {rows.length > 0 && (
        <div className="net-scroll" tabIndex={0} role="region" aria-label={title}>
          <table aria-label={title}>
            <thead><tr>{headers.map(h => <th scope="col" key={h}>{h}</th>)}</tr></thead>
            <tbody>
              {rows.map((row, i) => (
                <tr key={i}>{cells(row).map((cell, j) => <td key={headers[j]}>{cell ?? "—"}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {note && rows.length > 0 && <p>{note}</p>}
    </details>
  );
}

export function AlteonNetwork({ facts }: { facts: AlteonFacts }) {
  const net = facts.network;
  if (!net || !Object.keys(net).length) return null;
  return (
    <section className="alteon-network" aria-label="Alteon 네트워크와 인증서">
      <h3>네트워크와 SSL 인증서</h3>
      <p>마지막 웹 수집본 기준입니다. 확인할 수 없는 값은 —로 표시합니다.</p>
      <NetworkTable title="물리 포트" data={net.ports}
        headers={["포트", "링크", "MTU"]} cells={p => [p.id, link(p.link), p.mtu]} />
      <NetworkTable title="IP 인터페이스" data={net.interfaces}
        headers={["ID", "주소", "마스크", "VLAN", "상태"]}
        cells={n => [n.id, n.address, n.mask, n.vlan, link(n.status)]} />
      <NetworkTable title="VLAN" data={net.vlans}
        headers={["VLAN ID", "상태 코드"]} cells={v => [v.id, v.status]} />
      <NetworkTable title="라우팅" data={net.routes}
        headers={["목적지", "마스크", "게이트웨이", "인터페이스", "메트릭", "유형 코드"]}
        cells={r => [r.destination, r.mask, r.gateway, r.interface, r.metric, r.type]} />
      <NetworkTable title="SSL 인증서 만료일" data={net.certificates}
        headers={["유형 코드", "만료 시각 원문"]} cells={c => [c.type, c.expires]}
        note="유형 3·4·5의 만료 시각만 표시합니다. 시간대는 장비에서 확인하세요." />
    </section>
  );
}
