"use client";

import { useMemo } from "react";
import { Network, Server, Layers, Activity } from "lucide-react";
import type { Device, Member, Service, State } from "@/lib/types";
import { pathEvidence, sharedMemberId, type SubnetEvidence } from "@/lib/path-evidence";
import "./path-diagnosis.css";
import { useWiring } from "./collection-status";

function Side({title, ip, port, match}: {
  title: string; ip: string; port: number; match?: SubnetEvidence;
}) {
  const ok = match?.kind === "matched";
  const status = ok ? match.status : "unknown";
  return <div className="path-side">
    <div className="path-line">
      <span>{title}</span>
      <b className={"link-"+status}>IP 인터페이스 {status === "unknown" ? "미확인" : status}</b>
    </div>
    <strong>{ip || "주소 미확인"}{port > 0 ? " · " + port : ""}</strong>
    {ok ? <>
      <span>VLAN {match.vlan ?? "—"} · 인터페이스 {match.interfaceId ?? "—"} · {match.address}</span>
      <span>일치 대역 {match.subnet}</span>
    </> : <span>{match?.reason || "연결된 멤버를 확인할 수 없습니다."}</span>}
  </div>;
}

const time = new Intl.DateTimeFormat("ko-KR",{timeZone:"Asia/Seoul",dateStyle:"short",timeStyle:"medium",hour12:false});
export function PathDiagnosis({state, device, service, target, selectService}: {
  state: State; device: Device; service: Service; target?: Member; selectService: (item: Service, memberId: string) => void;
}) {
  const report = useMemo(()=>pathEvidence(state,device.id), [state, device.id]);
  const wiring = useWiring(device);
  if (!report || state.preview || device.restricted || !device.alteon?.network?.interfaces) return null;
  const path=report.services.find(row=>row.service.id===service.id);
  if(!path) return null;
  const selected=path.members.find(m=>m.member.id===target?.id);
  const real=selected?.member;
  const common=real?.ip ? report.services.filter(row=>row.members.some(m=>m.member.ip===real.ip)) : [];
  const allPorts=device.alteon.ports;
  const linksDown=!!allPorts?.total && allPorts.down===allPorts.total;
  const vipDown=path.vip.status==="down";
  const realDown=selected?.real.status==="down";
  const note=wiring ? "관리망만 연결 · " + wiring : linksDown
    ? "수집된 물리 포트가 모두 down입니다. 서비스망 연결이 필요한 장비라면 케이블과 상대 스위치의 링크 상태를 먼저 확인하세요."
    : vipDown || realDown
      ? "주소 대역이 일치하는 IP 인터페이스가 down입니다. 해당 VLAN과 연결 포트를 확인하세요."
      : path.enabledFailed
        ? "그룹에서 허용한 멤버의 Health가 down입니다. 실제 서버의 서비스 상태와 장비의 검사 설정을 대조하세요."
        : "주소 대역과 인터페이스 상태만으로 실제 패킷 전달 여부를 확정할 수 없습니다.";
  const at=Date.parse(device.checkedAt || "");
  return <section className="path-evidence" aria-label="Alteon 서비스 경로 진단">
    <div className="path-line">
      <h3><Network size={17}/>서비스 경로 진단</h3>
      <span>{device.alteon.hostname || device.name} · {report.stale?"이전 저장본":"웹 저장"} {Number.isFinite(at)?time.format(at):"시각 미확인"}</span>
    </div>
    <div className="path-totals">
      <span><Server size={14}/>서로 다른 Real IPv4 {report.uniqueRealIps}개</span>
      <span><Layers size={14}/>전체 멤버 down {report.allDown}/{report.services.length}개 서비스</span>
      <span><Activity size={14}/>그룹 ENA 중 Health down {report.enabledFailed}건</span>
    </div>
    <div className="path-pair">
      <Side title="가상 서비스" ip={service.vip} port={service.port} match={path.vip}/>
      <Side title="선택한 실제 서버" ip={real?.ip || ""} port={real?.port || 0} match={selected?.real}/>
    </div>
    <p className="path-observation">
      {allPorts?.total ? <b>물리 포트 down {allPorts.down}/{allPorts.total} · </b> : null}{note}
    </p>
    <p className="path-explain">수집한 IPv4 주소와 마스크로 대역을 대조했습니다. 실제 경유 경로와 장애 원인은 별도 확인이 필요합니다.</p>
    {common.length>0 && <details key={device.id+"-"+real?.ip}>
      <summary>이 장비에서 {real?.ip} 주소를 사용하는 서비스 {common.length}개</summary>
      <div className="path-sharing">
        {common.map(row=>{
          const id = real && sharedMemberId(row, real);
          return <button key={row.service.id} type="button" disabled={!id}
          aria-pressed={row.service.id===service.id} onClick={()=>{if(id) selectService(row.service,id);}}>
          <strong>{row.service.vip} · {row.service.port || "—"} {row.service.protocol}</strong>
          <span>그룹 {row.service.group || "—"} · ENA 중 실패 {row.enabledFailed}건</span>
          {!id && <span>같은 IP가 여러 건입니다. 서비스 목록에서 멤버를 확인하세요.</span>}
        </button>;})}
      </div>
    </details>}
  </section>;
}
