import type { State, Device } from "@/lib/types";
import "./f5-tenants.css";

export function F5TenantPanel({state,open,connect}:{
  state:State;open:(item:Device)=>void;connect:()=>void;
}) {
  const devices=state.devices.filter(d=>d.vendor==="F5" && d.source==="live" && !d.restricted &&
    d.f5?.kind==="bigip-tenant").sort((a,b)=>a.mgmtIp.localeCompare(b.mgmtIp,"en",{numeric:true}));
  if (!devices.length) return null;
  return (
    <section className="panel tenant-inventory" aria-label="BIG-IP 테넌트 수집 현황">
      <div className="panel-head">
        <div>
          <h2>BIG-IP 테넌트 <span className="count-pill">{devices.length}</span></h2>
          <p>수집한 기본 Pool 기준입니다. 멤버 변경은 서비스 상세에서 한 건씩 검토합니다. Active만으로 이중화 여부를 판단할 수 없습니다.</p>
        </div>
        {state.account.role==="owner" && !state.preview &&
          <button className="btn compact" onClick={connect}>BIG-IP 선택 조회</button>}
      </div>
      <div className="tenant-scroll">
        <table><thead><tr>{["호스트명 / 관리 IP","TMOS 버전","역할","서비스 / Pool","그룹 멤버","관리 상태","Health","웹 저장 시각"].map(h=><th key={h}>{h}</th>)}</tr></thead>
        <tbody>{devices.map(d=>{
          const svcs=state.services.filter(s=>s.deviceId===d.id);
          const ids=new Set(svcs.map(s=>s.id));
          const members=state.members.filter(m=>ids.has(m.serviceId));
          const count=(flag:number)=>members.filter(m=>m.enabled===flag).length;
          const health=(status:string)=>members.filter(m=>m.health===status).length;
          const old=d.stale || !!d.error || d.status!=="healthy";
          const unknown=count(-1),unmeasured=health("unknown");
          return <tr key={d.id}>
            <td><button onClick={()=>open(d)} className="tenant-host"><strong>{d.f5!.hostname}</strong>
              <small>{d.mgmtIp} · {d.writable?"PC 승인 필요":"조회 전용"}</small></button></td>
            <td>{d.version || "미확인"}</td>
            <td>{d.haRole || "미확인"}</td>
            <td>{svcs.length} / {new Set(svcs.map(s=>s.group).filter(Boolean)).size}
              {!svcs.length && <small>매핑 없음</small>}</td>
            <td>{members.length}</td>
            <td>{members.length ? <>ENA {count(1)} · DIS {count(0)}{unknown>0 && <small>미확인 {unknown}</small>}</> : "—"}</td>
            <td>{members.length ? <>UP {health("up")} · DOWN {health("down")}{unmeasured>0 && <small>미확인 {unmeasured}</small>}</> : "—"}</td>
            <td>{d.checkedAt ? new Date(d.checkedAt).toLocaleString("ko-KR",{timeZone:"Asia/Seoul"}) : "미확인"}
              <small className={old||d.f5!.incomplete?"warn-text":""}>
                {old?"이전 수집본":d.f5!.incomplete?"부분 수집":"수집 성공"} · API {d.f5!.requests-d.f5!.incomplete}/{d.f5!.requests}
              </small></td>
          </tr>;
        })}</tbody></table>
      </div>
    </section>
  );
}
