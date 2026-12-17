"use client";
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { Cable, ClipboardList } from "lucide-react";
import type { Device, State, Service } from "@/lib/types";
import { pathEvidence, vipEvidence } from "@/lib/path-evidence";
import { collectionCoverage } from "@/lib/collection-coverage";
import { acceptsNote, wiringKey, wiringStatus } from "@/lib/wiring";
import "./collection-status.css";

type Notes = { marked: Set<string>; set: (id: string, value: boolean) => void; loaded: boolean; localError: boolean };
const NotesContext = createContext<Notes>({marked:new Set(),set:()=>{},loaded:false,localError:false});

export function LabNotes({state,children}:{state:State|null; children:ReactNode}) {
  const account = state?.account;
  const ownerKey = account?.active && !state?.preview && !account.demo ? account.id : "";
  const ids = JSON.stringify(state?.devices.filter(acceptsNote).map(d=>d.id).sort() || []);
  const [checked, setChecked] = useState<{key:string; values:Set<string>}>({key:"",values:new Set()});
  const [localError,setError]=useState(false);
  useEffect(()=>{
    if (!ownerKey) return;
    const allowed = JSON.parse(ids) as string[];
    function read() {
      const values = new Set<string>();
      try {
        for(const id of allowed) if(localStorage.getItem(wiringKey(ownerKey,id))==="management") values.add(id);
      } catch {setError(true);}
      setChecked({key:ownerKey,values});
    }
    read();
    const sync=(e:StorageEvent)=>{ if(e.key===null || e.key.startsWith("l4-wiring-1/")) read(); };
    window.addEventListener("storage",sync);
    return ()=>window.removeEventListener("storage",sync);
  },[ownerKey,ids]);
  const loaded=!!ownerKey && checked.key===ownerKey;
  const marked=loaded?checked.values:new Set<string>();
  function set(id:string,value:boolean) {
    if(!loaded || !state?.devices.some(d=>d.id===id && acceptsNote(d)))return;
    const values=new Set(marked);
    if(value) values.add(id); else values.delete(id);
    setChecked({key:ownerKey,values});
    try{
      if(value) localStorage.setItem(wiringKey(ownerKey,id),"management");
      else localStorage.removeItem(wiringKey(ownerKey,id));
      setError(false);
    }catch{setError(true);}
  }
  return <NotesContext.Provider value={{marked,set,loaded,localError}}>{children}</NotesContext.Provider>;
}

export function useWiring(d:Device) {
  return wiringStatus(d,useContext(NotesContext).marked.has(d.id));
}
export function LabFlag({device}:{device:Device}) {
  const msg=useWiring(device);
  return msg ? <span className="co-flag" title={msg}><Cable size={14}/>관리망만 연결</span> : null;
}

const displayTime = new Intl.DateTimeFormat("ko-KR",{timeZone:"Asia/Seoul",dateStyle:"short",timeStyle:"medium",hour12:false});
export function CoveragePanel({state,goMap}:{state: State;goMap?:(service:Service)=>void}) {
  const {marked,loaded,set,localError}=useContext(NotesContext);
  const rows=collectionCoverage(state);
  if(!rows.length)return null;
  return <section className="panel co-box" aria-label="Alteon 웹 수집 범위">
    <div className="co-head">
      <h2><ClipboardList size={18}/>Alteon 웹 수집 범위</h2>
      <span>표시 권한이 있는 장비 {rows.length}대</span>
    </div>
    <p>장비별 저장본을 펼쳐 10개 영역의 누락 여부를 확인하세요. 0건으로 응답한 표도 수집한 것으로 집계합니다.</p>
    {rows.map(row=>{
      const d=row.device, only=marked.has(d.id), msg=wiringStatus(d,only);
      const vips=goMap ? vipEvidence(pathEvidence(state,d.id)) : null;
      return <div className="co-row" key={d.id}>
        <div className="co-top">
          <div><b>{d.alteon?.hostname || d.name}</b><span>{d.mgmtIp}</span></div>
          <div><strong className={row.status==="fresh"?"co-ok":"co-muted"}>{row.statusLabel}</strong>
            <span>{row.checkedAt?displayTime.format(new Date(row.checkedAt)):"저장 시각 없음"}</span></div>
          <label><input type="checkbox" disabled={!loaded} checked={only} onChange={e=>set(d.id,e.target.checked)}
            aria-label={d.mgmtIp+" 관리망만 연결"}/>관리망만 연결</label>
        </div>
        <details>
          <summary>수집 확인 {row.complete} / {row.total}개 영역
            {row.complete!==row.total && <span className="co-missing"> · 확인 필요 {row.total-row.complete}개</span>}</summary>
          <div className="co-grid">
            {row.items.map(item=><div key={item.key}>
              <div><b>{item.label}</b><span className={item.state==="present"||item.state==="empty"?"co-ok":"co-missing"}>{item.stateLabel}</span></div>
              <small>{item.detail}</small>
            </div>)}
          </div>
        </details>
        {vips && vips.rows.length>0 && <details>
          <summary>VIP 주소 대역 대조 · 일치 {vips.matched}개 · 직접 일치 없음 {vips.unmatched}개 · 판정 보류 {vips.unknown}개</summary>
          <div className="co-grid">
            {vips.rows.map(({service,vip,count})=>
              <button key={service.id} className="co-vip" type="button" onClick={()=>goMap?.(service)}>
                <b>{service.vip || "VIP 미확인"} · 서비스 {count}개</b>
                <span className={vip.kind!=="matched"?"co-missing":""}>
                  {vip.kind==="matched" ? "VLAN "+(vip.vlan??"—")+" · "+vip.subnet : vip.reason}
                </span>
                <small>서비스 경로 진단 열기</small>
              </button>)}
          </div>
          <p>주소와 마스크를 기준으로 비교합니다. 직접 일치하는 대역이 없어도 라우팅 설계에 따라 사용할 수 있으므로 실제 경로를 별도로 확인하세요.</p>
        </details>}
        {msg && <p>{msg}</p>}
        {!d.alteon && <p>상세 정보가 없습니다. 관리 PC에서 2.3.1 RO 도우미에 로그인하고 웹 연결을 선택한 뒤 수집하세요.</p>}
      </div>;
    })}
    <p className="co-help">‘관리망만 연결’은 장비별 실습 메모입니다. 이 브라우저의 계정에만 저장되며 장비 설정과 실제 Health, 이벤트 등급은 그대로 유지됩니다.</p>
    {localError && <p role="status" className="co-missing">브라우저 저장소를 사용할 수 없어 새로고침하면 메모가 초기화될 수 있습니다.</p>}
  </section>;
}

export function EventContext({state}:{state: State}) {
  const {marked}=useContext(NotesContext);
  const devices=state.devices.filter(d=>acceptsNote(d)&&marked.has(d.id));
  if(!devices.length)return null;
  return <aside className="co-explain" aria-label="실습 환경 안내">
    <b>관리망만 연결한 실습 장비</b>
    {devices.map(d=><p key={d.id}><strong>{d.alteon?.hostname || d.name}</strong> · {wiringStatus(d,true)}</p>)}
    <p>서비스망이 분리돼 있어도 장비가 보고한 링크와 Health 상태는 유지됩니다. 인증 실패와 수집 지연은 관리망에서 별도로 확인하세요.</p>
  </aside>;
}
