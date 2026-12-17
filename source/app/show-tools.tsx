"use client";
import { useState, useEffect, useRef } from "react";
import { CheckCircle2, ChevronLeft, ChevronRight, CircleHelp, RotateCcw, Cable, Plus, Play, ShieldCheck, MonitorPlay, X, RefreshCw } from "lucide-react";
import type { State, Device } from "@/lib/types";
import "./show.css";

const notes: Record<string, [string,string]> = {
  dashboard:["운영 현황을 한눈에", "벤더별 장비와 서비스 상태를 살펴보고, 이벤트 수를 눌러 장애가 있는 서비스로 이동하세요."],
  devices:["다른 벤더도 같은 화면에서", "장비명을 눌러 CPU, 메모리, 전원(PSU), 온도를 확인하세요. PANGYO-A10-01에서는 PSU 2 이상과 온도 주의 예시를 볼 수 있습니다."],
  services:["서버 점검과 복구", "고객 포털에서 상세 보기를 열어 첫 멤버를 DIS한 뒤 다시 ENA로 복구하세요. 건강 상태와 관리 상태를 따로 확인합니다."],
  map:["요청이 도달하는 곳", "가상 서비스의 VIP부터 그룹과 멤버까지 따라가세요. 서버 상세에서 관리 상태를 바꾸면 맵에도 반영됩니다."],
  events:["이상 징후 확인", "장애가 있는 서비스를 열어 원인을 살펴보고, CPU 임계치를 낮춰 이벤트 변화를 보여 주세요."],
  capture:["패킷 흐름 분석", "모의 캡처를 실행하고 패킷 행을 선택해 주소, 포트와 TCP 플래그를 살펴보세요."],
  report:["상태에서 추이까지", "장비별 추이와 서비스별 지표를 비교하고 운영 자료를 내려받으세요."],
  config:["변경 전후 차이", "기준 구성을 저장한 뒤 서비스에서 멤버를 변경하고 돌아오면 차이를 확인할 수 있습니다."],
  backups:["백업 자동화", "백업 대상과 주기를 선택하고 모의 백업을 실행해 최근 기록을 확인하세요."],
  software:["업그레이드 준비", "예제 이미지와 대상 장비를 선택한 뒤 사전 점검과 모의 전송 과정을 보여 주세요."],
  migration:["다른 벤더로 구성 이전", "원본 장비와 대상 벤더를 고르고 변환 결과에서 검토할 항목을 확인하세요."],
  accounts:["운영 권한 분리", "계정별 관리 범위를 설정하세요. 상단에서 조회자 권한을 선택하면 변경이 제한됩니다."],
  audit:["누가 무엇을 바꿨는지", "앞에서 진행한 DIS와 ENA를 찾아 작업자, 변경 사유, 이전 상태와 변경 결과를 확인하세요."],
  integrations:["연결부터 수집까지", "장비별로 연결을 시험한 후 여러 대를 선택하여 일괄 수집하세요. 계정과 비밀번호 없이 진행됩니다."],
};
export function ShowControls({page,nav,go,busy,reset}:{page:string;nav: readonly {id:string;label:string}[];go:(name:string)=>void;busy:boolean;reset:()=>void}) {
  const [tip,setTip]=useState(false), [confirm,setConfirm]=useState(false);
  const pos=nav.findIndex(s=>s.id===page);
  const move=(n:number)=>go(nav[(pos+n+nav.length)%nav.length].id);
  useEffect(()=>{
    const keys=(e:KeyboardEvent)=>{
      if (busy || e.repeat || !e.shiftKey || e.ctrlKey || e.altKey || e.metaKey || document.querySelector('[role=dialog]') ||
          (e.target as HTMLElement)?.closest('input,textarea,select,[contenteditable]')) return;
      if (e.key==="ArrowRight"||e.key==="ArrowLeft"){e.preventDefault();move(e.key==="ArrowRight"?1:-1)}
    };
    window.addEventListener("keydown",keys);
    return ()=>window.removeEventListener("keydown",keys);
  });
  useEffect(()=>{setConfirm(false)},[page]);
  const [heading,message]=notes[page];
  return <div className="showbar">
    <div className="show-line">
      <strong><MonitorPlay size={17}/> 발표 데모</strong><span className="show-sep"/>
      <span className="show-safe">모의 데이터 · 실장비 연결 없음</span>
      <div className="show-actions">
        <button onClick={()=>setTip(!tip)} aria-expanded={tip}><CircleHelp size={16}/>시연 가이드</button>
        <button onClick={()=>setConfirm(!confirm)} disabled={busy}><RotateCcw size={15}/>초기화</button>
        <span className="show-sep"/>
        <button disabled={busy} onClick={()=>move(-1)} title="이전 메뉴 (Shift + ←)" aria-label="이전 메뉴"><ChevronLeft size={18}/></button>
        <span className="show-index">{pos+1} / {nav.length}</span>
        <button disabled={busy} onClick={()=>move(1)} title="다음 메뉴 (Shift + →)" aria-label="다음 메뉴"><ChevronRight size={18}/></button>
      </div>
    </div>
    {tip && <div className="show-detail"><b>{heading}</b><span>{message}</span><button aria-label="가이드 접기" onClick={()=>setTip(false)}><X size={16}/></button></div>}
    {confirm && <div className="show-detail" role="alert"><span>이 창의 모의 변경과 시연 기록을 지우고 처음 상태로 돌아갈까요?</span>
      <button onClick={()=>setConfirm(false)}>취소</button><button className="btn primary" onClick={reset}>처음부터 시작</button></div>}
  </div>
}

export function ShowConnections({state,open,detail,collect}:{state:State;open:()=>void;detail:(d:Device)=>void;collect:(ids:string[],test:boolean)=>void}){
  const list=state.devices, owner=state.account.role==="owner";
  const [ids,pick]=useState<string[]>(()=>list.slice(0,4).map(d=>d.id));
  const [running,setRun]=useState(false),[tested,mark]=useState<string[]>([]);
  const [msg,setMsg]=useState("");
  const t=useRef<ReturnType<typeof setTimeout>|null>(null);
  useEffect(()=>()=>{if(t.current)clearTimeout(t.current)},[]);
  const run=(set:string[],test:boolean)=>{
    if(!owner||running||!set.length)return;
    setRun(true);setMsg((test?"모의 연결 확인 중":"구성과 서비스 상태 수집 중")+" · "+set.length+"대");
    t.current=setTimeout(()=>{
      mark(prev=>[...new Set([...prev,...set])]);collect(set,test);
      setRun(false);setMsg((test?"모의 연결 확인 완료":"모의 수집 완료")+" · "+set.length+"대");
    },600);
  };
  return <section className="panel show-connect">
    <div className="show-connect-top"><div><h2><Cable size={20}/> 관리 장비 수집</h2>
      <p>관리 API 연결부터 수집 결과 확인까지 시연합니다. 실제 계정이나 인증서는 사용하지 않습니다.</p></div>
      {owner && <button className="btn" onClick={open} disabled={running}><Plus size={16}/>장비 등록</button>}
    </div>
    <div className="show-summary">
      <div><small>등록 장비</small><strong>{list.length}대</strong></div>
      <div><small>벤더</small><strong>{new Set(list.map(d=>d.vendor)).size}종</strong></div>
      <div><small>연결 테스트 완료</small><strong>{tested.filter(i=>list.some(d=>d.id===i)).length}대</strong></div>
      <div><small>선택 서비스</small><strong>{state.services.filter(s=>ids.includes(s.deviceId)).length}개</strong></div>
    </div>
    <div className="show-connect-top"><span role="status">{msg||"대상을 선택하고 연결 테스트 또는 수집을 실행하세요."}</span>
      {owner?<div><button className="btn" disabled={running||!ids.length} onClick={()=>run(ids,true)}><ShieldCheck size={16}/>선택 연결 테스트</button>
        <button className="btn primary" disabled={running||!ids.length} onClick={()=>run(ids,false)}><RefreshCw size={16} className={running?"spin":""}/>선택 수집 ({ids.length}대)</button></div>:<span>총괄 관리자 전용 작업</span>}
    </div>
    <div className="table-scroll"><table><thead><tr>
      <th><input type="checkbox" aria-label="모든 장비 선택" disabled={running||!owner} checked={list.length>0&&list.every(d=>ids.includes(d.id))} onChange={e=>pick(e.target.checked?list.map(d=>d.id):[])}/></th>
      <th>장비명</th><th>관리 주소</th><th>벤더</th><th>연결 테스트</th><th>최근 수집</th><th>작업</th>
    </tr></thead><tbody>
      {list.map(d=><tr key={d.id}>
        <td><input aria-label={d.name+" 선택"} type="checkbox" disabled={running||!owner} checked={ids.includes(d.id)} onChange={e=>pick(e.target.checked?[...ids,d.id]:ids.filter(v=>v!==d.id))}/></td>
        <td><button className="show-text" onClick={()=>detail(d)}>{d.name}</button></td><td className="mono">{d.mgmtIp}</td><td>{d.vendor}</td>
        <td>{tested.includes(d.id)?<span className="badge green"><CheckCircle2 size={13}/>연결 성공</span>:"미확인"}</td>
        <td>{d.lastSeen&&!isNaN(Date.parse(d.lastSeen))?new Date(d.lastSeen).toLocaleTimeString("ko-KR",{hour12:false,timeZone:"Asia/Seoul"}):"수집 대기"}</td>
        <td>{owner?<button className="btn compact" disabled={running} onClick={()=>run([d.id],false)}><Play size={13}/>지금 수집</button>:<button className="show-text" onClick={()=>detail(d)}>상세 보기</button>}</td>
      </tr>)}
    </tbody></table></div>
  </section>
}
