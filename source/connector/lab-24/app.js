'use strict';
const $=id=>document.getElementById(id), el=(tag,text,cls)=>{
  const node=document.createElement(tag);
  if(text!=null)node.textContent=text;
  if(cls)node.className=cls;
  return node;
};
const token=location.hash.slice(1)||sessionStorage.getItem('l4')||'';
history.replaceState(null,'','/');
sessionStorage.setItem('l4',token);
const show=v=>v==null||v===''?'—':String(v);
const when=v=>v?new Date(v).toLocaleString('ko-KR'):'—';
const btn=(name,fn,cls)=>{const b=el('button',name,cls);b.onclick=fn;return b};
const tabs=['서비스 경로','장비 · HA','네트워크','SSL 인증서','구성 비교','API 진단','성능 · 이벤트'];
const fields={service:'서비스',vip:'VIP',vport:'가상 포트',proto:'프로토콜',group:'그룹',groupName:'그룹명',real:'Real ID',ip:'Real IP',rport:'운영 포트',configuredPort:'설정 포트',realAdmin:'Real 관리',admin:'그룹 관리',health:'서비스 Health',groupRuntime:'그룹 상태',metric:'분산 방식',check:'검사 설정',runtimeCheck:'운영 검사',persistence:'지속성',timeout:'지속 시간(원값)'};
let slots=[],selected=0,tab=0,serial=0,prev='',closed=false,busy=false;
async function call(op,args={}){
 const r=await fetch('/local',{method:'POST',headers:{'Content-Type':'application/json','X-L4-Local':token},body:JSON.stringify({op,...args}),cache:'no-store',redirect:'error'});
 if(!r.ok)throw Error(r.status===403?'시작 시 열린 브라우저 탭을 사용하세요.':'요청을 처리하지 못했습니다.');
 return r.json();
}
function msg(t){$('alert').textContent=t}
function table(rows,labels){
 if(!rows?.length)return el('p',Array.isArray(rows)?'반환된 행 없음':'수집되지 않음','empty');
 const div=el('div',null,'scroll'), t=el('table'), head=t.createTHead().insertRow(),body=t.createTBody();
 const map=labels||Object.fromEntries([...new Set(rows.flatMap(x=>Object.keys(x)))].map(k=>[k,k]));
 for(const k of Object.values(map))head.append(el('th',k));
 for(const row of rows){
  const tr=body.insertRow();
  for(const key of Object.keys(map)){
   const v=show(row[key]);
   const cell=tr.insertCell();
   cell.textContent=v;
   if(['failed','down','DIS','disabled','미확인'].includes(v)||v.startsWith('HTTP_'))cell.className='red';
   if(['up','ENA','running','OK'].includes(v))cell.className='green';
  }
 }
 div.append(t);return div;
}
function setup(){
 for(const [i,s] of slots.entries()){
  const row=el('div',null,'credentials actions');row.append(el('strong',s.host));
  for(const [name,placeholder] of [['user','장비 계정'],['password','비밀번호']]){
   const input=el('input');input.type=name==='user'?'text':'password';input.autocomplete='off';
   input.id=name+i;input.placeholder=placeholder;input.setAttribute('aria-label',s.host+' '+placeholder);row.append(input);
  }
  for(const [name,text] of [['auto','60초 주기'],['web','웹 연결'],['realStatus','Real 운영 조회'],...(s.controlAvailable?[['control','1회 승인 대기']]:[])]){
   const label=el('label'),c=el('input');c.type='checkbox';c.id=name+i;label.append(c,' '+text);row.append(label);
  }
  row.append(btn('지문 테스트',()=>collect({[s.host]:{test:true}})));
  $('inputs').append(row);
 }
}
function reset(){for(const e of $('inputs').querySelectorAll('input')){e.value='';e.checked=false}$('login').hidden=true}
$('connect').onclick=()=>{$('login').hidden=false;$('login').scrollIntoView({block:'nearest'});$('user0')?.focus()};
$('cancel').onclick=reset;
$('submit').onclick=()=>{
 const forms={};
 for(const [i,s] of slots.entries()){
  const user=$('user'+i).value,password=$('password'+i).value;
  if(!user&&!password)continue;
  if(!user||!password)return msg(s.host+' 계정과 비밀번호 모두 입력하세요.');
  const control=$('control'+i)?.checked===true,auto=$('auto'+i).checked,web=$('web'+i).checked;
  if(control&&(!web||auto))return msg('1회 승인 대기 시 웹 연결을 선택하고 60초 주기는 해제하세요.');
  forms[s.host]={user,password,auto,web,control,realStatus:$('realStatus'+i).checked};
 }
 if(!Object.keys(forms).length)return msg('한 대 이상 입력하세요.');
 reset();collect(forms);
};
async function collect(forms){
 if(busy)return;
 busy=true;$('submit').disabled=true;msg('선택 장비의 저장 지문과 HTTPS 연결을 확인하고 있습니다.');
 try{const result=await call('collect',{forms});msg(Object.entries(result).map(([h,t])=>h+'  '+t).join('　 /　 '));await refresh(true)}
 catch(e){msg('응답을 확인하지 못했습니다. API 진단을 확인하세요. 자동 재시도하지 않습니다.')}
 finally{busy=false;$('submit').disabled=false}
}
function card(s){
 const c=el('article'),r=s.last,d=r?.data||{},line=el('div',null,'line');
 const stale=!s.current||Date.now()-Date.parse(r?.at)>300000;
 const origin={PC:'PC 조회',WEB:'웹 수집 요청',AUTO:'PC 주기 조회'}[r?.source]||'로컬 기록';
 line.append(el('h2',d.sysName||s.host),el('span',!r?'조회 전':r.status==='ok'?(stale?'이전 기록':origin+' 성공'):r.status==='partial'?'부분 수집':'조회 실패','badge '+(!r||stale?'muted':r.status==='ok'?'':'bad')));
 c.append(line,el('p',s.host+'  ·  '+(s.registered?'등록됨':'등록 파일 없음')+'  ·  '+(s.pinned?'지문 저장됨':'지문 확인 필요')));
 const m=el('div',null,'metrics');
 for(const [name,v] of [['MP CPU (%)',d.mpCpuStatsUtil4Seconds],['MP 메모리 (%)',r?.memory],['SLB 세션',d.switchCapSLBSessionsCurrEnt],['CPS',d.slbStatCPSSwitch]]){
  const z=el('div');z.append(el('small',name),el('b',show(v)));m.append(z);
 }
 c.append(m,el('p','마지막 시도  '+when(r?.at)+'  ·  '+origin),el('p','HA  '+show(r?.role)+'　/　VRRP  '+show(d.vrrpInfoHAState)+'　/　처리량(원값)  '+show(d.slbStatThroughputSwitch)));
 if(r?.insights) c.append(el('p',r.insights.haReason));
 if(s.diagnosis?.message)c.append(el('div',s.diagnosis.message,'warn'));
 if(r?.alarms.length)c.append(el('div',r.alarms.join('  ·  '),'warn'));
 if(s.error)c.append(el('div',s.error,'warn'));
 const modes=el('div',null,'actions');
 const phases={idle:'로그인 전',auth:'인증·권한 중단',expired:'세션 만료',failed:'수집 중단',closed:'연결 종료',tls:'지문 일치 · 로그인 전',pc:'PC 전용',busy:'조회 중',web:'웹 조회 준비'};
 modes.append(el('span',phases[s.phase]||'웹 연결 꺼짐','badge '+(s.web?'':'muted')),el('small',s.busy?'조회 중':(s.scheduled?'자동 60초':'자동 꺼짐')+(s.seconds?' · '+s.seconds+'초 남음':'')));
  if(s.armed)modes.append(el('strong','1회 승인 대기 · 장비 변경 전 별도 PC 확인','red'));
  if(s.web||s.scheduled)modes.append(btn('연결 종료',async()=>{await call('stop',{host:s.host});refresh(true)},'tiny'));
 c.append(modes);
 if(s.sent)c.append(el('p','PC → 웹 응답 '+when(s.sent*1000)+' · 웹 저장 여부 별도 확인'));
 return c;
}
async function draw(){
 const v=$('view'),s=slots[selected],r=s.last,d=r?.data||{},seq=++serial;
 v.replaceChildren();
 $('devices').replaceChildren(...slots.map((x,i)=>btn(x.host,()=>{selected=i;draw()},i===selected?'current':'')));
 $('tabs').replaceChildren(...tabs.map((t,i)=>btn(t,()=>{tab=i;draw()},tab===i?'active':'')));
 $('export').disabled=!r?.links.length;
 function block(title,rows,labels){v.append(el('h3',title),table(rows,labels))}
 if(!r){v.append(el('p','연결 및 일괄 조회에서 장비를 선택하세요.','empty'));return}
 if(tab===0){
  v.append(el('p','VIP → 가상 포트 → 그룹 → Real Server　·　후보 설정과 운영 상태를 함께 표시합니다. ENA는 정상 응답을 보장하지 않습니다.'));
  const insight=r.insights, members=r.links.filter(x=>x.real);
  if(insight?.serviceRows?.length){
   block('서비스별 상태',insight.serviceRows,{service:'서비스',vip:'VIP',vport:'가상 포트',group:'그룹',members:'멤버',up:'정상',failed:'실패',unknown:'미확인',enabledFailed:'ENA 중 실패',risk:'판정'});
   if(insight.unreferencedReals?.length)v.append(el('p','그룹 운영 표에서 참조되지 않은 Real ID · '+insight.unreferencedReals.join(', '),'warn'));
  }
  block('서비스 멤버 '+members.length+'건',members,fields);
  block('Real Server 전체 목록',d.SlbNewCfgEnhRealServerTable?.map(x=>({...x,admin:({'2':'ENA','3':'DIS'})[x.State]||'미확인'})),{Index:'ID',Name:'이름',IpAddr:'주소',admin:'관리',State:'설정 코드'});
 }else if(tab===1){
  const labels={sysName:'호스트명',agPlatformIdentifier:'모델',agSoftwareVersion:'AlteonOS',agSwitchUpTime:'가동 시간',agFormFactor:'Form factor',haSwitchInfoState:'Switch HA',vrrpInfoHAState:'VRRP HA',mpMemStatsTotal:'MP 메모리 전체(원값)',mpMemStatsFree:'MP 여유 메모리(원값)'};
  if(r.insights)v.append(el('p',r.insights.haReason));
  block('시스템 정보',Object.entries(labels).map(([k,n])=>({name:n,value:d[k],api:k})),{name:'항목',value:'응답',api:'API 필드'});
  block('VRRP 가상 라우터',r.vrrp,{Index:'ID',role:'역할',Priority:'우선순위',Ownership:'소유권 코드'});
  block('HA 서비스',d.HaServiceInfoTable);
 }else if(tab===2){
  for(const [k,n] of [['IpIntfInfoTable','IP 인터페이스'],['VlanInfoTable','VLAN'],['IpRouteInfoTable','라우팅'],['PortInfoTable','물리 포트']]){
   const rows=d[k]?.map(x=>['PortInfoTable','IpIntfInfoTable'].includes(k)?{...x,linkState:({1:'up',2:'down',3:'disabled',4:'inoperative'})[x.Link??x.Status]}:x);
   block(n,rows);
  }
 }else if(tab===3){
  v.append(el('p','인증서 유형만 표시합니다. 만료일은 장비가 반환한 Expirty 원문입니다.'));
  block('인증서 목록',r.certs,{ID:'ID',Name:'이름',Type:'유형 코드',Expirty:'만료일',Status:'상태 코드'});
 }else if(tab===4){
  const tools=el('div',null,'actions'),out=el('div');
  let count=0;
  async function compare(host){
   const id=++count;const diff=await call('diff',{host});
   if(seq!==serial||id!==count)return;
   out.replaceChildren();
   if(diff.error){out.append(el('p',diff.error));return}
   out.append(el('p',diff.labels.join('　↔　')),el('p','수집 필드 기준 차이 '+diff.changes.length+'개 표 · 전체 구성 덤프는 포함되지 않습니다.'));
   if(diff.missing.length)out.append(el('p','비교 제외 '+diff.missing.join(', ')));
   for(const x of diff.changes){
    const box=el('details');box.append(el('summary',x.table+'　('+x.left.length+' / '+x.right.length+')'));
    const pair=el('div',null,'split');
    for(const [i,rows] of [x.left,x.right].entries()){
     const col=el('div');col.append(el('b',diff.labels[i]),...rows.map(line=>el('pre',line)));pair.append(col);
    }
    box.append(pair);out.append(box);
   }
  }
  tools.append(btn('두 장비 비교',()=>compare()),btn('선택 장비 직전 수집과 비교',()=>compare(s.host)));v.append(tools,out);await compare();
 }else if(tab===5){
  const evidence=s.diagnosis;
  if(evidence)v.append(el('p','GET 성공 '+evidence.succeeded+' / '+evidence.count+'건 · 요청 소요 합계 '+evidence.elapsed+' ms'));
  if(evidence?.message)v.append(el('div',evidence.message,'warn'));
  v.append(el('p','HTTP 401은 해당 장비의 인증을 즉시 중단합니다. 첫 요청과 이후 요청을 구분해 확인하세요. 403은 API 권한 확인이 필요합니다.'));
  block('GET 요청 순서',r.events.map((x,i)=>({...x,num:i+1})),{num:'#',http:'HTTP',result:'결과',ms:'ms',rows:'행',challenge:'인증 유형',path:'경로'});
 }else{
  const data=await call('history',{host:s.host});if(seq!==serial)return;
  block('최근 30회 · 임계치 MP CPU 85% / 메모리 90%',data.map(x=>({...x,at:when(x.at),alarms:x.alarms.join(' · ')})),{at:'수집 시각',source:'경로',status:'결과',cpu:'CPU %',memory:'메모리 %',sessions:'세션',cps:'CPS',alarms:'이벤트'});
 }
}
$('export').onclick=()=>{
 const {host,last}=slots[selected];
 const quote=x=>{let t=show(x);if(/^[\s]*[=+@-]/.test(t))t="'"+t;return '"'+t.replaceAll('"','""')+'"'};
 const lines=[['장비','시각',...Object.values(fields)],...last.links.map(x=>[host,last.at,...Object.keys(fields).map(k=>x[k])])];
 const link=el('a');link.href=URL.createObjectURL(new Blob(['\uFEFF'+lines.map(row=>row.map(quote).join(',')).join('\r\n')],{type:'text/csv;charset=utf-8'}));link.download='Alteon-'+host+'.csv';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000);
};
$('quit').onclick=async()=>{
 if(!confirm('로컬 조회와 웹 중계를 종료할까요?'))return;
 await call('quit');closed=true;sessionStorage.removeItem('l4');document.body.replaceChildren(el('p','프로그램을 종료했습니다. 창을 닫아주세요.','empty'));
};
async function refresh(force=false){
 if(closed)return;
 try{
  const state=await call('status');if(closed)return;slots=state.slots;
  if(!$('inputs').children.length){
   if(slots.some(s=>s.controlAvailable)){
    document.querySelector('.mode').textContent='장비별 1회 승인 선택 가능 · 기본 조회 전용';
    $('login').querySelector('p').textContent='1회 승인 대기는 웹 연결을 켜고 60초 주기를 끈 장비에만 적용됩니다. 5분 안에 웹에서 수집 후 PC 승인창에서 대상과 사유를 확인하세요. 승인 요청은 취소와 실패를 포함해 한 번만 처리합니다.';
   }
   setup();
  }
  $('cards').replaceChildren(...slots.map(card));
  const stamp=slots.map(x=>[x.last?.at,x.last?.status,x.last?.source,x.phase].join('|')).join();
  if(force||prev!==stamp){prev=stamp;await draw()}
 }catch(e){if(!closed)msg('로컬 연결을 확인하세요. '+e.message)}
}
refresh(true);setInterval(()=>refresh(),5000);

