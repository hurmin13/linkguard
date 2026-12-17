"""Loopback-only operations console for the signed v2.8 relay."""
import concurrent.futures as futures
import json
import os
import secrets
import sys
import threading
import time
import webbrowser
import hmac
from pathlib import Path
import alteon_ro as a
import inventory as inv
import diagnostics
from network_projection import project as network_facts

BASE=Path(__file__).resolve().parent

class CachedAPI:
    def __init__(self,rec):
        self.rec=rec
    def request(self,path,method='GET',data=None):
        if method!='GET' or data is not None or path not in a.PATHS:
            raise ValueError()
        key=path.split('/')[-1]
        return {key:self.rec['data'][key]}

def web_snapshot(lab,rec):
    if rec['status']!='ok':
        events=[e for e in rec['events'] if e['result']!='OK']
        err=next((e for e in events if e.get('http') in (401,403)),events[0] if events else None)
        reason=err['result']+' · '+err['path'] if err else '수집 실패'
        if err and err.get('http')==401:
            reason+=' · 자동 재인증 중지 · 관리 PC에서 해당 장비 계정 확인'
        raise lab.Problem(reason)
    # The verified v2.8 adapter builds opaque IDs with this same helper.
    from vendors import key as object_id
    d=rec['data']
    for table,keys in ((a.VIRTUAL,('VirtServerIndex',)), (a.GROUP,('Index',)),
                       (a.REAL,('Index',)), (a.PART,('ServSeventhPartIndex','SeventhPartIndex')),
                       (a.OPER,('RealServGroupIndex','ServIndex')),
                       (a.LIVE,('VirtServIndex','SvcIndex','RealServIndex'))):
        rows=d.get(table,[])
        if len(inv.index(rows,*keys))!=len(rows):
            raise lab.Problem('Alteon 식별자 누락 또는 중복 · '+table)
    identities={}
    for svc in d.get(a.SERVICE,[]):
        if any(svc.get(k) in ('',None) for k in ('ServIndex','Index')):
            raise lab.Problem('서비스 식별자 누락')
        ident=[str(svc['ServIndex']),str(svc['Index'])]
        label='/'.join(ident)
        if label in identities:
            raise lab.Problem('중복되거나 모호한 서비스 식별자')
        identities[label]=ident
    adapter=lab.relay.ADAPTERS['Alteon'](CachedAPI(rec))
    result=adapter.execute({'kind':'sync'},False)
    result['writable']=False
    snap=result['snapshot']
    snap['haRole']=inv.role(d)
    cpu=d.get('mpCpuStatsUtil4Seconds')
    if type(cpu) in (int,float) and 0<=cpu<=100:
        snap['cpu']=cpu
    facts={'hostname':d.get('sysName'),'model':d.get('agPlatformIdentifier'),
           'uptime':d.get('agSwitchUpTime'),'switchState':d.get('haSwitchInfoState'),
           'vrrpState':d.get('vrrpInfoHAState'),'memory':inv.memory(d),
           'sessions':d.get('switchCapSLBSessionsCurrEnt'),'cps':d.get('slbStatCPSSwitch'),
           'throughput':d.get('slbStatThroughputSwitch')}
    for key in ('sessions','cps'):
        if type(facts[key])!=int or not 0<=facts[key]<2**53:
            facts[key]=None
    if not isinstance(facts['hostname'],str):
        facts['hostname']=None
    for key in ('model','uptime','switchState','vrrpState','throughput'):
        raw=facts[key]
        facts[key]=str(raw) if type(raw) in (str,int,float) else None
    facts['vrrp']=[{'index':str(x['Index']),'state':inv.code(x.get('State'),inv.VSTATE)}
                   for x in d.get(a.VRRP,[]) if x.get('Index') is not None]
    for table,field,name in [('PortInfoTable','Link','ports'),('IpIntfInfoTable','Status','interfaces')]:
        if table in d:
            facts[name]={'total':len(d[table]),'down':sum(str(x.get(field))=='2' for x in d[table])}
    if network:=network_facts(d):
        facts['network']=network
    snap['alteon']={k:v for k,v in facts.items() if v is not None}
    # Topology has one placeholder per empty service. It is useful for the
    # metric and persistence, but never represents a real server.
    services={s['id']:s for s in snap['services']}
    members={(m['serviceId'],m['name']):m for m in snap['members']}
    if len(services)!=len(snap['services']) or len(members)!=len(snap['members']):
        raise lab.Problem('서비스 또는 그룹 멤버 중복')
    populated={str(op['RealServGroupIndex']) for op in d.get(a.OPER,[])}
    real_rows=d.get(a.REAL_OPER,[])
    real_states={str(r['Index']):inv.code(r.get('Status'),inv.ADMIN) for r in real_rows if r.get('Index') is not None}
    if len(real_states)!=len(real_rows):
        raise lab.Problem('Real 운영 정보 식별자 누락 또는 중복')
    seen=set()
    empty=0
    for row in inv.topology(d):
        ident=identities.get(row['service'])
        if not ident or not row['group'] or not row['vip']:
            raise lab.Problem('서비스와 VIP 또는 그룹 연결 미확인')
        proto=row['proto'] if row['proto'] in inv.PROTO.values() else '—'
        sid=object_id('svc',ident,row['vip'],int(row['vport'] or 0),proto,row['group'])
        s=services.get(sid)
        if not s or s['group']!=row['group'] or s['vip']!=row['vip']:
            raise lab.Problem('서비스 식별 실패')
        seen.add(sid)
        s['algorithm']=row['metric']
        s['persistence']=row['persistence']
        if not row['real'] and row['group'] not in populated:
            empty+=1
            continue
        m=members.pop((sid,row['real']),None)
        if not m or not row['ip'] or m['ip']!=row['ip']:
            raise lab.Problem('서비스별 멤버 식별 실패')
        if m['port']!=int(row['rport'] or row['configuredPort'] or 0):
            raise lab.Problem('서비스와 Real Port 매핑 불일치')
        m['enabled']={'ENA':1,'DIS':0}.get(row['admin'],-1)
        m['health']={'up':'up','failed':'down'}.get(row['health'],'unknown')
        m['blocked']='읽기 전용 · 제어 잠금'
        m['realAdmin']=row['realAdmin']
        m['groupRuntime']=row['groupRuntime'] if row['groupRuntime'] in ('running','failed','disabled','overloaded') else inv.U
        if a.REAL_OPER in d:
            status=real_states.get(row['real'],inv.U)
            m['operReal']=status if status in ('ENA','DIS') else inv.U
        m['check']=str(row['check']) if row['check'] is not None else inv.U
        m['runtimeCheck']=str(row['runtimeCheck']) if row['runtimeCheck'] is not None else inv.U
    if members or seen!=set(services) or len(seen)!=len(identities):
        raise lab.Problem('서비스 또는 그룹 멤버 매핑 누락')

    notes=['Alteon 읽기 전용','HA '+snap['haRole']]
    if hasattr(inv,'insights'):
        reason=inv.insights(d).get('haReason')
        if reason:
            notes.append(str(reason)[:120])
    if facts['hostname']:
        notes.append('호스트 '+str(facts['hostname'])[:80])
    for name,label in (('ports','포트'),('interfaces','IP 인터페이스')):
        counts=facts.get(name)
        if counts and counts['down']:
            notes.append(f"{label} down {counts['down']}/{counts['total']}")
    if empty:
        notes.append(f'멤버 없는 서비스 {empty}건')
    enabled=[m for m in snap['members'] if m['enabled']==1]
    if enabled:
        failed=sum(m['health']=='down' for m in enabled)
        notes.append(f'그룹 ENA 멤버 {len(enabled)}건 중 Health 실패 {failed}건')
        unknown=sum(m['health']=='unknown' for m in enabled)
        if unknown:
            notes.append(f'Health 미확인 {unknown}건')
    snap['note']=' · '.join(notes)[:480]
    return result

class SignedRead:
    def __init__(self,slot):
        self.slot=slot
    def execute(self,job,writable):
        s=self.slot
        if job.get('kind')!='sync' or writable:
            raise s.lab.Problem('조회 전용')
        with s.lock:
            if s.bridge is None or s.bridge.adapter is not self or not s.valid():
                raise s.lab.Problem('웹 조회 세션 만료')
            return web_snapshot(s.lab,s.fetch('WEB'))

class Slot:
    def __init__(self,manager,host):
        self.manager=manager
        self.lab=manager.lab
        self.host=host
        self.lock=threading.Lock()
        self.reader=self.bridge=None
        self.until=self.due=0
        self.error=''
        self.last=next(inv.samples(host,1),None)
        self.current=False
        self.session='idle'
    def valid(self):
        reader=self.reader
        return reader is not None and not reader.fatal and time.monotonic()<self.until
    def forget(self):
        if self.reader:
            self.reader.stop()
        self.reader=self.bridge=None
        self.until=self.due=0
        self.manager.publish()
    def store(self,rec):
        self.last=rec
        self.current=True
        if rec['status']!='ok':
            self.session='auth' if any(e.get('http') in (401,403) for e in rec['events']) else 'failed'
        try:
            a.save(rec)
            self.error=''
        except Exception:
            self.error='PC 결과 저장 실패 · 폴더 권한 및 여유 공간 확인'
            self.forget()
            self.session='failed'
        return rec
    def fetch(self,source,held=False):
        from contextlib import nullcontext
        try:
            c=a.registry(self.lab)[0].get(self.host)
            if not c or c!=self.reader.client.c or not hmac.compare_digest(
                self.lab.parse_pin(self.lab.pin_path(c).read_text('ascii')),self.reader.client.pin):
                raise a.Block('REGISTRATION_CHANGED')
            with nullcontext() if held else a.exclusive(self.host):
                rec=self.reader.collect()
            rec['source']=source
        except Exception as exc:
            rec=a.failure(self.host,str(exc) if isinstance(exc,a.Block) else type(exc).__name__,source)
        if rec['status']!='ok' or not self.valid():
            self.forget()
        elif self.due:
            self.due=time.monotonic()+60
        return self.store(rec)
    def enter(self,form):
        if not self.lock.acquire(False):
            return '진행 중 · 중복 요청 생략'
        try:
            self.forget()
            self.session='idle'
            approved=form.get('control') is True
            if approved and (not self.manager.approvals or form.get('web') is not True or form.get('auto') is True):
                return '승인 전용 실행과 웹 연결이 필요합니다. 자동 조회는 끄세요.'
            self.manager.server.sent.pop(self.host,None)
            c=a.registry(self.lab)[0].get(self.host)
            if not c:
                self.store(a.failure(self.host,'NO_REGISTRATION'))
                return '등록 파일 확인 필요'
            stage='tls'
            try:
                client=a.tls(self.lab,c)
                if form.get('test') is True:
                    self.error=''
                    self.session='tls'
                    return '저장 지문 일치 · TLS 검증 성공 (인증 전)'
                stage='input'
                self.reader=a.Reader(client,form['user'],form['password'])
                self.reader.control=approved
                self.reader.real_status=approved or form.get('realStatus') is True
            except Exception as exc:
                code=diagnostics.local_code(exc,stage)
                self.store(a.failure(self.host,code))
                return diagnostics.MESSAGES[code]
            self.until=time.monotonic()+(300 if approved else 900)
            rec=self.fetch('PC')
            if self.valid() and form.get('web') is True:
                if approved:
                    from approved_control import ApprovalRelay
                    bridge=ApprovalRelay(self,c)
                else:
                    bridge=self.lab.relay.Relay(c,None,writable=False)
                    bridge.adapter=SignedRead(self)
                self.bridge=bridge
            if self.valid() and form.get('auto') is True:
                self.due=time.monotonic()+60
            if not self.bridge and not self.due:
                self.forget()
            if rec['status']=='ok' and not self.error:
                self.session='web' if self.bridge else 'pc'
            self.manager.publish()
            return {'ok':'조회 완료','partial':'부분 수집 · 자동 조회 중지','failed':'실패 · 재인증 중지'}[rec['status']]
        finally:
            self.lock.release()
    def tick(self):
        if self.lock.acquire(False):
            try:
                if self.reader and not self.valid():
                    self.forget()
                    self.session='expired'
                elif self.due and time.monotonic()>=self.due:
                    self.fetch('AUTO')
            finally:
                self.lock.release()
    def phase(self):
        if self.lock.locked():
            return 'busy'
        if self.session=='web' and not (self.bridge and self.valid()):
            return 'expired'
        return self.session
    def state(self):
        remaining=max(0,int(self.until-time.monotonic()))
        last=self.last
        return dict(host=self.host,web=bool(self.bridge and self.valid()),scheduled=bool(self.due and self.valid()),
                    controlAvailable=self.manager.approvals,armed=bool(self.valid() and getattr(self.bridge,'approved_control',False)),
                    seconds=remaining,busy=self.lock.locked(),sent=self.manager.server.sent.get(self.host),
                    current=self.current,phase=self.phase(),diagnosis=diagnostics.report(last) if last else None,
                    error=self.error,last=inv.summary(last) if last else None)

class Manager:
    def __init__(self,lab,server):
        self.lab=lab
        self.server=server
        self.approvals='--approved-control' in sys.argv
        self.server.sent={}
        self.token=secrets.token_urlsafe(32)
        self.last_local=time.monotonic()
        self.publication=threading.Lock()
        self.slots={host:Slot(self,host) for host in a.HOSTS}
        self.closing=threading.Event()
        self.publish()
    def publish(self):
        with self.publication:
            active={}
            for s in self.slots.values():
                b=s.bridge
                if b and s.valid():
                    active[b.config['deviceId']]=b
            self.server.publish({str(i):c for i,c in enumerate(a.registry(self.lab)[0].values(),1)},active,bool(active))
    def watch(self,slot):
        while not self.closing.wait(1):
            slot.tick()
    def handle(self,body):
        op=body['op']
        if op=='status':
            files,notes=a.registry(self.lab)
            return dict(slots=[dict(s.state(),registered=s.host in files,
                   pinned=s.host in files and self.lab.pin_path(files[s.host]).is_file()) for s in self.slots.values()],
                   notes=len(notes))
        if op=='collect':
            forms=body['forms']
            if not isinstance(forms,dict) or not forms or set(forms)-set(a.HOSTS):
                raise ValueError()
            for f in forms.values():
                if not isinstance(f,dict) or (f.get('test') is not True and
                    not all(isinstance(f.get(k),str) and 0<len(f[k])<=512 for k in ('user','password'))):
                    raise ValueError()
            with futures.ThreadPoolExecutor(2) as pool:
                jobs={host:pool.submit(self.slots[host].enter,form) for host,form in forms.items()}
                answers={}
                for h,j in jobs.items():
                    try:
                        answers[h]=j.result()
                    except Exception:
                        with self.slots[h].lock:
                            self.slots[h].forget()
                        answers[h]='독립 조회 오류 · 세션 잠금'
                return answers
        if op=='stop':
            slot=self.slots[body['host']]
            with slot.lock:
                slot.forget()
                slot.session='closed'
            return {}
        if op=='diff':
            if body.get('host'):
                pair=list(inv.samples(body['host'],2))
            else:
                pair=[s.last for s in self.slots.values()]
            if len(pair)!=2 or not all(r and r['status']=='ok' for r in pair):
                return dict(error='완전한 수집 결과 2건이 필요합니다.')
            return dict(labels=[r['host']+' · '+r['at'] for r in pair],**inv.diff(*(r['data'] for r in pair)))
        if op=='history':
            return [{'at':r['at'],'status':r['status'],'source':r['source'],
                     'cpu':r['data'].get('mpCpuStatsUtil4Seconds'),'memory':inv.memory(r['data']),
                     'sessions':r['data'].get('switchCapSLBSessionsCurrEnt'),'cps':r['data'].get('slbStatCPSSwitch'),
                     'alarms':inv.summary(r)['alarms']} for r in inv.samples(body['host'],30)]
        if op=='quit':
            self.closing.set()
            threading.Thread(target=self.server.shutdown,daemon=True).start()
            return {}
        raise ValueError()

def handler(lab):
    class Handler(lab.LabHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(10)
        def host_ok(self):
            return self.headers.get_all('Host')==['127.0.0.1:'+str(self.server.server_port)]
        def end_headers(self):
            self.send_header('Referrer-Policy','no-referrer')
            self.send_header('X-Frame-Options','DENY')
            self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
            super().end_headers()
        def do_GET(self):
            files={'/':('index.html','text/html'),'/app.js':('app.js','text/javascript'),'/style.css':('style.css','text/css')}
            if not self.host_ok() or self.path not in files:
                return self.reply(403,{})
            file,typ=files[self.path]
            raw=(BASE/file).read_bytes()
            self.send_response(200)
            self.send_header('Content-Type',typ+'; charset=utf-8')
            self.send_header('Content-Length',str(len(raw)))
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('Cache-Control','no-store')
            self.end_headers()
            self.wfile.write(raw)
        def allowed(self):
            if self.path=='/lab-state':
                return self.host_ok() and self.headers.get_all('Origin')==[lab.relay.ORIGIN]
            return super().allowed()
        def do_POST(self):
            if self.path=='/lab-state':
                if not self.allowed() or self.headers.get_content_type()!='application/json':
                    return self.reply(403,{})
                try:
                    n=int(self.headers['Content-Length'])
                    if not 0<n<=1024 or self.headers.get('Transfer-Encoding'):
                        raise ValueError()
                    ident=json.loads(self.rfile.read(n))['deviceId']
                    known,_,_=self.server.state
                    if not isinstance(ident,str) or ident not in known:
                        return self.reply(404,{'error':'등록 정보와 허용 범위를 확인하세요.'})
                    slot=self.server.manager.slots[known[ident][1]]
                    mode='web' if slot.bridge and slot.valid() else 'pc'
                    return self.reply(200,dict(lab='2.3-RO',build='2.4.0',mode=mode,phase=slot.phase()))
                except (ValueError,KeyError,TypeError,OSError,RecursionError):
                    return self.reply(400,{})
            if self.path!='/local':
                return super().do_POST()
            m=self.server.manager
            if (not self.host_ok() or self.headers.get_all('Origin')!=['http://'+self.headers['Host']]
                or self.headers.get_content_type()!='application/json' or self.headers.get('Transfer-Encoding')
                or not hmac.compare_digest(self.headers.get('X-L4-Local','').encode(),m.token.encode())):
                return self.reply(403,{})
            try:
                n=int(self.headers['Content-Length'])
                if not 0<n<=16384:
                    raise ValueError()
                body=json.loads(self.rfile.read(n))
                m.last_local=time.monotonic()
                result=m.handle(body)
            except (TypeError,KeyError,ValueError,RecursionError,AttributeError):
                return self.reply(400,{'error':'요청 형식 또는 대상 확인 필요'})
            except Exception:
                return self.reply(500,{'error':'로컬 처리 실패'})
            self.reply(200,result)
    return Handler

def start(lab):
    if os.name!='nt':
        os.umask(0o077)
    try:
        server=lab.SoleServer(('127.0.0.1',lab.relay.PORT),handler(lab))
    except OSError:
        raise SystemExit('127.0.0.1:18741 사용 중 · 기존 창을 Q로 종료한 뒤 다시 실행하세요.')
    with server:
        manager=server.manager=Manager(lab,server)
        worker=threading.Thread(target=server.serve_forever,daemon=True)
        worker.start()
        try:
            if not lab.check_port(server):
                raise SystemExit('중계 프로세스 확인 실패')
            for slot in manager.slots.values():
                threading.Thread(target=manager.watch,args=(slot,),daemon=True).start()
            url='http://127.0.0.1:'+str(server.server_port)+'/#'+manager.token
            if sys.stdout:
                print('L4 Unify 2.4 · '+('장비별 1회 승인 선택 가능' if manager.approvals else '조회 전용')+' · 브라우저에서 종료 또는 Ctrl+C',flush=True)
            if '--headless' in sys.argv:
                if not sys.stdout or not sys.stdout.isatty():
                    raise SystemExit('대화형 터미널에서 실행하세요.')
                print('이 PC에서만 사용할 일시 접근 주소',url)
            elif not webbrowser.open(url):
                raise SystemExit('기본 브라우저 확인 필요 · 터미널에서 --headless 사용 가능')
            while worker.is_alive():
                worker.join(0.5)
                if time.monotonic()-manager.last_local>1200 and not any(s.valid() for s in manager.slots.values()):
                    break
        finally:
            manager.closing.set()
            server.shutdown()
            for slot in manager.slots.values():
                with slot.lock:
                    slot.forget()

