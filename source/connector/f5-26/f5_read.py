"""L4 Unify 2.6.1. BIG-IP iControl REST GET only, explicit tenant scope."""
import base64
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit, parse_qsl, unquote

sys.path.insert(0,str(Path(__file__).resolve().parent))
import bridge_base as lab
from vendors import F5, Problem, optional, f5path, split_port

HOSTS=('192.0.2.40','192.0.2.41','192.0.2.43','192.0.2.44')
HOME=Path(os.environ.get('LOCALAPPDATA') or Path.home())/'L4-Unify'/'F5RO25'
ROOT=Path(os.environ.get('L4_F5_REGISTRY') or HOME/'links')
VERSION='2.6.1'
NAMES='/mgmt/tm/sys/global-settings?$select=hostname'
VOLUME='/mgmt/tm/sys/software/volume'
VS='/mgmt/tm/ltm/virtual'
POOL='/mgmt/tm/ltm/pool'
FIXED={VOLUME,'/mgmt/tm/cm/failover-status','/mgmt/tm/sys/cpu',VS+'/stats'}
MEMBERS=re.compile(r'/mgmt/tm/ltm/pool/(?:~[\w.%:-]+){2,}/members',re.ASCII)
POLICIES=re.compile(r'/mgmt/tm/ltm/virtual/(?:~[\w.%:-]+){2,}/policies',re.ASCII)
NETWORK={
    'vlans':('/mgmt/tm/net/vlan','fullPath,tag','tm:net:vlan:vlancollectionstate'),
    'selfIps':('/mgmt/tm/net/self','fullPath,address,vlan','tm:net:self:selfcollectionstate'),
    'routes':('/mgmt/tm/net/route','fullPath,network,gw','tm:net:route:routecollectionstate'),
    'certificates':('/mgmt/tm/sys/file/ssl-cert','fullPath,expirationDate','tm:sys:file:ssl-cert:ssl-certcollectionstate'),
}


class Abort(Exception):
    """Never swallowed by the legacy adapter's optional metric handler."""


def allowed(c):
    return (c.get('host') in HOSTS and c.get('vendor')=='F5' and
            type(c.get('port')) is int and c['port']==443 and c.get('origin')==lab.relay.ORIGIN
            and not re.search(r'f5[\s_-]*os',c.get('name',''),re.I))


def registry():
    records=[]
    for f in ROOT.glob('l4-*.json'):
        try:
            item=lab.read_file(f)
            if allowed(item) and f.name=='l4-'+item['deviceId']+'.json':
                records.append(item)
        except (ValueError,OSError,TypeError,KeyError):
            continue
    return {c['host']:c for c in records if sum(x['host']==c['host'] or
        x['deviceId']==c['deviceId'] for x in records)==1}


def allowed_path(path):
    if not isinstance(path,str) or len(path)>3000 or not path.isascii() or any(
            ord(x)<33 or ord(x)>126 or x in '\\#' for x in path):
        return False
    if path in FIXED or path==NAMES:return True
    u=urlsplit(path)
    if u.netloc or u.scheme or path.startswith('//'):return False
    fields=next((v[1] for v in NETWORK.values() if v[0]==u.path),None)
    if not fields and u.path not in (VS,POOL):
        if not MEMBERS.fullmatch(u.path) and not POLICIES.fullmatch(u.path):return False
        parts=unquote(u.path.split('/')[-2])[1:].split('~')
        if any(not re.fullmatch(r'[A-Za-z0-9_.:% -]+',s) or s in ('.','..') or
               re.search('%[a-fA-F0-9]{2}',s) for s in parts):return False
    keys=set()
    for k,v in parse_qsl(u.query,keep_blank_values=True):
        if k in keys:return False
        keys.add(k)
        if k=='$select':
            expected = fields or ('fullPath,loadBalancingMode,monitor' if u.path==POOL else
                'fullPath,destination,ipProtocol,pool,persist,sourceAddressTranslation,rules,policiesReference'
                if u.path==VS else 'fullPath' if POLICIES.fullmatch(u.path) else None)
            if v!=expected:return False
            continue
        if k in ('$skip','$top') and re.fullmatch('[0-9]{1,7}',v):continue
        if k=='ver' and re.fullmatch(r'[0-9.]{1,24}',v):continue
        return False
    return not fields or '$select' in keys


def saved_pin(c):
    path=lab.pin_path(c)
    if path.is_symlink():raise Abort('인증서 지문 경로 확인 필요')
    if not path.exists():return None
    if not path.is_file() or path.stat().st_size>256:raise Abort('저장 지문 확인 필요')
    return lab.parse_pin(path.read_text('ascii'))


class Transport:
    def __init__(self,c,manual=''):
        if not allowed(c):raise Abort('승인된 BIG-IP 테넌트와 HTTPS 443만 지원합니다.')
        self.c=dict(c)
        self.auth=None
        self.events=[]
        self.deadline=0
        known=saved_pin(c)
        if manual and known is not None and not hmac.compare_digest(known,lab.parse_pin(manual)):
            raise Abort('기존 신뢰 지문을 교체할 수 없습니다.')
        self.pin=known or (lab.parse_pin(manual) if manual else None)
        if self.pin:
            # Fetch the public leaf only. An independently verified digest is
            # mandatory before this certificate can be used for HTTPS.
            pem=ssl.get_server_certificate((c['host'],443),timeout=7)
            lab.check_pin(ssl.PEM_cert_to_DER_cert(pem),self.pin)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname=False  # exact registration + leaf pin replaces DNS identity
            ctx.verify_mode=ssl.CERT_REQUIRED
            ctx.load_verify_locations(cadata=pem)
            ctx.verify_flags |= getattr(ssl,'VERIFY_X509_PARTIAL_CHAIN',0)
        else:
            ctx=ssl.create_default_context(cafile=c.get('_ca') or None)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        self.ctx=ctx
        self.connection().close()
        if manual and known is None:
            f=lab.pin_path(c)
            f.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            with f.open('x',encoding='ascii') as fp:fp.write(self.pin.hex())

    def connection(self):
        if not allowed(self.c) or self.ctx.verify_mode!=ssl.CERT_REQUIRED:
            raise Abort('TLS 설정 확인 필요')
        if not self.pin and not self.ctx.check_hostname:raise Abort('인증서 확인 필요')
        conn=http.client.HTTPSConnection(self.c['host'],443,context=self.ctx,timeout=8)
        conn.auto_open=False
        try:
            conn.connect()
            if self.pin:lab.check_pin(conn.sock.getpeercert(binary_form=True),self.pin)
            return conn
        except BaseException:
            conn.close()
            raise

    def start(self,user,password):
        if not user or not password or user!=user.strip() or ':' in user or len(user)>256 or len(password)>512 or any(ord(ch)<32 for ch in user+password):
            raise Abort('입력값 확인 필요')
        self.auth='Basic '+base64.b64encode((user+':'+password).encode('utf8')).decode('ascii')

    def request(self,path,method='GET',data=None):
        if (method!='GET' or data is not None or not self.auth or not allowed(self.c)
            or not allowed_path(path) or time.monotonic()>=self.deadline or len(self.events)>=600):
            raise Abort('조회 범위 또는 유효 시간 초과')
        t=time.monotonic()
        row=dict(path=path.partition('?')[0],http=None,result='중단')
        self.events.append(row)
        conn=None
        try:
            conn=self.connection()
            conn.request('GET',path,headers={'Authorization':self.auth,'Accept':'application/json','Connection':'close'})
            r=conn.getresponse()
            row['http']=r.status
            if r.status!=200:
                row['result']='HTTP '+str(r.status)
                msg=row['result']+' · '+row['path']
                if r.status in (401,403):
                    self.auth=None
                    raise Abort(msg+' · 인증·권한 확인, 재시도 중지')
                if r.status in (400,404,405):raise Problem(msg)
                raise Abort(msg)
            raw=r.read(16*1024*1024+1)
            if len(raw)>16*1024*1024:raise Abort('응답 크기 초과')
            value=json.loads(raw)
            if not isinstance(value,dict):raise Abort('BIG-IP 응답 형식 오류')
            if str(value.get('code','')).isdigit() and int(value['code'])>=400:
                self.auth=None
                row['result']='API '+str(value['code'])
                raise Abort(row['result']+' · '+row['path'])
            if isinstance(value.get('items'),list):row['count']=len(value['items'])
            row['result']='OK'
            return value
        except (OSError,http.client.HTTPException,ValueError,RecursionError) as e:
            self.auth=None
            raise Abort('HTTPS 또는 응답 오류 · '+row['path']) from e
        finally:
            if conn:conn.close()
            row['ms']=round((time.monotonic()-t)*1000)

    def close(self):
        self.auth=None


class BigIP(F5):
    def __init__(self,api):
        super().__init__(api)
        self.vs={}
        self.raw={}
        self.pools={}

    def collection(self,path):
        path=path.replace('fullPath,loadBalancingMode&','fullPath,loadBalancingMode,monitor&')
        base=path.partition('?')[0]
        rows=self.pages(path)
        if base in (VS,POOL):
            out=self.vs if base==VS else self.pools
            for row in rows:
                name=row['fullPath']
                if name in out:raise Abort('객체 경로 중복')
                out[name]=row
        elif MEMBERS.fullmatch(base):
            by_name={x['fullPath']:x for x in rows}
            if len(by_name)!=len(rows):raise Abort('Pool 멤버 중복')
            self.raw[base]=by_name
        return rows

    def pages(self,path):
        # Some empty iControl REST collections omit items. Accept only a
        # matching, explicitly typed collection response with no next page.
        base=path.partition('?')[0]
        kinds={VS:'tm:ltm:virtual:virtualcollectionstate', POOL:'tm:ltm:pool:poolcollectionstate'}
        kinds.update({v[0]:v[2] for v in NETWORK.values()})
        kind=kinds.get(base,'tm:ltm:virtual:policies:policiescollectionstate' if POLICIES.fullmatch(base)
                       else 'tm:ltm:pool:members:memberscollectionstate')
        items=[];seen=set()
        while path:
            if path in seen or len(seen)>=200:raise Abort('중복된 페이지 또는 한도 초과')
            seen.add(path)
            obj=self.api.request(path)
            if 'items' not in obj and obj.get('kind')==kind and not obj.get('nextLink') and not items:
                return []
            if not isinstance(obj.get('items'),list):raise Problem('목록 누락 · '+base)
            items.extend(obj['items'])
            nxt=obj.get('nextLink')
            if not nxt:break
            u=urlsplit(nxt)
            if u.path!=base or not u.query or u.fragment:raise Abort('페이지 경로 확인 필요')
            path=base+'?'+u.query
        return items

    def enrich(self,current,armed):
        by_command={}
        for base,rows in self.raw.items():
            for name,row in rows.items():
                by_command[base+'/'+f5path(name)]=row
        services={s['id']:s for s in self.services}
        for s in self.services:
            vs=self.vs[s['name']]
            policy=vs.get('policiesReference')
            attached=bool(vs.get('rules'))
            if policy is not None:
                if isinstance(policy,dict) and isinstance(policy.get('items'),list) and not policy.get('nextLink'):
                    attached=attached or bool(policy['items'])
                else:
                    path=VS+'/'+f5path(s['name'])+'/policies?$select=fullPath&$top=500'
                    attached=attached or bool(optional(lambda:self.pages(path),[None]))
            pool=self.pools.get(s['group'])
            s['f5Policy']=attached or not pool
            s['f5PoolSize']=len(self.raw[POOL+'/'+f5path(s['group'])+'/members'])
            if pool and isinstance(pool.get('monitor'),str):
                s['f5Monitor']=pool['monitor'][:512]
        for m in self.members:
            row=by_command[self.commands[m['id']][1]]
            session=row.get('session')
            state=row.get('state')
            m.update(f5Path=row['fullPath'],f5Session=str(session or 'unknown'),
                     f5State=str(state or 'unknown'),
                     f5Ephemeral=str(row.get('ephemeral','unknown')).lower()!='false')
            if state=='user-down':m['blocked']='Forced Offline 상태'
            elif state not in ('up','down','unknown'):m['blocked']='운영 상태 누락 또는 미확인'
            elif m['f5Ephemeral']:m['blocked']='동적 멤버 또는 정적 여부 미확인'
            elif services[m['serviceId']]['f5Policy']:m['blocked']='정책·iRule 또는 Pool 확인 필요'
            elif current['haRole'] not in ('Active','Standalone'):m['blocked']='HA 역할 확인 필요'
            elif m['enabled'] not in (0,1):m['blocked']='관리 상태 미확인'
            else:m['blocked']=''
        if not getattr(self.api,'network',False):return {}
        details={}
        for k,(path,fields,_) in NETWORK.items():
            rows=optional(lambda:self.pages(path+'?$select='+fields+'&$top=500'),None)
            if rows is None:continue
            details[k]={'total':len(rows),'rows':[
                {key:str(row[key])[:256] for key in fields.split(',')
                 if type(row.get(key)) in (int,str) and str(row[key]).isprintable()}
                for row in rows[:128]]}
        return details

    def execute(self,job,writable,armed=False):
        if job.get('kind')!='sync' or writable:raise Abort('읽기 전용')
        api=self.api
        api.deadline=time.monotonic()+95
        info=api.request(NAMES)
        hostname=info.get('hostname')
        if not isinstance(hostname,str) or not hostname.strip() or len(hostname)>255 or not hostname.isprintable():
            raise Abort('BIG-IP 호스트명 응답을 확인하세요.')
        from software import volume
        osinfo=optional(lambda:volume(api),None)
        current=self.load()
        optional(self.metrics,None)
        cpu=optional(self.cpu,None)
        if cpu is not None:current['cpu']=cpu
        if osinfo:current['software']=osinfo
        details=self.enrich(current,armed)
        partial=sum(x['result']!='OK' for x in api.events)
        summary=['BIG-IP 테넌트 · '+('PC 1회 승인 필요' if armed else '조회 전용'),'호스트 '+hostname,'HA '+current['haRole'],
                 '서비스 '+str(len(self.services))+'개 · 멤버 '+str(len(self.members))+'개']
        if partial:summary.append('일부 보조 조회 실패 '+str(partial)+'건')
        if current['note']:summary.append(current['note'])
        current['note']=' · '.join(summary)[:800]
        current['f5']={'hostname':hostname,'kind':'bigip-tenant','requests':len(api.events),'incomplete':partial}
        if details:current['f5']['network']=details
        if armed:current['f5']['control']='pool-member-v1'
        return {'writable':armed,'snapshot':current}


def message(exc):
    if isinstance(exc,(Abort,lab.StopDevice)):return str(exc)[:250]
    if isinstance(exc,ssl.SSLCertVerificationError):return '인증서 신뢰·유효기간·지문 확인 필요'
    if isinstance(exc,TimeoutError):return '관리 HTTPS 조회 시간 초과'
    if isinstance(exc,OSError):return '관리 포트 또는 로컬 파일 확인 필요'
    if isinstance(exc,Problem) and str(exc).startswith('HTTP '):return str(exc)[:180]
    return 'BIG-IP 응답 또는 등록 정보 확인 필요'


def save(host,source,api,result=None,error=None):
    if host not in HOSTS:raise Abort('범위 외 주소')
    root=HOME/'records'/host
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    rec={'host':host,'at':datetime.now(timezone.utc).isoformat(timespec='seconds'),
         'source':source,'events':api.events if api else [],'error':error,
         'snapshot':result['snapshot'] if result else None}
    f=root/(str(time.time_ns())+'-'+secrets.token_hex(3)+'.json')
    with f.open('x',encoding='utf8') as stream:json.dump(rec,stream,ensure_ascii=False)


class ReadAction:
    def __init__(self,slot):self.slot=slot
    def execute(self,job,writable):
        s=self.slot
        with s.lock:
            if (job.get('kind')!='sync' or writable or not s.valid() or s.bridge.adapter is not self):
                raise Problem('읽기 전용 세션이 만료됐습니다.')
            return s.fetch('WEB')


class Slot:
    def __init__(self,m,host,c):
        self.manager,self.host,self.c=m,host,c
        self.bridge=self.api=None
        self.lock=threading.Lock()
        self.until=0
        self.hostname=''
        self.phase='idle'
        self.message='입력 대기'
        self.success=self.total=0

    def valid(self):
        return bool(self.api and self.api.auth and self.bridge and self.until>time.monotonic()
                    and not self.manager.closing.is_set())

    def clear(self,phase,text):
        if self.api:self.api.close()
        self.api=self.bridge=None
        self.until=0
        self.phase,self.message=phase,text
        self.manager.publish()

    def stop(self):
        with self.lock:self.clear('closed','연결 종료')

    def state(self):
        return dict(registered=bool(self.c),pinned=bool(self.c and lab.pin_path(self.c).is_file()),
                    armed=bool(self.valid() and getattr(self.bridge,'armed',False)),
                    phase='busy' if self.lock.locked() else self.phase,message=self.message,
                    seconds=max(0,int(self.until-time.monotonic())),hostname=self.hostname,
                    success=self.success,total=self.total)

    def fetch(self,source,armed=False):
        api=self.api
        api.events=[]
        try:
            if registry().get(self.host)!=self.c or saved_pin(self.c)!=api.pin:
                raise Abort('연결 파일 또는 지문이 변경됐습니다.')
            res=BigIP(api).execute({'kind':'sync'},False,armed)
            if len(json.dumps(res,ensure_ascii=False).encode())>1540000:raise Abort('수집본 크기 한도 초과')
            self.hostname=res['snapshot']['f5']['hostname']
            save(self.host,source,api,res)
            self.phase='web'
            self.message='PC 1회 승인 대기' if armed else '웹 응답 전송 준비' if source=='WEB' else 'PC 조회 성공 · 웹 준비'
            return res
        except Exception as e:
            text=message(e)
            self.clear('auth' if '401' in text or '403' in text else 'failed',text)
            try:save(self.host,source,api,error=text)
            except OSError:pass
            raise Problem(text) from None
        finally:
            self.success=sum(e['result']=='OK' for e in api.events)
            self.total=len(api.events)

    def enter(self,user,password,pin,control=False,network=False):
        if not self.lock.acquire(False):return
        try:
            self.clear('idle','인증서 검증 중')
            self.success=self.total=0
            self.hostname=''
            if not self.c or registry().get(self.host)!=self.c:raise Abort('등록 정보 확인 필요')
            if control and not self.manager.approvals:raise Abort('조회 전용 모드입니다.')
            self.api=Transport(self.c,pin)
            if control and not self.api.pin:raise Abort('제어에는 독립적으로 확인한 지문이 필요합니다.')
            self.api.network=network is True
            self.api.start(user,password)
            del user,password
            self.until=time.monotonic()+(300 if control else 900)
            self.fetch('PC')
            if time.monotonic()>=self.until:raise Abort('세션 만료')
            if control:
                from f5_approved import MemberRelay
                self.bridge=MemberRelay(self)
                self.message='PC 1회 승인 대기 · 웹 수집 필요'
            else:
                self.bridge=lab.relay.Relay(self.c,None,writable=False)
                self.bridge.adapter=ReadAction(self)
            self.manager.publish()
        except Problem:
            pass
        except Exception as e:
            self.clear('failed',message(e))
        finally:self.lock.release()


class Manager:
    def __init__(self,server,approvals=False):
        self.server=server
        self.approvals=approvals is True
        self.closing=threading.Event()
        self.pub=threading.Lock()
        files=registry()
        self.slots={h:Slot(self,h,files.get(h)) for h in HOSTS}
        self.publish()

    def publish(self):
        with self.pub:
            slots=list(self.slots.values())
            self.server.publish({s.host:s.c for s in slots if s.c},
                {s.c['deviceId']:s.bridge for s in slots if s.valid()},any(s.valid() for s in slots))

    def watch(self):
        while not self.closing.wait(1):
            for s in self.slots.values():
                if s.lock.acquire(False):
                    try:
                        if s.api and not s.valid():s.clear('expired','세션 만료')
                    finally:s.lock.release()


class Handler(lab.LabHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def allowed(self):
        return (self.headers.get_all('Host')==['127.0.0.1:'+str(self.server.server_port)] and
                self.headers.get_all('Origin')==[lab.relay.ORIGIN] and
                self.path in ('/lab-state','/challenge','/execute'))

    def do_POST(self):
        if (not self.allowed() or self.headers.get('Transfer-Encoding') or
            len(self.headers.get_all('Content-Length') or [])!=1 or
            self.headers.get_content_type()!='application/json'):
            return self.reply(403,{})
        if self.path!='/lab-state':return super().do_POST()
        try:
            n=int(self.headers['Content-Length'])
            if not 0<n<=1024:raise ValueError()
            ident=json.loads(self.rfile.read(n))['deviceId']
            item=self.server.state[0].get(ident)
            if not item:return self.reply(404,{'error':'이 도우미에 등록된 BIG-IP 테넌트가 아닙니다.'})
            s=self.server.manager.slots[item[1]]
            armed=bool(s.valid() and getattr(s.bridge,'armed',False))
            self.reply(200,dict(lab='F5-RO',build=VERSION,host=s.host,port=443,
                           mode='web' if s.valid() else 'pc',phase=s.state()['phase'],writable=armed,
                           control='pool-member-v1' if armed else None))
        except (KeyError,TypeError,ValueError,RecursionError):self.reply(400,{})


def main():
    import f5_window
    if sys.argv[1:] not in ([],['--approved-member']):raise SystemExit('시작 옵션 확인 필요')
    if os.name!='nt':os.umask(0o077)
    try:server=lab.SoleServer(('127.0.0.1',lab.relay.PORT),Handler)
    except OSError:
        from tkinter import messagebox
        messagebox.showerror('L4 Unify','기존 연결 도우미를 종료한 후 다시 실행하세요. 127.0.0.1:18741')
        return
    with server:
        m=server.manager=Manager(server,sys.argv[1:]==['--approved-member'])
        threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            if not lab.check_port(server):raise SystemExit('로컬 중계 확인 실패')
            threading.Thread(target=m.watch,daemon=True).start()
            f5_window.run(m)
        finally:
            m.closing.set()
            server.shutdown()
            for s in m.slots.values():s.stop()


if __name__=='__main__':main()
