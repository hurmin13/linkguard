"""Fixed-scope HTTPS reads. Never serialize the connection object, headers or raw bodies."""
import base64
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import threading
import time
from datetime import datetime, timezone


HOSTS = ('192.0.2.21', '192.0.2.22')
DEFAULT_SOURCE = Path(r'C:\L4-Unify\L4-Unify-Connector') if os.name=='nt' else Path(__file__).resolve().parent
SOURCE = Path(os.environ.get('L4_REGISTRY', str(DEFAULT_SOURCE)))
HOME = Path(os.environ.get('LOCALAPPDATA') or Path.home())/'L4-Unify'/'ReadOnly23'
VIRTUAL = 'SlbNewCfgEnhVirtServerTable'
SERVICE = 'SlbNewCfgEnhVirtServicesTable'
PART = 'SlbNewCfgEnhVirtServicesSeventhPartTable'
OPER = 'SlbOperEnhGroupRealServerTable'
REAL_OPER = 'SlbOperEnhRealServerTable'
LIVE = 'SlbEnhVirtServicesInfoTable'
REAL = 'SlbNewCfgEnhRealServerTable'
GROUP = 'SlbNewCfgEnhGroupTable'
VRRP = 'VrrpInfoVirtRtrTable'
HA = 'HaServiceInfoTable'
CERT = 'SlbNewSslCfgCertsTable'
TABLES = {
 VIRTUAL:'VirtServerIndex VirtServerVname VirtServerIpAddress VirtServerIpv6Addr VirtServerState',
 SERVICE:'ServIndex Index VirtPort RealPort UDPBalance PBind RealGroup',
 PART:'ServSeventhPartIndex SeventhPartIndex RealGroup PersistentTimeOut',
 OPER:'RealServGroupIndex ServIndex Status State IP RuntimeStatus',
 REAL_OPER:'Index Status',
 LIVE:'VirtServIndex SvcIndex RealServIndex Vport Rport State CfgRealHealth RtRealHealth',
 REAL:'Index IpAddr State Name',
 GROUP:'Index Name Metric HealthCheckLayer HealthID',
 VRRP:'Index State Priority Ownership',
 HA:'Index State GroupInfoState',
 'IpIntfInfoTable':'Index Ipver Addr NetMask Vlan Status',
 'PortInfoTable':'Indx Speed Link PhyIfOperStatus PhyIfMtu',
 'VlanInfoTable':'Id Name Status Ports',
 'IpRouteInfoTable':'Indx DestIp Mask Gateway Type Interface Metric',
 CERT:'ID Type Name Expirty Status'
}
SCALARS = ('sysName agSoftwareVersion agPlatformIdentifier agFormFactor agSwitchUpTime',
           'haSwitchInfoState vrrpInfoHAState',
           'mpCpuStatsUtil4Seconds mpMemStatsTotal mpMemStatsFree',
           'slbStatCPSSwitch slbStatThroughputSwitch switchCapSLBSessionsCurrEnt')
PROPS = {'?prop='+s.replace(' ',','):s.split() for s in SCALARS}
PROPS['agSoftwareVersion']=['agSoftwareVersion']
PATHS = frozenset('/config/'+x for x in (*TABLES,*PROPS))
PLAN = (VIRTUAL,SERVICE,PART,OPER,LIVE,REAL,GROUP,*list(PROPS)[:-1],VRRP,HA,
        'IpIntfInfoTable','PortInfoTable','VlanInfoTable','IpRouteInfoTable',CERT)
LOCK = threading.Lock()

def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')

def registry(lab):
    # Preserve the original JSON binding. Reject conflicting registrations per host.
    files,notes = lab.load_files(sorted(SOURCE.glob('l4-*.json')) if SOURCE.resolve()!=lab.BASE else ())
    return {c['host']:c for c in files.values() if allowed(c)},notes

def allowed(c):
    return (c.get('vendor')=='Alteon' and c.get('host') in HOSTS and
            type(c.get('port')) is int and c['port']==443)

class Block(Exception):
    pass

def tls(lab,c):
    if not allowed(c):
        raise Block('범위 외 주소')
    fn=lab.pin_path(c)
    if fn.is_symlink() or not fn.is_file() or fn.stat().st_size>256:
        raise Block('저장 지문 확인 필요')
    pin=lab.parse_pin(fn.read_text(encoding='ascii'))
    client=lab.Client(c,pin)
    return client

def safe_value(x):
    if type(x) in (int,bool) or (type(x)==float and abs(x)<1e30):
        return x
    if isinstance(x,str) and len(x)<=256 and 'PRIVATE KEY' not in x.upper():
        return ''.join(c for c in x if c.isprintable())
    return None

def project(key,obj):
    if not isinstance(obj,dict) or str(obj.get('status','')).lower().startswith(('err','fail')) or obj.get('errorcode',0) not in (0,'0') or (isinstance(obj.get('response'),dict) and str(obj['response'].get('status','')).lower().startswith(('err','fail'))):
        raise Block('API_ERROR')
    if key in TABLES:
        rows=obj.get(key)
        if not isinstance(rows,list) or len(rows)>50000 or not all(isinstance(r,dict) for r in rows):
            raise Block('SCHEMA')
        keep=TABLES[key].split()
        return {key:[{k:safe_value(row[k]) for k in keep if k in row} for row in rows]}
    data={k:safe_value(obj[k]) for k in PROPS[key] if k in obj and safe_value(obj[k]) is not None}
    if not data:
        raise Block('SCHEMA')
    return data

@contextmanager
def exclusive(host):
    """Advisory lock across the PC helper and one-shot reader, per approved host."""
    if host not in HOSTS:
        raise Block('DENIED')
    HOME.mkdir(parents=True,exist_ok=True,mode=0o700)
    with (HOME/(host+'.lock')).open('a+b') as f:
        f.seek(0)
        try:
            if os.name=='nt':
                import msvcrt
                msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:
            raise Block('BUSY') from None
        yield

class Reader:
    def __init__(self,client,user,password):
        if not allowed(client.c) or not client.pin or not user.strip() or ':' in user or not password:
            raise Block('등록 및 계정 확인 필요')
        if user!=user.strip() or any(ord(c)<32 for c in user+password):
            raise Block('계정 공백 또는 제어 문자 확인 필요')
        self.client=client
        self.auth='Basic '+base64.b64encode((user+':'+password).encode('utf-8')).decode('ascii')
        self.conn=None
        self.deadline=time.monotonic()+90
        self.events=[]
        self.data={}
        self.fatal=False

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn=None

    def stop(self):
        self.fatal=True
        self.auth=None
        self.close()

    def read(self,key):
        path='/config/'+key
        if path not in PATHS or self.fatal or not self.auth or not allowed(self.client.c):
            raise Block('DENIED')
        start=time.monotonic()
        e={'path':path,'http':None,'result':'INTERNAL','at':now()}
        self.events.append(e)
        try:
            if start>self.deadline:
                raise TimeoutError()
            if not self.conn:
                self.conn=self.client.conn()
            self.conn.request('GET',path,headers={'Authorization':self.auth,'Accept':'application/json'})
            r=self.conn.getresponse()
            e['http']=r.status
            if r.status in (401,403):
                scheme=(r.getheader('WWW-Authenticate') or '').split(' ',1)[0].lower()
                e['challenge']=scheme if scheme in ('basic','bearer','digest','negotiate') else 'unknown'
            if r.status!=200:
                if r.status in (401,403,429) or 300<=r.status<400 or r.status>=500:
                    self.stop()
                raise Block('HTTP_'+str(r.status))
            raw=r.read(16*1024*1024+1)
            if len(raw)>16*1024*1024:
                raise Block('SIZE')
            obj=json.loads(raw)
            data=project(key,obj)
            self.data.update(data)
            e['result']='OK'
            if key in TABLES:
                e['rows']=len(data[key])
            else:
                e['fields']=list(data)
                if len(data)!=len(PROPS[key]):
                    e['result']='PARTIAL'
            if r.will_close:
                self.close()
            return data
        except Block as exc:
            e['result']=str(exc)
            if str(exc)=='API_ERROR':
                self.stop()
            raise
        except (ValueError,RecursionError):
            e['result']='INVALID_JSON'
            self.stop()
            raise Block(e['result']) from None
        except Exception as exc:
            e['result']='TIMEOUT' if isinstance(exc,TimeoutError) else 'TLS' if isinstance(exc,ssl.SSLError) else type(exc).__name__
            self.stop()
            raise Block(e['result']) from None
        finally:
            e['ms']=round((time.monotonic()-start)*1000)
            if e['result'] not in ('OK','PARTIAL'):
                self.close()

    def collect(self):
        if self.fatal or not self.auth:
            raise Block('SESSION_CLOSED')
        self.events=[]
        self.data={}
        self.deadline=time.monotonic()+90
        try:
            for key in (*PLAN,REAL_OPER) if getattr(self,'real_status',False) else PLAN:
                try:
                    self.read(key)
                except Block:
                    if self.fatal or key==VIRTUAL:
                        self.stop()
                        break
        finally:
            self.close()
        return record(self)

def record(reader,source='PC'):
    bad=[e for e in reader.events if e['result']!='OK']
    status='failed' if reader.fatal or not reader.data else 'partial' if bad else 'ok'
    return dict(host=reader.client.c['host'],at=now(),source=source,status=status,
                events=reader.events,data=reader.data)

def failure(host,code,source='PC'):
    return dict(host=host,at=now(),source=source,status='failed',data={},
                events=[dict(path='local/TLS',http=None,result=code)])

def save(rec):
    host=rec['host']
    if host not in HOSTS:
        raise Block('DENIED')
    with LOCK:
        folder=HOME/host
        folder.mkdir(parents=True,exist_ok=True,mode=0o700)
        ident=str(time.time_ns())+'-'+secrets.token_hex(3)
        path=folder/(ident+'.json')
        tmp=path.with_suffix('.tmp')
        with tmp.open('x',encoding='utf-8') as out:
            json.dump(rec,out,ensure_ascii=False,allow_nan=False)
        tmp.replace(path)
        # Retain the most recent 240 projected samples per host.
        log=folder/'events.jsonl'
        if log.exists() and log.stat().st_size>8*1024*1024:
            log.replace(folder/'events.previous.jsonl')
        with log.open('a',encoding='utf-8') as out:
            out.write(json.dumps({k:v for k,v in rec.items() if k!='data'},ensure_ascii=False)+'\n')
        for old in sorted(folder.glob('[0-9]*-*.json'),reverse=True)[240:]:
            if re.fullmatch(r'\d+-[0-9a-f]{6}\.json',old.name):
                old.unlink(missing_ok=True)
    return path

