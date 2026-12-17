"""L4 Unify 2.8 / Dynamic Lab 2.4.0. Default read-only. Isolated approvals in approved_control."""
import base64
import collections
import getpass
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import sys
import threading
import time

BASE = Path(__file__).resolve().parent

# Load only the 4 known v2.8 dependencies, either installed next to Check.cmd
# or from the official v2.8 connector archive without extracting extra files.
DEPS = {
    'l4_connect.py': 'a98b9c61a9d01b6950a8b91f8788589e7d9de7c2af6e4bbf53c807f5411c7b53',
    'software.py': 'ee88dff4acde8014312f779116937c503fc4adbce8de5ab568f450f3419a5d25',
    'metrics.py': 'd25de2baf29f812c51e8597d090eb4a598aa7b358b5be7f42caae697e18ac130',
    'vendors.py': '1715b38808744b7c9b17aded4bfafde97886eb82ea2b95f2e0981c5d1bef17ba',
}
ARCHIVE = '9a72a923ade87838942f285de67b27b45bb028f43d7977b074f74ee9df80ad0a'

def path_input(text):
    raw=text.strip().strip('"')
    if not raw or raw.startswith(('\\\\','//')) or (os.name=='nt' and raw.startswith(('\\','/'))):
        raise ValueError('로컬 파일을 선택하세요.')
    return Path(raw)

def pick_file(title,pattern):
    try:
        import tkinter as tk
        from tkinter import filedialog
        root=tk.Tk()
    except Exception:
        path=input(title+' (전체 경로, Enter=취소) > ').strip()
        return path_input(path) if path else None
    try:
        root.withdraw()
        root.attributes('-topmost',True)
        path=filedialog.askopenfilename(parent=root,title=title,filetypes=[('L4 Unify',pattern)])
        return path_input(path) if path else None
    finally:
        root.destroy()

def dependency_path(path):
    try:
        if path.is_dir():
            if all(not (path/n).is_symlink() and (path/n).stat().st_size<200000 and
                   hashlib.sha256((path/n).read_bytes().replace(b'\r\n',b'\n')).hexdigest()==expected
                   for n,expected in DEPS.items()):
                return path
        elif (path.suffix.lower()=='.zip' and path.stat().st_size<1000000 and
              hashlib.sha256(path.read_bytes()).hexdigest()==ARCHIVE):
            return path
    except OSError:
        pass
    return None

def locate_connector():
    core=BASE/'lab-core-28.zip'
    if core.exists():
        if core.stat().st_size>1000000 or hashlib.sha256(core.read_bytes()).hexdigest()!='653ceaebf83883909718bd464c10bd77f0f9e4314c19e55ed5ea0eb288025637':
            raise SystemExit('포함된 모듈의 무결성 확인 실패 · 2.2 압축을 다시 풀어주세요.')
        return core
    for path in [BASE,BASE.parent,*BASE.glob('L4-Unify-Connector*.zip')]:
        ok=dependency_path(path)
        if ok:
            return ok
    print('v2.8 기본 연결 프로그램이 필요합니다. 기존 Check.cmd 또는 Unify에서 받은 원본 L4-Unify-Connector.zip을 선택하세요.')
    print('여기서 선택할 것은 장비 JSON이나 LAB 업데이트 ZIP이 아닙니다.')
    try:
        item=pick_file('v2.8 원본 ZIP 또는 Check.cmd 선택',('*.zip','*.cmd'))
        if item:
            ok=dependency_path(item.parent if item.name.lower()=='check.cmd' else item)
            if ok:
                return ok
    except (OSError,ValueError):
        pass
    raise SystemExit('v2.8 원본을 확인할 수 없습니다. Unify의 장비 연결 → 연결 프로그램 받기에서 받은 원본 ZIP을 이 폴더에 놓으세요.')

DEP=locate_connector()
sys.path.insert(0,str(DEP))
import l4_connect as relay
from vendors import Problem

STORE = Path(os.environ.get('LOCALAPPDATA') or Path.home())/'L4-Unify'/'LabPins'
class StopDevice(Exception):
    """Fatal for this device, including during v2.8 optional metric lookups."""

def clean(s):
    return ''.join(ch if ch.isprintable() else '?' for ch in str(s))[:80]

def valid_host(host):
    if not isinstance(host,str) or not host or len(host)>80:
        return False
    if re.fullmatch(r'[0-9.]+',host):
        try:
            ip=ipaddress.IPv4Address(host)
        except ValueError:
            return False
        return not (ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_loopback or ip.is_reserved or ip.packed[0]==0)
    if host.lower()=='localhost' or host.lower().endswith('.localhost'):
        return False
    if all(re.fullmatch(r'(?:0[xX][a-fA-F0-9]+|[0-9]+)',s) for s in host.split('.')):
        return False
    return all(re.fullmatch('[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?',s) for s in host.split('.'))

def read_file(path):
    if path.suffix.lower()!='.json' or path.is_symlink() or not path.is_file() or path.stat().st_size>65536:
        raise ValueError('로컬 연결 JSON만 선택하세요.')
    c=json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(c,dict) or c.get('origin')!=relay.ORIGIN:
        raise ValueError('발급 사이트나 형식이 다릅니다.')
    if c.get('vendor') not in ('F5','Alteon'):
        raise ValueError('F5와 Alteon 전용입니다.')
    if (not valid_host(c.get('host')) or type(c.get('port')) is not int or not 1<=c['port']<=65535 or
        not isinstance(c.get('name'),str) or not c['name'].strip() or not isinstance(c.get('deviceId'),str)
        or not re.fullmatch('[a-zA-Z0-9_-]{1,128}',c['deviceId'])
        or not isinstance(c.get('secret'),str) or not re.fullmatch('[0-9a-fA-F]{64}',c['secret'])):
        raise ValueError('장비 식별자, 관리 주소, 포트 또는 키 형식이 다릅니다.')
    directory=path.resolve().parent
    c.pop('_ca',None)
    ca=c.get('caFile') or ''
    if not isinstance(ca,str):
        raise ValueError('CA 경로를 확인하세요.')
    if ca:
        if ca.startswith(('\\','/')) or ':' in ca or '..' in Path(ca).parts:
            raise ValueError('CA 파일은 같은 폴더 아래 상대 경로로 지정하세요.')
        cert=(directory/ca).resolve()
        if not cert.is_relative_to(directory):
            raise ValueError('CA 파일의 위치를 확인하세요.')
        c['_ca']=str(cert)
    elif (BASE/'ca.pem').is_file():
        c['_ca']=str(BASE/'ca.pem')
    return c

def order(c):
    host=c['host'].lower()
    try:
        ip=ipaddress.IPv4Address(host)
        return (0,int(ip),c['port'])
    except ValueError:
        return (1,host,c['port'])

def load_files(extra=()):
    docs=[]
    notes=[]
    paths=[*BASE.glob('l4-*.json'),*extra]
    seen=set()
    for path in sorted(paths):
        try:
            if path.absolute() in seen:
                continue
            seen.add(path.absolute())
            c=read_file(path)
        except (OSError,ValueError) as exc:
            why='JSON 형식 또는 읽기 오류' if isinstance(exc,(OSError,json.JSONDecodeError,UnicodeError)) else clean(exc)
            notes.append(clean(path.name)+' · '+why)
            continue
        docs.append(c)
    counts=collections.Counter(c['deviceId'] for c in docs)
    hosts=collections.Counter((c['host'].lower(),c['port']) for c in docs)
    result={}
    for c in sorted(docs,key=order):
        if counts[c['deviceId']]!=1 or hosts[c['host'].lower(),c['port']]!=1:
            notes.append(c['host']+' · 중복 등록 파일입니다. 같은 장비의 최신 JSON 한 개만 두세요.')
            continue
        result[str(len(result)+1)]=c
    return result,list(dict.fromkeys(notes))

def pin_path(c):
    # One identity per site, registration, vendor, IP and port.
    tag=hashlib.sha256(json.dumps([c[x] for x in (
        'origin','deviceId','vendor','host','port')]).encode()).hexdigest()[:20]
    return STORE / (c['host']+'-'+str(c['port'])+'-'+tag+'.sha256')

def parse_pin(value):
    value=re.sub(r'^sha-?256\s*(?:fingerprint)?\s*[:=]\s*','',value.strip(),flags=re.I)
    compact=re.sub(r'[: -]','',value)
    if not re.fullmatch('[a-fA-F0-9]{64}', compact):
        raise StopDevice('SHA-256 전체 64자리 또는 콜론으로 나눈 32바이트가 필요합니다.')
    return bytes.fromhex(compact)

def supplied_pin(value):
    # Only local, operator-supplied public leaf certificates. Do not accept keys or UNC paths.
    value=value.strip().strip('"')
    if value.lower().endswith(('.crt','.cer','.pem')):
        p=Path(value)
        if value.startswith(('\\\\','//')) or not p.is_file() or p.stat().st_size>65536:
            raise StopDevice('로컬 공개 인증서 한 개의 경로만 입력하세요.')
        raw=p.read_bytes()
        if b'PRIVATE KEY' in raw or b'-----' in raw and raw.count(b'BEGIN CERTIFICATE')!=1:
            raise StopDevice('개인키가 없는 공개 서버 인증서 한 개만 사용하세요.')
        if b'BEGIN CERTIFICATE' in raw:
            raw=ssl.PEM_cert_to_DER_cert(raw.decode('ascii').strip())
        if not raw.startswith(b'0'):
            raise StopDevice('DER 또는 PEM 공개 인증서를 확인하세요.')
        return hashlib.sha256(raw).digest()
    return parse_pin(value)

def check_pin(cert,pin):
    if not cert or not hmac.compare_digest(hashlib.sha256(cert).digest(),pin):
        raise StopDevice('관리 인증서 지문 불일치. 연결을 중단합니다. 장비와 인증서 변경 이력을 확인하세요.')

def context(c,pin):
    if pin is None:
        ca=c.get('_ca')
        ctx=ssl.create_default_context(cafile=ca or os.getenv('L4_CA_FILE') or None)
    else:
        # Public certificate only. No account or HTTP data on this discovery-free
        # handshake. Untrusted until matched against a separate trusted source.
        pem=ssl.get_server_certificate((c['host'],c['port']),timeout=8)
        der=ssl.PEM_cert_to_DER_cert(pem)
        check_pin(der,pin)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # This lab's explicit identity check is exact certificate + host + port.
        ctx.check_hostname=False
        ctx.verify_mode=ssl.CERT_REQUIRED
        ctx.load_verify_locations(cadata=der)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    return ctx

class Client:
    def __init__(self,c,pin=None):
        if c.get('vendor')!='Alteon' or c.get('host') not in ('192.0.2.21','192.0.2.22') or c.get('port')!=443 or not pin:
            raise StopDevice('허용된 Alteon 2대와 기존 지문만 지원합니다.')
        self.c=dict(c)
        self.pin=pin
        self.auth=None
        self.deadline=0
        self.ctx=context(c,pin)
        self.conn().close()

    def conn(self):
        if self.c['host'] not in ('192.0.2.21','192.0.2.22') or self.c['port']!=443 or not self.pin:
            raise StopDevice('조회 범위 확인 필요')
        conn=http.client.HTTPSConnection(self.c['host'],self.c['port'],context=self.ctx,timeout=9)
        conn.auto_open=False
        try:
            conn.connect()
            if self.pin is not None:
                check_pin(conn.sock.getpeercert(binary_form=True), self.pin)
            return conn
        except BaseException:
            conn.close()
            raise


    def request(self,*args,**kwargs):
        raise StopDevice('실장비 호출은 읽기 전용 수집기에서만 가능합니다.')

import subprocess
from urllib.parse import unquote

def safe_command(vendor,path,method,data):
    if not isinstance(data,dict) or not isinstance(path,str) or not path.isascii():
        return False
    if vendor=='Alteon':
        match=re.fullmatch(r'/config/SlbOperEnhGroupRealServerTable/([^/?#]+)/([^/?#]+)',path)
        valid=(method=='PUT' and set(data)=={'State'} and
               type(data['State']) is int and data['State'] in (1,2))
    elif vendor=='F5':
        match=re.fullmatch(r'/mgmt/tm/ltm/pool/(~[^/?#]+)/members/(~[^/?#]+)',path)
        valid=(method=='PATCH' and set(data)=={'session'} and
               data['session'] in ('user-enabled','user-disabled'))
    else:
        return False
    if not (valid and match):
        return False
    for part in match.groups():
        decoded=unquote(part)
        pieces=decoded[1:].split('~') if vendor=='F5' else [decoded]
        if vendor=='F5' and len(pieces)<2:
            return False
        if any(b in ('','.','..') or not re.fullmatch(r'[A-Za-z0-9._:@+ -]+(?:%[0-9]{1,5})?',b)
               or re.search(r'%(?:2[fFeE]|5[cC]|25|00)',b) for b in pieces):
            return False
    return True

def exact(value):
    text=str(value)
    if (not text or len(text)>110 or any(not ch.isprintable() for ch in text)):
        raise Problem('제어 대상을 정확히 표시할 수 없습니다. 장비에서 확인하세요.')
    return text

def preview(adapter,job):
    if (type(job.get('expected')) is not int or job['expected'] not in (0,1) or
        type(job.get('enabled')) is not int or job['enabled']!=1-job['expected']):
        raise Problem('변경 전후 관리 상태를 확인하세요.')
    snap=adapter.load()
    m=next((m for m in snap['members'] if m['id']==job['member'] and m['serviceId']==job['service']),None)
    if not m or m['enabled']!=job['expected']:
        raise Problem('서비스 매핑 또는 관리 상태가 달라졌습니다. 다시 수집하세요.')
    if m['blocked']:
        raise Problem(m['blocked'])
    s=next(s for s in snap['services'] if s['id']==m['serviceId'])
    group,path,method,body=adapter.commands[m['id']]
    data=body(bool(job['enabled']))
    c=adapter.api.c
    if (not m['port'] or not s['port'] or group!=s['group'] or
        not safe_command(c['vendor'],path,method,data)):
        raise Problem('그룹, 멤버 식별자와 포트를 확인할 수 없습니다. 변경을 보류합니다.')
    if c['vendor']=='F5' and snap['haRole'] not in ('Active','Standalone'):
        raise Problem('F5 Active 또는 Standalone을 확인할 수 없습니다.')
    others=[x for x in snap['members'] if x['serviceId']==m['serviceId'] and x['id']!=m['id']
            and x['enabled']==1 and x['health']=='up' and (x['ip'],x['port'])!=(m['ip'],m['port'])]
    if not job['enabled'] and not others:
        raise Problem('다른 정상 활성 멤버가 없어 DIS를 중단했습니다.')
    a='ENA' if job['enabled'] else 'DIS'
    old='DIS' if job['enabled'] else 'ENA'
    desc=(f"{exact(c['vendor'])}   {exact(c['name'])}   {exact(c['host'])}:{c['port']}\n"
          f"VIP   {exact(s['vip'])}:{s['port']}     {exact(s['protocol'])}\n"
          f"서비스   {exact(s['name'])}\n그룹   {exact(group)}\n"
          f"멤버   {exact(m['name'])}    {exact(m['ip'])}:{m['port']}\n"
          f"관리 상태   {old} → {a}     다른 정상 활성 멤버 {len(others)}개\n")
    if c['vendor']=='Alteon':
        desc+='\nHA 수동 확인 필요 · 이 VIP의 Active 또는 단독 장비인지,\n미적용 설정과 다른 그룹 참조가 없는지 확인하세요.\n'
    else:
        desc+='\nBIG-IP 역할   '+exact(snap['haRole'])+'\n'
    desc+='\n실제 트래픽에 영향을 줄 수 있습니다.\n대상과 영향 범위를 확인했고 이 변경을 실행하시겠습니까?'
    return desc, (path,method,data)

# Child process is UI-only: fixed program text, no shell, no secrets or file access.
# Closing a window, absence of a desktop and timeouts can never approve a change.
_DIALOG=r"""
import json,sys,os
title,message=json.load(sys.stdin)
if os.name=='nt':
    import ctypes
    from ctypes import wintypes as w
    box=ctypes.WinDLL('user32').MessageBoxW
    box.argtypes=[w.HWND,w.LPCWSTR,w.LPCWSTR,w.UINT]
    box.restype=ctypes.c_int
    yes=box(None,message,title,0x00040000|0x00010000|0x100|0x30|0x04)==6
else:
    import tkinter as tk
    from tkinter import messagebox
    win=tk.Tk()
    win.withdraw()
    yes=messagebox.askyesno(title,message,default='no',icon='warning',parent=win)
    win.destroy()
if yes: print('CONFIRMED')
"""

def confirm(text,seconds,trial=False):
    if seconds<5:
        return False
    try:
        res=subprocess.run([sys.executable,'-I','-B','-X','utf8','-c',_DIALOG],
             input=json.dumps(['L4 Unify  |  '+('모의시험 (전송 없음)' if trial else '실장비 변경 승인')+f'  ·  {seconds}초 이내',text]),
             stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,encoding='utf-8',timeout=seconds,
             creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0),check=False)
        return res.returncode==0 and res.stdout.strip()=='CONFIRMED'
    except (subprocess.TimeoutExpired,OSError,ValueError):
        return False

class ControlSession:
    def __init__(self,adapter):
        self.adapter=adapter
        self.approve=confirm
        self.until=0
        self.synced=0
        self.epoch=0
        self.cancelled=threading.Event()
        self.cancelled.set()

    def enabled(self):
        return not self.cancelled.is_set() and time.monotonic()<self.until

    def lock(self):
        self.cancelled.set()
        self.epoch+=1
        self.until=self.synced=0

    def arm(self):
        self.lock()
        self.until=time.monotonic()+900
        self.cancelled.clear()

    def execute(self,job,writable):
        try:
            if job['kind']=='sync':
                self.synced=0
                result=self.adapter.execute(job,False)
                result['writable']=bool(writable and self.enabled())
                self.synced=time.monotonic()+300 if result['writable'] else 0
                return result
            if job['kind']!='change' or not writable or not self.enabled():
                raise Problem('조회 전용입니다. C와 장비 번호로 해당 장비만 제어 모드에 연결하세요.')
            return self.change(job)
        except StopDevice as exc:
            raise Problem(str(exc)) from exc
        except (KeyError,TypeError,ValueError,AttributeError,IndexError) as exc:
            raise Problem('API 응답 형식 확인 필요 · '+type(exc).__name__) from exc

    def change(self,job):
        api=self.adapter.api
        generation=self.epoch
        def check():
            if not self.enabled() or generation!=self.epoch or self.synced<=time.monotonic():
                raise Problem('제어가 잠겼거나 수집 기한이 지났습니다. 제어 상태를 확인하고 다시 수집하세요.')
            if time.time()+12>=job['exp']:
                raise Problem('요청 유효 시간이 지났습니다. 장비 상태를 확인하세요.')
        check()
        api.deadline=time.monotonic()+min(40,job['exp']-time.time())
        desc,ticket=preview(self.adapter,job)
        check()
        wait=int(min(45,job['exp']-time.time()-25,self.until-time.monotonic(),self.synced-time.monotonic()))
        if wait<5:
            raise Problem('승인과 재조회에 필요한 시간이 부족합니다. 장비 상태를 다시 수집하세요.')
        stage('최종 승인 대기',api.c['host']+' · 관리 PC에서 대상 확인 · 미승인 시 변경 없음')
        if not self.approve(desc,wait):
            raise Problem('PC 승인 취소, 시간 초과 또는 확인 창 열기 실패 · 변경 요청을 장비로 보내지 않았습니다.')
        check()
        # Re-read the mapping AFTER desktop confirmation and verify backup availability.
        api.deadline=time.monotonic()+min(35,job['exp']-time.time())
        newdesc,newticket=preview(self.adapter,job)
        if desc!=newdesc or ticket!=newticket:
            raise Problem('승인 중 대상 또는 정상 멤버 수가 달라져 중단했습니다. 다시 수집하세요.')
        check()
        api._sent=False
        api._ticket=(*ticket,check)
        try:
            # The original adapter rereads, applies once, then rereads and verifies.
            result=self.adapter.execute(job,True)
            if not api._sent or result['member']['enabled']!=job['enabled']:
                raise Problem('관리 상태 재확인 실패')
            stage('변경 후 재조회 일치',api.c['host']+' · '+('ENA' if job['enabled'] else 'DIS')+' · 웹 이력도 확인하세요.')
            return result
        except Exception as exc:
            if api._sent:
                self.lock()
                why=exc.__cause__ or exc
                code=re.search(r'HTTP [0-9]{3}',str(why))
                message=(code.group()+' · ' if code else '')+'변경 결과 미확인 · PC 제어를 잠갔습니다. 장비에서 상태 확인 후 다시 수집하세요. 자동 재시도 없음'
                stage('제어 잠금',api.c['host']+' · '+message)
                raise Problem(message) from exc
            raise Problem('변경 전 재검사에서 중단했습니다. 요청을 전송하지 않았습니다. 다시 수집하세요.') from exc
        finally:
            api._ticket=None

class ModeRelay(relay.Relay):
    @property
    def writable(self):
        return isinstance(self.adapter,ControlSession) and self.adapter.enabled()

    @writable.setter
    def writable(self,val):
        if val:
            raise ValueError('PC에서 직접 승인하세요.')

    def revoke(self):
        self.adapter.lock()
        self.nonces.clear()

def bridge_for(c,client):
    if not isinstance(client,Exercise):
        raise Problem("모의 장비 전용")
    bridge=ModeRelay(c,client,writable=False)
    bridge.adapter=ControlSession(bridge.adapter)
    return bridge

import socket
import secrets

class SoleServer(relay.ThreadingHTTPServer):
    # The HTTPServer default SO_REUSEADDR is unsafe for two concurrent Windows
    # connectors bound to the same address. Exclusive binding precedes bind().
    allow_reuse_address=False
    allow_reuse_port=False
    def server_bind(self):
        if os.name=='nt':
            self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        else:
            # Fast restart after TIME_WAIT, no SO_REUSEPORT concurrent listeners.
            self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        self.state=({}, {}, False)
        self.instance=secrets.token_hex(16)
        super().server_bind()

    def publish(self,files,active,online):
        known={c['deviceId']:(k,c['host']) for k,c in files.items()}
        self.state=(known,active.copy() if online else {},online)

def stage(tag,text):
    if sys.stdout is None: return
    print('\n['+time.strftime('%H:%M:%S')+' / '+tag+'] '+text,flush=True)

class LabHandler(relay.Handler):
    def end_headers(self):
        if self.command=='OPTIONS' and self.allowed():
            self.send_header('X-L4-Lab-Instance',self.server.instance)
        super().end_headers()

    def do_POST(self):
        if not self.allowed() or self.headers.get_content_type()!='application/json':
            return self.reply(403,{})
        if self.path not in ('/challenge','/execute'):
            return self.reply(403,{'error':'서명된 sync 조회만 허용합니다.'})
        self.connection.settimeout(8)
        try:
            size=int(self.headers['Content-Length'])
            if size<=0 or size>=16000:
                return self.reply(400,{})
            body=json.loads(self.rfile.read(size))
            ident=body['deviceId']
            if not isinstance(ident,str) or not re.fullmatch('[a-zA-Z0-9_-]{1,128}',ident):
                return self.reply(400,{})
        except (ValueError,TypeError,KeyError,AttributeError,OSError,RecursionError):
            return self.reply(400,{})
        known,active,online=self.server.state
        short=ident[:8]
        target=active.get(ident)
        if not target:
            if ident not in known:
                msg=f'웹 등록 ID {short}와 일치하는 연결 파일이 없습니다. 기존 등록 파일과 연결 경로를 확인하세요.'
            elif not online:
                msg='이 창은 PC 단독 조회 중입니다. 로컬 화면에서 웹 연결을 선택하세요.'
            else:
                key,host=known[ident]
                msg=f'{host} 파일은 있습니다. 로컬 화면에서 해당 장비의 웹 연결을 선택하세요.'
            stage('웹 요청 보류',msg)
            return self.reply(404,{'error':msg})
        host=target.config['host']
        if self.path=='/challenge':
            try:
                result=target.challenge()
            except ValueError:
                return self.reply(429,{'error':'잠시 후 다시 시도하세요.'})
            stage('웹 요청 수신',host+' · ID '+short)
            return self.reply(200,result)
        try:
            kind=json.loads(body['payload'])['kind']
            if kind!='sync' and not (kind=='alteon-change-v1' and getattr(target,'approved_control',False)):
                return self.reply(403,{'error':'허용되지 않은 작업입니다.'})
            result=target.execute(body)
        except (ValueError,KeyError,TypeError,OSError,AttributeError):
            stage('서명 확인 필요',host+' · 기존에 발급받은 최신 연결 파일과 PC 시각을 확인하세요.')
            return self.reply(403,{'error':'서명 또는 요청 시간 불일치입니다. 최신 JSON과 PC 시각을 확인하세요.'})
        self.reply(200,result)
        try:
            ok=json.loads(result.get('payload','{}')).get('ok') is True
        except (ValueError,TypeError):
            ok=False
        if ok:
            if hasattr(self.server,'sent'):
                self.server.sent[host]=time.time()
            stage('PC 응답 전송',host+(' · 웹 저장 결과는 장비 관리의 마지막 수집 시각으로 확인하세요.' if kind=='sync' else ' · 웹에서 변경 이력을 확인하세요.'))
        else:
            stage('장비 조회 실패' if kind=='sync' else '변경 보류 또는 미확인',host+' · 웹에 표시된 오류를 확인하세요.')

def check_port(server):
    # Preflight only, no login, nonce, device requests or web API calls.
    conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=2)
    try:
        conn.request('OPTIONS','/challenge',headers={'Origin':relay.ORIGIN})
        resp=conn.getresponse()
        token=resp.getheader('X-L4-Lab-Instance')
        resp.read(128)
        return resp.status==200 and token==server.instance
    except (OSError,http.client.HTTPException):
        return False
    finally:
        conn.close()

# In-memory fixtures. This transport has no socket, credentials, or access to live sessions.
class Exercise:
    def __init__(self,vendor):
        self.c=dict(vendor=vendor,name='[모의] '+vendor,host='offline.invalid',port=443,
                    secret=secrets.token_hex(32),deviceId='mock-'+vendor)
        self.state=[1,1]
        self.writes=0
        self._ticket=None
    def request(self,path,method='GET',data=None):
        is_f5=self.c['vendor']=='F5'
        if method!='GET':
            ticket=self._ticket
            self._ticket=None
            if not ticket or ticket[:3]!=(path,method,data):
                raise Problem('모의 요청 승인 불일치')
            ticket[3]()
            if is_f5:
                if method!='PATCH' or path!='/mgmt/tm/ltm/pool/~Common~web/members/~Common~rs1:8443':
                    raise Problem('F5 모의 경로 불일치')
                self.state[0]=int(data['session']=='user-enabled')
            else:
                if method!='PUT' or path!='/config/SlbOperEnhGroupRealServerTable/g1/rs1':
                    raise Problem('Alteon 모의 경로 불일치')
                self.state[0]=int(data['State']==1)
            self._sent=True
            self.writes+=1
            return {}
        base=path.partition('?')[0]
        if is_f5:
            if base=='/mgmt/tm/cm/failover-status':
                return {'entries':{'f':{'nestedStats':{'entries':{'status':{'description':'ACTIVE'}}}}}}
            if base=='/mgmt/tm/ltm/virtual':
                return dict(items=[dict(fullPath='/Common/vs',destination='/Common/192.0.2.1:443',pool='/Common/web')])
            if base=='/mgmt/tm/ltm/pool/~Common~web/members':
                return dict(items=[dict(fullPath=f'/Common/rs{i+1}:8443',address=f'192.0.2.{i+11}',
                    session='user-enabled' if value else 'user-disabled',state='up') for i,value in enumerate(self.state)])
            return dict(items=[],entries={})
        t=base.split('/')[-1]
        return {t:{
           'SlbNewCfgEnhVirtServerTable':[dict(VirtServerIndex='vs',VirtServerIpAddress='192.0.2.1')],
           'SlbNewCfgEnhVirtServicesTable':[dict(ServIndex='vs',Index=1,VirtPort=443,RealPort=8443,RealGroup='g1',UDPBalance=3)],
           'SlbOperEnhGroupRealServerTable':[dict(RealServGroupIndex='g1',ServIndex=f'rs{i+1}',IP=f'192.0.2.{i+11}',
               Status=1 if value else 2,RuntimeStatus=1) for i,value in enumerate(self.state)],
           'SlbEnhVirtServicesInfoTable':[dict(VirtServIndex='vs',SvcIndex=1,RealServIndex=f'rs{i+1}',
               State=2,Vport=443,Rport=8443) for i in range(2)],
           'agSoftwareVersion':'33.0.15.0'
        }.get(t,[])}

def exercise(vendor):
    fake=Exercise(vendor)
    b=bridge_for(fake.c,fake)
    b.adapter.approve=lambda text,seconds: True
    def send(kind,**params):
        c=fake.c
        j={k:c[k] for k in ('vendor','deviceId','host','port')}
        j.update(kind=kind,jobId=secrets.token_hex(16),exp=int(time.time())+115,nonce=b.challenge()['nonce'],**params)
        p=json.dumps(j)
        res=b.execute(dict(payload=p,signature=relay.sign(c['secret'],'request',p)))
        if not hmac.compare_digest(relay.sign(c['secret'],'result',res['payload']),res['signature']):
            raise Problem('응답 서명 확인 실패')
        return json.loads(res['payload'])
    b.adapter.arm()
    snap=send('sync')
    if not snap.get('writable'):
        raise Problem('제어 준비 실패')
    m=snap['snapshot']['members'][0]
    change=lambda target:send('change',member=m['id'],service=m['serviceId'],enabled=target,expected=1-target)
    for target in (0,1):
        result=change(target)
        if not result.get('ok') or result['member']['enabled']!=target or fake.state!=[target,1]:
            raise Problem('모의 변경 실패')
    fake.state[1]=0
    if change(0)['ok']:
        raise Problem('마지막 정상 멤버 보호 실패')
    fake.state[1]=1
    b.revoke()
    if change(0)['ok'] or fake.writes!=2:
        raise Problem('잠금 검사 실패')

def main():
    sys.path.insert(1,str(BASE))
    import dashboard
    dashboard.start(sys.modules[__name__])

if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--exercise' and sys.argv[2] in ('Alteon','F5'):
        exercise(sys.argv[2])
        print('EXERCISE_OK')
        raise SystemExit(0)
    try:
        main()
    except (EOFError,KeyboardInterrupt):
        print('\n종료했습니다.')
