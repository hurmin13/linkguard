"""Minimal L4 Unify signed sync transport. No device mutation routes."""
import hashlib, hmac, http.client, ipaddress, json, os, re, secrets, socket, sys, time
from pathlib import Path
BASE=Path(__file__).resolve().parent
DEPS = {
    'l4_connect.py': 'a98b9c61a9d01b6950a8b91f8788589e7d9de7c2af6e4bbf53c807f5411c7b53',
    'software.py': 'ee88dff4acde8014312f779116937c503fc4adbce8de5ab568f450f3419a5d25',
    'metrics.py': 'd25de2baf29f812c51e8597d090eb4a598aa7b358b5be7f42caae697e18ac130',
    'vendors.py': '1715b38808744b7c9b17aded4bfafde97886eb82ea2b95f2e0981c5d1bef17ba',
}
DEP=BASE.parent
for filename,expected in DEPS.items():
    src=DEP/filename
    if src.is_symlink() or hashlib.sha256(src.read_bytes().replace(b'\r\n',b'\n')).hexdigest()!=expected:
        raise SystemExit('코어 모듈의 무결성을 확인하세요.')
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
    if c.get('vendor')!='F5':
        raise ValueError('F5 전용입니다.')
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

def check_pin(cert,pin):
    if not cert or not hmac.compare_digest(hashlib.sha256(cert).digest(),pin):
        raise StopDevice('관리 인증서 지문 불일치. 연결을 중단합니다. 장비와 인증서 변경 이력을 확인하세요.')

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
                msg=f'{host} 파일은 있습니다. 관리 PC에서 해당 장비의 조회를 시작하세요.'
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
            if kind!='sync' and not (kind=='f5-member-v1' and getattr(target,'armed',False)):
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

