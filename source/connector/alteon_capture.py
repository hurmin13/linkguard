"""AlteonOS 33.0.15 data capture. CLI control, optional preconfigured SCP drop, no buffer clearing."""
import datetime as dt
import getpass
import hashlib
import ipaddress
import re
import secrets
import socket
import stat
import threading
import time
from contextlib import contextmanager

from alteon_dump import ANSI, PROMPT, ERROR, MORE
from capture import Capture, Frames, ACTIVE, KEEP, MAX_BYTES, command
from vendors import Problem

ROOT='/maint/pktcap/data/'
CUR=ROOT+'cur'
STOP=ROOT+'stop'
MANUAL='장비의 원본을 직접 내보내고 파일 열기로 확인하세요.'
CHECK='장비에서 /maint/pktcap/data/cur로 진행 상태와 버퍼를 확인하세요.'
NO_STATUS='장비 상태를 판독하지 못했습니다. '+CHECK
DENY=re.compile(rb'(?im)^\s*(?:% *)?(?:error\b|failed\b|failure\b|invalid\b|unknown\b|usage:|unsupported\b|cannot\b|not allowed|no permission|bad (?:command|parameter)|ambiguous\b|incorrect\b|capture (?:is )?already|packet capture (?:is )?already)')
ASK=re.compile(rb'(?i)(?:\[y/n\]|\(y/n\)|\[yes/no\]|\(yes/no\)|password:|continue\?|overwrite\?|are you sure\?)\s*[:?]?\s*$')


def alteon_command(p):
    bad=Problem('Alteon 수집 조건을 확인하세요.')
    if type(p)!=dict or p.get('mode')!='alteon' or p.get('flag')!='any':
        raise bad
    a=p.get('alteon')
    if type(a)!=dict or set(a)!={'ingress','portDirection','extra','excludeMp','optimize'}:
        raise bad
    if any(type(a[k]) is not bool for k in ('extra','excludeMp','optimize')):
        raise bad
    if type(p.get('snap')) is not int or p['snap'] not in (96,256,1518,9100) or type(p.get('vlan')) is not str:
        raise bad
    core=p.copy()
    del core['alteon']
    # Reuse the host, peer, protocol, count, time and port checks, never execute a shell.
    command(dict(core,mode='0.0',vlan='',snap=96))
    ingress=a['ingress']
    if ingress not in ('all','1','2','1-2','vlan') or a['portDirection'] not in ('both','src','dst'):
        raise bad
    if not p['port'] and a['portDirection']!='both':
        raise bad
    args=[ROOT+'capture']
    if ingress=='vlan':
        if not re.fullmatch('[1-9][0-9]{0,3}',p['vlan']) or int(p['vlan'])>4090:
            raise bad
        args+=['-v',p['vlan']]
    elif p['vlan']:
        raise bad
    elif ingress!='all':
        args+=['-p',ingress]
    args+=['-s',str(p['snap']),'-c',str(p['count'])]
    for option,switch in [('extra','-E'),('excludeMp','-m'),('optimize','-O')]:
        if a[option]:args.append(switch)
    expr=[] if p['proto']=='ip' else [p['proto']]
    expr.append(('' if p['direction']=='both' else p['direction']+' ')+'host '+p['host'])
    if p['peer']:expr.append('host '+p['peer'])
    if p['port']:expr.append(('' if a['portDirection']=='both' else a['portDirection']+' ')+'port '+p['port'])
    return ' '.join(args+[' and '.join(expr)])


class Console:
    def __init__(self,channel):
        self.channel=channel
        self.channel.settimeout(.5)
        self.read(12)

    def read(self,timeout):
        data=bytearray()
        end=time.monotonic()+timeout
        while time.monotonic()<end and len(data)<65536:
            try:
                chunk=self.channel.recv(8192)
            except socket.timeout:
                continue
            if not chunk:break
            data.extend(chunk)
            clean=ANSI.sub(b'',bytes(data)).replace(b'\r',b'')
            if MORE.search(clean) or ASK.search(clean):
                raise Problem('장비가 추가 확인을 요청했습니다. 자동으로 승인하지 않았습니다. '+CHECK)
            prompt=PROMPT.search(clean)
            if prompt:
                reply=clean[:prompt.start()]
                if ERROR.search(reply) or DENY.search(reply):
                    raise Problem('장비에서 요청을 거절했습니다. 지원 모드, 옵션 및 계정 권한을 확인하세요.')
                return reply.decode('utf-8','replace')
        raise Problem('SSH 응답을 확인할 수 없습니다. '+CHECK)

    def call(self,line,timeout=8):
        self.channel.sendall((line+'\n').encode('ascii'))
        return self.read(timeout)


@contextmanager
def pinned(host,user,password,hosts,port):
    import paramiko
    with paramiko.SSHClient() as ssh:
        ssh.load_host_keys(str(hosts))
        ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
        ssh.connect(host,port=port,username=user,password=password,allow_agent=False,
                    look_for_keys=False,timeout=10,auth_timeout=12,banner_timeout=12)
        ssh.get_transport().set_keepalive(15)
        yield ssh


def parse_status(reply):
    text=' '.join(reply.lower().split())
    if re.search(r'\b(?:decrypted|decrypt|pre-master|premaster|master secret)\b',text):
        raise Problem('복호화 관련 상태가 있어 자동 수집과 내보내기를 중단했습니다. '+CHECK)
    count=None
    matched=re.search(r'\b(?:packets? captured|captured packets?|packets? in (?:the )?buffer|packets? collected|captured frames?)\s*(?:(?:so far|is)\s*)?[:=]?\s*([\d,]+)\b',text)
    if not matched:
        matched=re.search(r'\b([\d,]+)\s+packets? (?:captured|in (?:the )?buffer|collected)\b',text)
    if matched:
        try:count=int(matched[1].replace(',',''))
        except ValueError:raise Problem(NO_STATUS) from None
    if re.search(r'\b(?:buffer (?:is )?empty|no (?:captured packets|packets captured|capture data)|no packets in (?:the )?buffer)\b',text):
        if count not in (None,0):raise Problem(NO_STATUS)
        count=0
    state=re.search(r'\b(?:(?:data )?packet )?(?:capture|capturing|capture process|status|state)(?: (?:status|state|process|operation))?\s*[:=-]?\s*(?:is )?(?:currently )?(not in progress|not running|not active|not started|not capturing|stopped|inactive|idle|disabled|completed|finished|in progress|active|running|started|capturing|enabled)\b',text)
    if state:
        running=state[1] in ('in progress','active','running','started','capturing','enabled')
    elif re.search(r'\b(?:no (?:packet )?capture (?:is )?(?:active|running|in progress)|not capturing packets)\b',text):
        running=False
    elif re.search(r'\b(?:currently capturing packets|packet capture (?:has been |has )?started)\b',text):
        running=True
    else:
        raise Problem(NO_STATUS)
    if re.search(r'\bno (?:packet )?capture (?:is )?(?:active|running|in progress)\b',text):
        running=False
    if not running and re.search(r'\b(?:capture (?:state|status)|capture is)\s*[:=]?\s*(?:running|active|in progress|capturing)\b',text) and not re.search(r'\bno (?:packet )?capture is (?:active|running|in progress)\b',text):
        raise Problem(NO_STATUS)
    return running,count


def current(cli,plan=None):
    reply=cli.call(CUR)
    running,count=parse_status(reply)
    if plan:
        hosts=re.findall(r'\bhost\s+([0-9.]+)',reply.lower())
        if (hosts and plan['host'] not in hosts) or (count is not None and count>plan['count']):
            raise Problem('현재 캡처가 요청한 조건과 다릅니다. 다른 작업을 중지하거나 전송하지 않았습니다. '+CHECK)
    return running,count


class Drop:
    """A pre-authorized SCP account with the same SFTP home. Only open our random basename."""
    def __init__(self,host,user,password,hosts):
        try:
            addr=ipaddress.IPv4Address(host)
            if str(addr)!=host or addr.is_multicast or addr.is_unspecified or addr.is_loopback:raise ValueError()
        except ValueError:raise Problem('승인된 SCP 서버의 IPv4 주소를 확인하세요.') from None
        if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,31}',user) or not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{11,63}',password):
            raise Problem('전용 SCP 계정과 임시 암호 형식을 확인하세요. 공백 및 특수문자는 제한됩니다.')
        self.host,self.user,self.password,self.hosts=host,user,password,hosts

    def fetch(self,cli,receive,basename):
        if not re.fullmatch('L4U_[a-f0-9]{32}[.]pcap',basename):
            raise Problem('파일 식별자가 올바르지 않습니다.')
        with pinned(self.host,self.user,self.password,self.hosts,22) as ssh,ssh.open_sftp() as sftp:
            sftp.get_channel().settimeout(12)
            for suffix in ('','.orig','.dcrypt'):
                try:sftp.lstat(basename+suffix)
                except FileNotFoundError:continue
                raise Problem('수신 서버에 같은 이름의 파일이 있습니다.')
            # Dedicated credentials are supplied only on the management PC. Never return CLI output.
            cli.call(f'{ROOT}putcap {self.host} {basename} {self.user} {self.password} -mgmt -scp',90)
            attr=sftp.lstat(basename)
            if not stat.S_ISREG(attr.st_mode) or not 24<=attr.st_size<=MAX_BYTES:
                raise Problem('SCP 수신 파일 형식 또는 크기를 확인하세요.')
            with sftp.open(basename,'rb') as f:
                remaining=attr.st_size
                while remaining:
                    block=f.read(min(65536,remaining))
                    if not block or not receive(block):raise Problem('원본을 끝까지 수신하지 못했습니다.')
                    remaining-=len(block)
                if f.read(1):raise Problem('원본 파일 크기가 변경되었습니다.')
            after=sftp.lstat(basename)
            if (attr.st_size,attr.st_mtime)!=(after.st_size,after.st_mtime):
                raise Problem('수신 중 원본 파일이 변경되었습니다.')


def configure_drop(hosts,device,pwd):
    print('Enter는 장비에서 수동 반출합니다. 자동 반출은 승인된 기존 SCP/SFTP 서버와 별도 전용 계정이 필요합니다.')
    host=input('자동 반출용 SCP 서버 IPv4 (관리망, SSH 22) > ').strip()
    if not host:return None
    print('putcap 명령에 SCP 임시 암호가 들어가 장비 CLI 기록에 남을 수 있습니다. 원본은 수신 서버에도 남습니다.')
    print('장비에서 해당 서버의 호스트 키와 관리망 경로, 복호화 파일이 없는지 확인하세요.')
    if host==device or input('전용 계정과 수신 위치 확인 후 SCP 입력 > ').strip()!='SCP':
        raise Problem('자동 반출 대상이 승인되지 않았습니다.')
    account=input('SCP/SFTP 전용 계정 > ').strip()
    secret=getpass.getpass('전용 임시 암호 (영문, 숫자, 밑줄, 점, 하이픈 12~64자) > ')
    if secret==pwd:raise Problem('장비 로그인 암호와 다른 임시 암호를 사용하세요.')
    return Drop(host,account,secret,hosts)


class AlteonSource:
    def __init__(self,host,user,password,hosts,port=22,drop=None):
        self.args=(host,user,password,hosts,port)
        self.drop=drop
    @contextmanager
    def session(self):
        with pinned(*self.args) as ssh,ssh.invoke_shell(term='vt100',width=512,height=1000) as ch:
            yield Console(ch)


class AlteonCapture(Capture):
    vendor='Alteon'
    validate=staticmethod(alteon_command)

    def command(self,job):
        with self.lock:
            if job['op']=='probe':
                if self.info['phase'] in ACTIVE:
                    raise Problem('수집 중에는 자동으로 장비 상태를 확인합니다.')
                try:
                    with self.source.session() as cli:
                        running,n=current(cli)
                except Problem:raise
                except Exception:
                    raise Problem('SSH 호스트 키와 로그인, CLI 접근 권한을 확인하세요.') from None
                status=super().command(dict(job,op='status'))
                status['capture']['probe']=('수집 중' if running else '수집 정지')+' · '+(f'{n:,}패킷' if n is not None else '버퍼 수량 미확인')
            else:
                status=super().command(job)
            if isinstance(status,dict):
                status['capture']['transfer']='scp' if self.source.drop else 'manual'
            return status

    def update(self,**values):
        with self.lock:self.info.update(**values)

    def run(self,plan):
        uid=self.info['id']
        started=finished=None
        reason='수집 완료'
        sent=False
        confirmed=False
        data=None
        result={'phase':'failed','message':'Alteon SSH 호스트 키와 로그인, CLI 접근 권한을 확인하세요.'}
        try:
            line=alteon_command(plan)
            with self.source.session() as cli:
                running,n=current(cli)
                if running:raise Problem('장비에서 다른 캡처가 진행 중입니다. 해당 작업을 유지합니다.')
                if n!=0:raise Problem('기존 버퍼가 있거나 비어 있는지 확인할 수 없습니다. 원본 보관 후 장비 버퍼를 확인하세요.')
                if self.stop.is_set():raise Problem('시작 전에 취소했습니다.')
                sent=True
                start_reply=cli.call(line)
                started=self.began=time.monotonic()
                if re.search(r'(?i)\b(already|busy|in use|failed|denied|rejected|not supported)\b',start_reply):
                    raise Problem('캡처 시작을 확인할 수 없습니다.')
                running,n=current(cli,plan)
                if not running and not n:
                    confirmed=True
                    raise Problem('장비에서 캡처 시작 또는 수신 패킷을 확인하지 못했습니다.')
                self.update(phase='running',message='Alteon 장비 버퍼에 수집 중',deviceCount=n)
                last=n or 0
                while running:
                    left=started+plan['seconds']-time.monotonic()
                    if self.stop.wait(min(4,max(0,left))) or left<=0 or time.monotonic()>=started+plan['seconds']:
                        reason='사용자 중지' if self.stop.is_set() else '시간 종료'
                        running,n=current(cli,plan)
                        if running:
                            if n is not None and n<last:
                                raise Problem('작업이 변경되어 중지를 보류했습니다.')
                            self.update(phase='stopping',message='Alteon 캡처 중지 확인 중')
                            cli.call(STOP)
                            for _ in range(4):
                                running,n=current(cli,plan)
                                if not running:break
                                time.sleep(.4)
                            if running:raise Problem('장비 중지를 확인할 수 없습니다.')
                        break
                    running,n=current(cli,plan)
                    if n is not None:
                        if n<last:raise Problem('버퍼 상태가 변경되어 다른 작업은 건드리지 않았습니다.')
                        last=n
                    self.update(deviceCount=n)
                finished=time.monotonic()
                confirmed=True
                if n==0:raise Problem('수집된 패킷이 없습니다. 서비스 트래픽과 필터를 확인하세요.')
                elapsed=int(finished-started)
                self.update(seconds=elapsed,deviceCount=n)
                result=dict(phase='buffer',message=reason+' · '+MANUAL)
                if self.source.drop and n is not None and 0<n<=plan['count']:
                    self.update(phase='exporting',message='SCP 원본 수신 및 무결성 검증 중')
                    frames=Frames()
                    def receive(block):
                        if not frames.feed(block):return False
                        self.update(size=frames.end,count=frames.count)
                        return True
                    try:
                        # Recheck the completed buffer before starting the export.
                        if current(cli,plan)!=(False,n):
                            raise Problem('버퍼 상태가 변경되었습니다.')
                        self.source.drop.fetch(cli,receive,'L4U_'+secrets.token_hex(16)+'.pcap')
                        if not frames.count or frames.end!=len(frames.data) or (n is not None and n!=frames.count) or frames.count>plan['count']:
                            raise Problem('수신한 패킷 수 또는 파일 길이가 다릅니다.')
                        data=bytes(frames.data)
                        name='Alteon_'+dt.datetime.now(dt.timezone(dt.timedelta(hours=9))).strftime('%Y%m%d_%H%M%S')+'_'+uid[:8]+'.'+frames.kind
                        result=dict(phase='done',name=name,size=len(data),count=frames.count,sha256=hashlib.sha256(data).hexdigest(),
                                    message=reason+' · SCP 원본 수신 완료')
                    except Exception:
                        result=dict(phase='buffer',size=0,count=0,message='자동 반출 또는 파일 검증 실패 · 수신 서버와 장비 버퍼를 확인하세요. '+MANUAL)
        except Exception as e:
            if sent and not confirmed:
                result=dict(phase='failed',message='수집 상태가 불확실합니다. 장비 캡처가 계속될 수 있습니다. '+CHECK)
            elif isinstance(e,Problem):
                result=dict(phase='failed',message=str(e))
        finally:
            with self.lock:
                if started is not None:result['seconds']=int((finished or time.monotonic())-started)
                self.raw=data if result['phase']=='done' else None
                self.info.update(**result)
                timer=threading.Timer(KEEP,self.expire,args=(uid,))
                timer.daemon=True
                timer.start()

