"""Bounded BIG-IP TMM packet diagnostics. Accept structured filters only."""
import datetime as dt
import hashlib
import ipaddress
import re
import socket
import struct
import threading
import time
from vendors import Problem

MAX_BYTES=32*1024*1024
KEEP=900
ACTIVE=('starting','running','stopping','exporting')
FIELDS={
    'mode':('0.0','0.0:n','0.0:nn','0.0:nnn','vlan'),
    'proto':('tcp','udp','icmp','ip'),
    'direction':('both','src','dst'),
    'flag':('any','syn','rst','fin','syn-rst'),
    'seconds':(60,300,600,1800,3600),'count':(100,500,1000,5000),'snap':(96,256,0),
}


def command(plan):
    fail=Problem('수집 조건이 올바르지 않습니다.')
    if type(plan)!=dict or set(plan)!=(set(FIELDS)|{'host','peer','port','vlan'}):
        raise fail
    for k,values in FIELDS.items():
        if type(plan[k])!=type(values[0]) or plan[k] not in values:
            raise fail
    for key in ('host','peer','port','vlan'):
        if type(plan[key])!=str or len(plan[key])>32 or not plan[key].isascii():
            raise fail
    host,peer,port,vlan=(plan[k] for k in ('host','peer','port','vlan'))
    try:
        if str(ipaddress.IPv4Address(host))!=host or peer and (str(ipaddress.IPv4Address(peer))!=peer or peer==host):
            raise fail
    except ValueError:
        raise fail from None
    dev=plan['mode']
    if dev=='vlan':
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{0,31}',vlan) or re.fullmatch(r'(?i)any|mgmt|eth\d+|lo',vlan):
            raise fail
        dev=vlan
    elif vlan:
        raise fail
    proto=plan['proto']
    direction=plan['direction']
    filters=[proto,('' if direction=='both' else direction+' ')+'host '+host]
    if peer:
        filters.append('host '+peer)
    if port:
        if not re.fullmatch(r'[1-9][0-9]{0,4}',port) or int(port)>65535 or proto=='icmp':
            raise fail
        filters.append('port '+port)
    mask={'any':0,'syn':2,'rst':4,'fin':1,'syn-rst':6}[plan['flag']]
    if mask:
        if proto!='tcp':
            raise fail
        filters.append(f'(tcp[13] & {mask} != 0)')
    return (f"timeout -s INT -k 3s {plan['seconds']}s tcpdump -U -nn -i {dev} "
            f"-s {plan['snap']} -c {plan['count']} -w - '"+" and ".join(filters)+"'")


class Frames:
    """Track complete records only, even on size or manual stop boundaries."""
    def __init__(self):
        self.data=bytearray()
        self.end=self.count=0
        self.kind=self.order=''
    def feed(self,block):
        if len(self.data)+len(block)>MAX_BYTES:
            return False
        self.data.extend(block)
        d=self.data
        error=Problem('유효한 PCAP 스트림이 아닙니다. TMOS 셸, tcpdump와 timeout 지원 여부를 확인하세요.')
        if not self.order:
            if len(d)<12:return True
            magic=bytes(d[:4])
            if magic==b'\x0a\x0d\x0d\x0a':
                self.kind='pcapng'
                self.order={b'\x4d\x3c\x2b\x1a':'<',b'\x1a\x2b\x3c\x4d':'>'}.get(bytes(d[8:12]))
                if not self.order:raise error
            else:
                if len(d)<24:return True
                self.kind='pcap'
                if magic in (b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1'):self.order='<'
                elif magic in (b'\xa1\xb2\xc3\xd4',b'\xa1\xb2\x3c\x4d'):self.order='>'
                else:raise error
                self.end=24
        while True:
            pos=self.end
            if self.kind=='pcap':
                if len(d)-pos<16:break
                length,wire=struct.unpack_from(self.order+'II',d,pos+8)
                if length>wire or length>1024**2:raise error
                end=pos+16+length
                if end>len(d):break
                self.count+=1
            else:
                if len(d)-pos<8:break
                t,length=struct.unpack_from(self.order+'II',d,pos)
                if length<12 or length%4 or length>MAX_BYTES:raise error
                end=pos+length
                if end>len(d):break
                if struct.unpack_from(self.order+'I',d,end-4)[0]!=length:raise error
                if t in (2,3,6):self.count+=1
            self.end=end
        return True


class BigIPCapture:
    def __init__(self,host,user,password,hosts,port=22):
        self.host,self.user,self.password,self.hosts,self.port=host,user,password,hosts,port

    def stream(self,plan,stop,connected,receive):
        import paramiko
        cmd=command(plan)
        with paramiko.SSHClient() as ssh:
            ssh.load_host_keys(str(self.hosts))
            ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
            ssh.connect(self.host,port=self.port,username=self.user,password=self.password,
                        look_for_keys=False,allow_agent=False,timeout=10,banner_timeout=10,auth_timeout=15)
            if stop.is_set():return 'stop'
            # No PTY. Never mix stderr or a login prompt into binary stdout.
            with ssh.get_transport().open_session(timeout=8) as ch:
                ch.settimeout(0.3)
                timer=threading.Timer(8,ch.close)
                timer.daemon=True
                timer.start()
                try:
                    ch.exec_command(cmd)
                finally:
                    timer.cancel()
                connected()
                deadline=time.monotonic()+plan['seconds']+10
                while time.monotonic()<deadline:
                    if stop.is_set():return 'stop'
                    if ch.recv_stderr_ready():ch.recv_stderr(16384)
                    try:
                        block=ch.recv(65536)
                    except socket.timeout:
                        continue
                    if not block:
                        while not ch.exit_status_ready() and time.monotonic()<deadline:
                            if stop.wait(.05):return 'stop'
                        if not ch.exit_status_ready():return 'lost'
                        code=ch.recv_exit_status()
                        if code==0:return 'count'
                        if code==124:return 'time'
                        if code in (126,127):
                            raise Problem('TMOS 셸의 timeout과 tcpdump 실행 권한을 확인하세요.')
                        return 'lost'
                    if not receive(block):return 'size'
                return 'lost'


class Capture:
    vendor='F5'
    validate=staticmethod(command)
    durations=FIELDS["seconds"]

    def __init__(self,source):
        self.source=source
        self.lock=threading.RLock()
        self.cooldown=0
        self.reset()

    def reset(self):
        self.info=dict(phase='idle',id='',name='',count=0,size=0,seconds=0,limit=0,message='')
        self.raw=None
        self.owner=None

    def expire(self,uid):
        with self.lock:
            if self.info['id']==uid and self.info['phase'] not in ACTIVE:
                self.reset()

    def command(self,job):
        with self.lock:
            op=job['op']
            state=self.info
            if self.owner and job['actorId']!=self.owner:
                raise Problem('현재 수집 작업의 계정을 확인하세요.')
            if op=='start':
                if state['phase'] in ACTIVE:
                    raise Problem('이미 수집 중입니다. 상태를 다시 불러오세요.')
                if time.monotonic()<self.cooldown:
                    raise Problem('이전 원격 수집의 시간 제한이 끝날 때까지 잠시 기다려 주세요.')
                plan=job['plan']
                self.validate(plan)
                self.reset()
                self.owner=job['actorId']
                self.info.update(phase='starting',id=job['id'],limit=plan['seconds'],message='SSH 연결 중')
                self.stop=threading.Event()
                threading.Thread(target=self.run,args=(plan,),daemon=True).start()
            elif op!='status':
                if not state['id'] or job['id']!=state['id']:
                    raise Problem('수집 번호가 달라졌습니다. 상태를 다시 불러오세요.')
                if op=='stop' and state['phase'] in ACTIVE:
                    if state['phase']=='exporting':raise Problem('장비 캡처가 종료되어 파일을 확인 중입니다.')
                    self.stop.set()
                    state.update(phase='stopping',message='장비 중지 요청 중' if self.vendor=='Alteon' else '관리 PC 수신 중지 중')
                elif op=='read':
                    if not self.raw or state['phase']!='done':
                        raise Problem('내려받을 파일이 없습니다.')
                    return self.raw
                elif op=='clear':
                    if state['phase'] in ACTIVE:
                        raise Problem('진행 중인 수집은 비울 수 없습니다.')
                    self.reset()
                elif op!='stop':
                    raise Problem('지원하지 않는 패킷 작업입니다.')
            out=dict(self.info)
            if out['phase']=='running':
                out['seconds']=int(time.monotonic()-self.began)
            return {'capture':out}

    def run(self,plan):
        frames=Frames()
        started=None
        def connected():
            nonlocal started
            with self.lock:
                self.began=started=time.monotonic()
                if not self.stop.is_set():
                    self.info.update(phase='running',message='패킷 수신 중')
        def receive(block):
            if not frames.feed(block):return False
            with self.lock:
                self.info.update(count=frames.count,size=frames.end)
            return True
        reason='lost'
        result=dict(phase='failed',message='SSH 호스트 키, 계정, 포트 및 TCPDUMP 실행 권한을 확인하세요.')
        data=None
        try:
            reason=self.source.stream(plan,self.stop,connected,receive)
            if reason=='lost' and not frames.count:
                raise Problem('수집 응답을 확인할 수 없습니다. 셸과 인터페이스, tcpdump 실행 권한을 확인하세요.')
            if not frames.count:
                result['message']='수신된 패킷이 없습니다. 필터와 실제 트래픽을 확인하세요.' if reason!='stop' else '패킷을 받기 전 수신을 중지했습니다.'
            else:
                data=bytes(frames.data[:frames.end])
                msg={'stop':'수신 중지','size':'용량 한도 도달','lost':'연결 종료 · 부분 수집','count':'수집 완료','time':'시간 종료'}[reason]
                if reason in ('size','lost','stop'):
                    msg+=' · 완전한 레코드만 보관합니다. 원격 명령은 설정 시간 이내에 종료되도록 요청했습니다.'
                elif frames.end<len(frames.data):
                    msg+=' · 미완성 레코드 제외'
                name='BIGIP_'+dt.datetime.now(dt.timezone(dt.timedelta(hours=9))).strftime('%Y%m%d_%H%M%S')+'_'+self.info['id'][:8]+'.'+frames.kind
                result.update(phase='done',message=msg,name=name,size=len(data),sha256=hashlib.sha256(data).hexdigest())
        except Problem as exc:
            result['message']=str(exc)
        except Exception:
            pass
        with self.lock:
            if started is not None:
                result['seconds']=int(time.monotonic()-started)
                if reason in ('stop','size','lost'):
                    self.cooldown=started+plan['seconds']+3
            self.raw=data if result['phase']=='done' else None
            self.info.update(**result)
            expiry=threading.Timer(KEEP,self.expire,args=(self.info['id'],))
            expiry.daemon=True
            expiry.start()

