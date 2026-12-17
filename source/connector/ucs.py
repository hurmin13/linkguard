"""Shared local backup scheduler, ledger and BIG-IP UCS export. No shell, tmsh tunnel, import or restore."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import datetime as dt
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import threading
import time
import uuid

from vendors import Problem

KST = dt.timezone(dt.timedelta(hours=9))
POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="backup")
DEFAULT = dict(frequency='off', clock='02:00', weekday=0)
LIMIT = 32 * 1024 ** 3


def stamp():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def next_run(plan, now):
    freq, clock, weekday = plan['frequency'], plan['clock'], plan['weekday']
    if (freq not in ('daily', 'weekly', 'off') or not isinstance(clock, str)
            or not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d', clock)
            or type(weekday) is not int or not 0 <= weekday < 7):
        raise Problem('예약 요일과 시각을 확인하세요.')
    if freq == 'off':
        return None
    local = now.astimezone(KST)
    hour, minute = map(int, clock.split(':'))
    at = local.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if freq == 'weekly':
        at += dt.timedelta(days=(weekday-at.weekday()) % 7)
    if at <= local:
        at += dt.timedelta(days=7 if freq == 'weekly' else 1)
    return at.isoformat()


def save_text(path, data):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.l4u-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def checksum(path):
    if path.is_symlink() or not path.is_file():
        raise Problem('백업 파일을 찾지 못했습니다.')
    digest = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024**2), b''):
            digest.update(block)
    return digest.hexdigest()


def label(text,fallback="BIGIP"):
    return re.sub('[^A-Za-z0-9_-]+', '_', text)[:40].strip('_') or fallback


def validate_passphrase(password):
    if not isinstance(password, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{12,64}', password):
        raise Problem('UCS 복구 암호는 영문·숫자·마침표·밑줄·하이픈 12~64자로 입력하세요.')


class BigIP:
    def __init__(self, api, user, password, passphrase, known_hosts, port=22):
        validate_passphrase(passphrase)
        self.api, self.login, self.passphrase = api, (user, password), passphrase
        self.hosts, self.port = known_hosts, port

    @contextmanager
    def channel(self):
        import paramiko
        client = paramiko.SSHClient()
        try:
            client.load_host_keys(str(self.hosts))
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.connect(self.api.host, port=self.port, username=self.login[0], password=self.login[1],
                           allow_agent=False, look_for_keys=False, timeout=15, auth_timeout=20, banner_timeout=20)
            client.get_transport().set_keepalive(20)
            sftp = client.open_sftp()
            sftp.get_channel().settimeout(90)
            try:
                if not stat.S_ISDIR(sftp.stat('/var/local/ucs').st_mode):
                    raise Problem('UCS 보관 경로를 확인하세요.')
                yield sftp
            finally:
                sftp.close()
        finally:
            client.close()

    def create(self, name):
        if not re.fullmatch(r'l4u_[a-f0-9]{32}\.ucs', name):
            raise Problem('장비 임시 파일명이 잘못되었습니다.')
        client = self.api
        conn = http.client.HTTPSConnection(client.host, client.port, context=client.ctx, timeout=600)
        try:
            params = {'command':'save','options':[{'ucs':name},{'passphrase':self.passphrase}]}
            conn.request('POST','/mgmt/tm/sys',body=json.dumps(params).encode(),headers={**client.headers,'Content-Type':'application/json'})
            response = conn.getresponse()
            if not 200 <= response.status < 300:
                raise Problem('UCS 생성 거부 · HTTP '+str(response.status)+' · 권한과 장비 저장 공간을 확인하세요.')
            body = response.read(1024**2 + 1)
            if len(body)>1024**2:
                raise Problem('장비의 UCS 응답 크기를 확인하세요.')
            result = json.loads(body) if body else {}
            if (not isinstance(result,dict) or int(result.get('code',200)) >= 400
                    or result.get('errorStack') or result.get('error') or str(result.get('status','')).lower() in ('failed','error')):
                raise Problem('장비에서 UCS 생성에 실패했습니다.')
            # Never log or persist the response: some versions echo input options.
        finally:
            conn.close()


def receive(sftp, remote, dest, progress):
    before = sftp.lstat(remote)
    size = before.st_size
    if not stat.S_ISREG(before.st_mode) or not 1024 <= size <= LIMIT:
        raise Problem('UCS 파일 유형 또는 크기를 확인하세요.')
    if shutil.disk_usage(dest.parent).free < size + 32*1024**2:
        raise Problem('관리 PC 또는 NAS의 여유 공간이 부족합니다.')
    fd, tmp = tempfile.mkstemp(dir=dest.parent, suffix='.part')
    try:
        h = hashlib.sha256()
        n = 0
        with os.fdopen(fd, 'wb') as out, sftp.open(remote, 'rb') as source:
            while n<size:
                block = source.read(min(256*1024, size-n))
                if not block:
                    raise Problem('SFTP 수신 중 파일이 잘렸습니다.')
                if not n and (block.startswith((b'\x1f\x8b', b'PK\x03\x04')) or
                              block.lstrip().lower().startswith((b'<!doctype',b'<html',b'{"error',b'{"code'))):
                    raise Problem('평문 압축 파일 또는 잘못된 응답입니다. UCS 암호화 옵션을 확인하세요.')
                out.write(block)
                n += len(block)
                h.update(block)
                progress('transfer', n, size)
            if source.read(1):
                raise Problem('수신 중 원본 크기가 바뀌었습니다.')
            out.flush()
            os.fsync(out.fileno())
        after=sftp.lstat(remote)
        if n!=size or (size,before.st_mtime)!=(after.st_size,after.st_mtime):
            raise Problem('수신 도중 장비 원본이 변경되었습니다.')
        progress('check',size,size)
        out_path = Path(tmp)
        if out_path.stat().st_size != size or not hmac.compare_digest(h.hexdigest(),checksum(out_path)):
            raise Problem('저장 파일과 전송 데이터의 SHA-256이 다릅니다.')
        if dest.exists():
            raise Problem('기존 파일은 덮어쓰지 않습니다.')
        os.replace(tmp,dest)
        save_text(dest.with_suffix('.ucs.sha256'),h.hexdigest()+'  '+dest.name+'\n')
        return dict(name=dest.name,size=size,sha256=h.hexdigest())
    finally:
        Path(tmp).unlink(missing_ok=True)


class Vault:
    """An authenticated local ledger plus independent, versioned backups."""
    def __init__(self, root, config, source):
        self.source=source
        self.lock=threading.RLock()
        self.vendor=config['vendor']
        if self.vendor not in ('F5','Alteon'):
            raise Problem('지원하지 않는 백업 대상입니다.')
        self.suffix='.cfg' if self.vendor=='Alteon' else '.ucs'
        # Keep the original F5 directory and HMAC domain for previously saved schedules.
        prefix='ALT_' if self.vendor=='Alteon' else 'F5_'
        self.folder=Path(root)/(prefix+hashlib.sha256(config['deviceId'].encode()).hexdigest()[:12])
        self.folder.mkdir(parents=True, mode=0o700, exist_ok=True)
        if self.folder.is_symlink() or self.folder.resolve().parent != Path(root).resolve():
            raise Problem('장비 백업 폴더 경로를 확인하세요.')
        self.title=label(config['name'],'Alteon' if self.vendor=='Alteon' else 'BIGIP')
        self.key=config['secret'].encode()
        self.ledger=self.folder/'backup-state.json'
        self.phase='idle'
        self.received=self.total=0
        self.data=dict(plan=DEFAULT.copy(),nextAt=None,history=[],latest=None,pending=None)
        if self.ledger.exists():
            if self.ledger.is_symlink() or self.ledger.stat().st_size > 256*1024:
                raise Problem('백업 기록의 경로와 크기를 확인하세요.')
            record=json.loads(self.ledger.read_text(encoding='utf-8'))
            if not hmac.compare_digest(record['signature'],self.mac(record['data'])):
                raise Problem('기록 서명 또는 장비 연결 키가 변경되었습니다. 기존 백업은 보존하고 새 저장 폴더를 사용하세요.')
            self.data=json.loads(record['data'])
            if self.data.get('pending'):
                old=self.data['pending']
                self.data['plan']['frequency']='off'
                self.data['nextAt']=None
                self.finish(old,'failed','프로그램이 작업 도중 종료됐습니다. 장비 파일을 확인한 후 예약을 다시 설정하세요.')

    def mac(self, raw):
        domain='alteon-local-v1' if self.vendor=='Alteon' else 'ucs-local-v1'
        return hmac.new(self.key,(domain+'\n'+raw).encode(),hashlib.sha256).hexdigest()

    def persist(self):
        raw=json.dumps(self.data,separators=(',',':'),ensure_ascii=False)
        save_text(self.ledger,json.dumps({'data':raw,'signature':self.mac(raw)},ensure_ascii=False))

    def progress(self,phase,n=0,total=0):
        with self.lock:
            self.phase,self.received,self.total=phase,n,total

    def finish(self,record,status,message):
        with self.lock:
            record={**record,'status':status,'message':message,'at':stamp()}
            if status in ('success','warning') and record['trigger'] in ('manual','scheduled'):
                self.data['latest']=record
            if record['trigger']=='verify' and status=='failed':
                self.data['latest']=None
            self.data['history']=[record]+self.data['history'][:29]
            self.data['pending']=None
            self.persist()
            self.progress('idle')
            print(time.strftime('%H:%M:%S'),self.title,self.suffix,record['trigger'],status,record.get('name',''),flush=True)

    def worker(self,record):
        try:
            self._run(record)
        except Exception:
            with self.lock:
                self.data['plan']['frequency']='off'
                self.data['nextAt']=None
                self.progress('storage')
            print(self.title,'백업 기록 저장 실패. 저장소를 확인하고 프로그램을 다시 시작하세요.',flush=True)

    def _run(self,record):
        if record['trigger']=='verify':
            self.progress('check')
            last=self.data['latest']
            ok=False
            try:
                file=self.folder/last['name']
                ok=(file.stat().st_size==last['size'] and hmac.compare_digest(last['sha256'],checksum(file)))
            except (OSError,Problem):
                pass
            self.finish({**record,'name':last['name'],'size':last['size'],'sha256':last['sha256']},
                        'success' if ok else 'failed','저장 파일의 SHA-256 일치' if ok else '최신 파일 누락 또는 SHA-256 불일치')
            return
        dest=self.folder/(self.title+'_'+dt.datetime.now(KST).strftime('%Y%m%d_%H%M%S')+'_'+record['id'][:10]+self.suffix)
        if self.vendor=='Alteon':
            from alteon_dump import store_dump
            try:
                details=store_dump(self.source,dest,self.progress)
            except Problem as e:
                self.finish(record,'failed',str(e)[:200])
            except OSError:
                self.finish(record,'failed','관리 PC 폴더 또는 NAS 저장 상태를 확인하세요.')
            else:
                self.finish({**record,**details},'success','스크립트 시작·종료, 파일 크기 및 SHA-256 대조 완료')
            return
        remote='/var/local/ucs/'+record['remote']
        attempted=False
        details=None
        try:
            self.progress('connect')
            with self.source.channel() as sftp:
                try:
                    sftp.lstat(remote)
                except FileNotFoundError:
                    pass
                else:
                    raise Problem('장비 임시 파일 이름이 중복되었습니다.')
                self.progress('create')
                attempted=True
                self.source.create(record['remote'])
                self.progress('transfer')
                details=receive(sftp,remote,dest,self.progress)
                # Only clean up the specific random scratch file created by this job,
                # after committing the off-device copy and its checksum.
                self.progress('cleanup')
                sftp.remove(remote)
            self.finish({**record,**details},'success','파일 크기 및 SHA-256 대조 완료')
        except Exception as e:
            stage=self.phase
            if attempted:
                with self.lock:
                    self.data['plan']['frequency']='off'
                    self.data['nextAt']=None
            errors={'connect':'SFTP 계정, 권한, SSH 호스트 키와 포트를 확인하세요.',
                    'create':'HTTPS 인증서와 UCS 생성 응답을 확인하세요.',
                    'transfer':'SFTP 파일 수신 실패. 장비 파일과 저장 경로를 확인하세요.',
                    'check':'저장 파일의 무결성을 확인하지 못했습니다.'}
            if details:
                self.finish({**record,**details},'warning','저장 검증 완료 · 장비 임시 파일 정리 확인 필요, 예약 중지')
            else:
                message=str(e) if isinstance(e,Problem) else errors.get(stage,'백업 처리 실패')
                self.finish(record,'failed',message+(' 장비 임시 파일 확인 필요, 예약 중지' if attempted else ''))

    def enqueue(self,trigger):
        with self.lock:
            if self.phase!='idle':
                raise Problem('이미 작업이 진행 중이거나 저장소 확인이 필요합니다.')
            if trigger=='verify' and not self.data['latest']:
                raise Problem('확인할 정상 백업이 없습니다.')
            uid=uuid.uuid4().hex
            item=dict(id=uid,trigger=trigger,startedAt=stamp())
            if self.vendor=='F5' and trigger!='verify':
                item['remote']='l4u_'+uid+'.ucs'
            self.data['pending']=item
            try:
                self.persist()
            except OSError:
                self.data['pending']=None
                self.progress('storage')
                raise Problem('백업 기록을 저장할 수 없습니다. 대상 폴더를 확인하세요.')
            self.progress('queued')
            POOL.submit(self.worker,item)

    def tick(self,now):
        with self.lock:
            due=self.data['nextAt']
            if not due or self.phase!='idle':
                return
            at=dt.datetime.fromisoformat(due)
            if now<at:
                return
            self.data['nextAt']=next_run(self.data['plan'],now)
            if now-at>dt.timedelta(minutes=15):
                self.finish(dict(id=uuid.uuid4().hex,trigger='scheduled',startedAt=stamp()),'skipped','예약 시각을 15분 이상 지나 건너뛰었습니다.')
            else:
                self.enqueue('scheduled')

    def command(self,job):
        with self.lock:
            verb=job['op']
            if verb=='plan':
                plan=job['plan']
                due=next_run(plan,dt.datetime.now(KST))
                if self.phase=='storage':
                    raise Problem('저장소를 확인한 후 프로그램을 다시 시작하세요.')
                old=self.data['plan'],self.data['nextAt']
                self.data['plan'],self.data['nextAt']=plan,due
                try:
                    self.persist()
                except OSError:
                    self.data['plan'],self.data['nextAt']=old
                    raise Problem('예약 정보를 저장하지 못했습니다.')
            elif verb in ('manual','verify'):
                self.enqueue(verb)
            elif verb!='status':
                raise Problem('지원하지 않는 백업 작업입니다.')
            return json.loads(json.dumps(dict(plan=self.data['plan'],nextAt=self.data['nextAt'],
                       latest=self.data['latest'],history=self.data['history'],folder=self.folder.name,
                       phase=self.phase,received=self.received,total=self.total,reportedAt=stamp())))


def scheduler(vaults, stop):
    while not stop.is_set():
        for v in vaults:
            try:
                v.tick(dt.datetime.now(KST))
            except Exception:
                with v.lock:
                    v.progress('storage')
                print(v.title,'예약 백업 실행 실패. 저장 경로를 확인하세요.',flush=True)
        stop.wait(15)

