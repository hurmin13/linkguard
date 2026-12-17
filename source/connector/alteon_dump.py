"""Alteon SSH configuration export. No caller-selectable command or remote file."""
import hashlib
import os
import re
import socket
import tempfile
import time
from pathlib import Path

from vendors import Problem

MAX_DUMP = 32 * 1024**2
ANSI = re.compile(rb'\x1b\[[0-9;?]*[A-Za-z]')
PROMPT = re.compile(rb'(?m)^(?:[ \t]*>>[^\n]{0,180}?[#>]|[ \t]*[a-zA-Z0-9_][a-zA-Z0-9_.() /:-]{0,140}#)[ \t]*\Z')
START = re.compile(rb'(?im)^[ \t]*script[ \t]+start(?:[ \t]+[^\r\n]*)?$')
END = re.compile(rb'(?im)^[ \t]*script[ \t]+end[ \t]*(?:/\*[^\r\n]*)?$')
BLOCK = re.compile(rb'(?im)^[ \t]*/(?:cfg|c)/[a-z0-9_][^\r\n]*')
PRIVATE = re.compile(rb'(?i)-----BEGIN [^\r\n-]{0,36}PRIVATE KEY-----')
ERROR = re.compile(rb'(?im)^[ \t]*(?:%[ \t]*)?(?:error:|invalid command|unknown command|permission denied|access denied|not authorized|command not found|insufficient privileges|connection closed|dump aborted)')
MORE = re.compile(rb'(?i)(?:-{2,}\s*more\s*-{2,}|-{2,}\s*more\s*-{0,2}\s*\([^\n]{0,120}\)|press (?:<|\[)?(?:space|spacebar)(?:>|\])? (?:to|for) (?:continue|more)(?:\.\.\.)?)[ \t]*\Z')
KEY_QUESTION = re.compile(rb'(?i)^(?:do you (?:want|wish) to )?include (?:the )?(?:ssl )?private keys?\s*\??\s*[\[(]y/n[\])]\s*[:?]?\s*$')
ERASE = re.compile(rb'^(?:\x08[ \r\x08]*|\r[ \t]{2,}\r)')


def extract(raw):
    """Keep the native script, never the prompt, banner, or other terminal output."""
    if len(raw)>MAX_DUMP:
        raise Problem('Alteon 덤프가 32 MiB를 초과했습니다.')
    data=ANSI.sub(b'',raw).replace(b'\r\r\n',b'\n').replace(b'\r\n',b'\n').replace(b'\r',b'\n')
    start=START.search(data)
    end=END.search(data)
    if not start or not end or end.start()<=start.end() or START.search(data,start.end()) or END.search(data,end.end()):
        raise Problem('덤프 시작·종료 표시가 누락되거나 중복되었습니다.')
    script=data[start.start():end.end()]+b'\n'
    if PRIVATE.search(data):
        raise Problem('개인키가 포함된 덤프는 CFG 파일로 보관하지 않습니다.')
    if ERROR.search(data) or not BLOCK.search(script) or re.search(rb'[\x00-\x08\x0b-\x1f\x7f]',script):
        raise Problem('Alteon 설정 구문이 없거나 출력이 손상되었습니다.')
    if any(MORE.search(line) for line in script.split(b'\n')):
        raise Problem('덤프에 페이지 표시가 남아 있어 저장하지 않았습니다.')
    return script


def read_script(channel, progress, timeout=240):
    """Wait for the CLI, request the dump once, require a complete script and CLI return."""
    channel.settimeout(1.0)
    data=bytearray()
    started=False
    keys_declined=False
    in_script=False
    ended=False
    pages=0
    erase=False
    total=0
    end_at=time.monotonic()+timeout
    last=time.monotonic()
    while time.monotonic()<end_at and time.monotonic()-last<35:
        try:
            chunk=channel.recv(65536)
        except socket.timeout:
            continue
        if not chunk:
            raise Problem('CLI가 종료되었습니다. 덤프 완료를 확인할 수 없습니다.')
        last=time.monotonic()
        total+=len(chunk)
        if total>MAX_DUMP:
            raise Problem('Alteon 터미널 출력이 32 MiB를 초과했습니다.')
        data.extend(chunk)
        if erase:
            clean=ANSI.sub(b'',bytes(data[cut:]))
            if clean.strip(b' \t\r\b')==b'':
                continue
            data[cut:]=ERASE.sub(b'',clean)
            erase=False
        tail=ANSI.sub(b'',bytes(data[-4096:])).replace(b'\r',b'')
        line=tail.rsplit(b'\n',1)[-1].strip()
        prompt=PROMPT.search(tail)
        if not started:
            if not prompt:
                continue
            data.clear()
            channel.sendall(b'/c/dump\n')
            started=True
            progress('dump')
            continue
        if ERROR.search(tail):
            raise Problem('장비가 /c/dump를 거절했습니다. 계정 권한과 CLI 버전을 확인하세요.')
        if PRIVATE.search(tail):
            raise Problem('개인키가 포함된 출력은 저장하지 않습니다.')
        in_script = in_script or bool(START.search(tail))
        ended = ended or bool(END.search(tail))
        if not in_script and KEY_QUESTION.fullmatch(line):
            if keys_declined:
                raise Problem('개인키 포함 여부를 다시 요청해 백업을 중단했습니다.')
            channel.sendall(b'n\n')
            keys_declined=True
            continue
        if re.search(rb'(?i)(?:passphrase|password|(?:\[|\()y/n(?:\]|\)))\s*[:?]\s*$',line):
            raise Problem('예상하지 못한 확인 질문입니다. CLI 프롬프트를 확인하세요.')
        pager=MORE.search(tail)
        if pager:
            pages+=1
            if pages>8192:
                raise Problem('페이지 제한을 초과했습니다.')
            # Strip only the terminal pager and its erase sequence, preserving byte content.
            sample=ANSI.sub(b'',bytes(data[-4096:]))
            marker=MORE.search(sample.rstrip(b'\r'))
            if not marker:
                raise Problem('페이지 구분 문자를 확인할 수 없습니다.')
            data[max(0,len(data)-4096):]=sample[:marker.start()]
            cut=len(data)
            channel.sendall(b' ')
            erase=True
            continue
        # A long configuration line may end in '#' at an SSH packet boundary.
        if prompt and (ended or line.startswith(b'>>')):
            return extract(bytes(data))
        progress('dump',len(data),0)
    raise Problem('CLI 응답 시간 초과 · 덤프 완료를 확인하지 못했습니다.')


class Alteon:
    def __init__(self,host,user,password,known_hosts,port=22):
        self.host,self.user,self.password=host,user,password
        self.hosts,self.port=known_hosts,port

    def collect(self, progress):
        import paramiko
        with paramiko.SSHClient() as client:
            client.load_host_keys(str(self.hosts))
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.connect(self.host, port=self.port, username=self.user, password=self.password,
                           allow_agent=False,look_for_keys=False,timeout=15,auth_timeout=20,banner_timeout=20)
            client.get_transport().set_keepalive(20)
            with client.invoke_shell(term='vt100',width=512,height=1000) as chan:
                return read_script(chan,progress)


def store_dump(source,dest,progress):
    from ucs import checksum,save_text
    progress('ssh')
    try:
        script=source.collect(progress)
    except Problem:
        raise
    except Exception:
        raise Problem('Alteon SSH 세션을 확인하세요. 계정, 호스트 키, 포트와 CLI 접근 권한이 필요합니다.') from None
    progress('check',len(script),len(script))
    if not script or len(script)>MAX_DUMP or extract(script)!=script:
        raise Problem('Alteon 덤프 검증 실패')
    digest=hashlib.sha256(script).hexdigest()
    fd,tmp=tempfile.mkstemp(dir=dest.parent,suffix='.part')
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(script)
            f.flush()
            os.fsync(f.fileno())
        path=Path(tmp)
        if path.stat().st_size!=len(script) or checksum(path)!=digest:
            raise Problem('CFG 크기 또는 SHA-256이 일치하지 않습니다.')
        if dest.exists() or dest.is_symlink():
            raise Problem('기존 파일은 덮어쓰지 않습니다.')
        os.replace(tmp,dest)
        save_text(dest.with_suffix('.cfg.sha256'),digest+'  '+dest.name+'\n')
        return dict(name=dest.name,sha256=digest,size=len(script))
    finally:
        Path(tmp).unlink(missing_ok=True)

