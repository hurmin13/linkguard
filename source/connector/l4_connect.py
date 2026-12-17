"""L4 Unify loopback relay, Python 3.10+ standard library. No credential persistence. SSH capture and backup modes require Paramiko."""
import argparse
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from metrics import write_metrics
from software import Distributor, scan
from vendors import ADAPTERS, HTTPS, Problem

PORT = 18741
ORIGIN = 'https://l4-console.example.invalid'


def sign(secret, domain, message):
    return hmac.new(secret.encode('ascii'), (domain + '\n' + message).encode(), hashlib.sha256).hexdigest()


class Relay:
    def __init__(self, config, client, writable=False, metrics_dir=None, catalog=None, vault=None, capture=None):
        self.capture = capture if (capture and config["vendor"] in ("F5","Alteon") and config["vendor"]==capture.vendor and client is None and not writable and not vault and catalog is None) else None
        self.vault = vault if (config['vendor'] in ('F5','Alteon') and not writable
                               and catalog is None and vault and vault.vendor==config['vendor']) else None
        self.backup_kind = ('ucs' if config['vendor']=='F5' else 'alteon-dump') if self.vault else None
        self.metrics_dir = metrics_dir
        self.config = config
        self.adapter = ADAPTERS[config['vendor']](client) if client else None
        self.writable = writable
        self.lock = threading.Lock()
        self.nonces = {}
        self.os = Distributor(client, catalog, self.seal) if catalog is not None and config['vendor']=='F5' else None

    def seal(self, result):
        data = json.dumps(result, ensure_ascii=False, separators=(',',':'))
        return {'payload':data, 'signature':sign(self.config['secret'],'result',data)}


    def challenge(self):
        with self.lock:
            now = time.time()
            self.nonces = {k: v for k, v in self.nonces.items() if v > now}
            if len(self.nonces) >= 32:
                raise ValueError()
            nonce = secrets.token_hex(24)
            self.nonces[nonce] = now + 60
            return {'nonce': nonce, 'writable': self.writable, 'iso': self.os is not None, 'ucs':self.backup_kind=='ucs', 'backupKind':self.backup_kind, 'captureReady':self.capture is not None,
                    'captureVendor':self.capture.vendor if self.capture else None, 'captureSeconds': self.capture.durations if self.capture else []}

    def execute(self, wrapper):
        payload = wrapper['payload']
        secret = self.config['secret']
        if not hmac.compare_digest(wrapper['signature'], sign(secret, 'request', payload)):
            raise ValueError()
        job = json.loads(payload)
        with self.lock:
            if (self.nonces.pop(job['nonce'], 0) < time.time() or job['exp'] < time.time()
                or job['exp'] > time.time() + 150 or job['deviceId'] != self.config['deviceId']
                or job['vendor'] != self.config['vendor'] or job['host'] != self.config['host']
                or job['port'] != self.config['port'] or job['kind'] not in ('sync', 'change', 'catalog', 'inspect', 'stage', 'ucs', 'alteon-dump', 'capture')):
                raise ValueError()
            if job['kind']=='capture':
                if not self.capture:
                    raise ValueError()
                try:
                    return self.capture.command(job)
                except Problem as err:
                    return {'error':str(err)}
            if job['kind'] in ('ucs','alteon-dump'):
                if not self.vault or self.backup_kind!=job['kind']:
                    raise ValueError()
                report = dict(kind=job['kind'],deviceId=job['deviceId'],jobId=job['jobId'],actorId=job['actorId'],exp=job['exp'],op=job['op'])
                try:
                    report.update(ok=True,state=self.vault.command(job))
                except Problem as err:
                    report.update(ok=False,error=str(err)[:200])
                except Exception:
                    report.update(ok=False,error='백업 작업 요청 실패. 관리 PC의 저장소와 권한을 확인하세요.')
                return self.seal(report)
            try:
                if job['kind'] in ('catalog','inspect','stage'):
                    if not self.os:
                        raise Problem('이 장비의 ISO 전송 모드를 허용하지 않았습니다.')
                    return self.os.submit(job)
                if not self.adapter:
                    raise Problem('SSH 백업 모드입니다. 일반 조회에는 Start.cmd를 사용하세요.')
                result = self.adapter.execute(job, self.writable)
                result['ok'] = True
            except Problem as ex:
                result = {'ok': False, 'error': str(ex)[:260]}
            except ssl.SSLCertVerificationError:
                result = {'ok': False, 'error': '장비 TLS 인증서 검증 실패. 관리 주소와 SAN, 신뢰 CA 파일을 확인하세요.'}
            except (TimeoutError, OSError):
                result = {'ok': False, 'error': '장비 관리망 연결 실패. HTTPS 포트, 경로, 인증서와 방화벽을 확인하세요.'}
            except Exception:
                result = {'ok': False, 'error': '벤더 응답을 해석할 수 없습니다. 장비 API 버전과 지원 대상 객체를 확인하세요.'}
            result['jobId'] = job['jobId']
            data = json.dumps(result, ensure_ascii=False, separators=(',', ':'))
            if len(data.encode()) > 1550000:
                data = json.dumps({'jobId': job['jobId'], 'ok': False, 'error': '수집 결과가 최대 용량 1.55 MB를 초과했습니다.'})
            if self.metrics_dir and job['kind'] == 'sync':
                try:
                    write_metrics(self.metrics_dir, self.config, result)
                except (OSError, ValueError, KeyError, TypeError):
                    print('지표 파일 기록 실패. 저장 경로와 권한을 확인하세요.', flush=True)
            print(time.strftime('%H:%M:%S'), self.config['name'], job['kind'], 'OK' if result['ok'] else 'CHECK', flush=True)
            return {'payload': data, 'signature': sign(secret, 'result', data)}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def allowed(self):
        return (self.headers.get('Host') == '127.0.0.1:' + str(self.server.server_port)
                and self.headers.get('Origin') == ORIGIN
                and self.path in ('/challenge', '/execute', '/os-status'))

    def reply(self, status, body):
        binary = isinstance(body,bytes)
        raw = body if binary else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(status)
        if self.allowed():
            self.send_header('Access-Control-Allow-Origin', ORIGIN)
            self.send_header('Access-Control-Allow-Methods', 'POST, OPTIONS')
            self.send_header('Access-Control-Allow-Headers', 'Content-Type')
            self.send_header('Access-Control-Allow-Private-Network', 'true')
            self.send_header('Vary', 'Origin')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Type', 'application/octet-stream' if binary else 'application/json; charset=utf-8')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self):
        self.reply(200 if self.allowed() else 403, {})

    def do_POST(self):
        if not self.allowed() or self.headers.get_content_type() != 'application/json':
            return self.reply(403, {})
        self.connection.settimeout(8)
        try:
            size = int(self.headers['Content-Length'])
            if not 0 < size < 16000:
                raise ValueError()
            body = json.loads(self.rfile.read(size))
            relay = self.server.relays.get(body['deviceId'])
            if not relay:
                return self.reply(404, {'error': '이 PC에 해당 장비의 연결 파일이 없습니다.'})
            if self.path == '/os-status':
                if not relay.os:
                    return self.reply(403, {'error':'OS 전송 모드가 아닙니다.'})
                result = relay.os.status(body['jobId'])
            else:
                result = relay.challenge() if self.path == '/challenge' else relay.execute(body)
        except (ValueError, TypeError, KeyError, AttributeError, OSError):
            return self.reply(403, {'error': '서명이나 유효 시간이 맞지 않습니다. 연결 파일과 PC 시각을 확인하세요.'})
        self.reply(200, result)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('files', nargs='*', type=Path)
    parser.add_argument('--allow-write', action='store_true')
    parser.add_argument('--check', action='store_true', help='Read-only TLS & mapping checks without a portal upload')
    parser.add_argument('--metrics-dir', type=Path, help='Existing local textfile collector directory (optional)')
    parser.add_argument('--image-dir', type=Path, help='Local directory with approved BIG-IP ISO files')
    modes=parser.add_mutually_exclusive_group()
    modes.add_argument('--capture',action='store_true',help='F5 TMOS and Alteon packet diagnostics on local port 18742')
    modes.add_argument('--backup-dir',type=Path,help='Local backup destination for F5 UCS and Alteon CFG')
    modes.add_argument('--ucs-dir',type=Path,help='F5-only backup destination (legacy)')
    args = parser.parse_args()
    root=args.backup_dir or args.ucs_dir
    if args.capture:
        if args.allow_write or args.image_dir or args.metrics_dir or args.check:
            raise SystemExit('패킷 캡처는 독립 모드로 실행하세요.')
        try:
            import paramiko
            from capture import Capture,BigIPCapture
        except ImportError:
            raise SystemExit('py -3 -m pip install -r requirements-capture.txt 실행 후 다시 시도하세요.')
        print('F5 BIG-IP 또는 Alteon ADC · 승인된 장비에서만 사용하세요. 패킷은 15분간 메모리에 남습니다.')
    if root:
        if args.allow_write or args.image_dir or args.check:
            raise SystemExit('구성 백업 모드는 다른 작업 모드와 분리하세요.')
        try:
            import paramiko
            from ucs import BigIP, Vault, scheduler, validate_passphrase
        except ImportError:
            raise SystemExit('구성 백업 모드에는 Paramiko가 필요합니다. py -3 -m pip install -r requirements-backup.txt')
        if not root.is_dir():
            raise SystemExit('보호된 백업 대상 폴더를 먼저 준비하세요.')
        print('구성 자동 백업 · 대상',root.resolve())
        print('이 PC에서 승인한 예약이 재개됩니다. F5는 검증 후 이번 작업의 임시 UCS만 정리합니다. Alteon은 보호된 폴더에 평문 CFG를 저장합니다.')
    catalog = None
    if args.image_dir:
        if args.check or args.allow_write:
            raise SystemExit('OS 전송 모드와 다른 제어 모드는 분리해 실행하세요.')
        if not args.image_dir.is_dir():
            raise SystemExit('ISO 폴더가 없습니다. images 폴더 또는 --image-dir 경로를 확인하세요.')
        print('BIG-IP ISO 파일의 SHA-256을 계산합니다. 파일 크기에 따라 시간이 걸립니다.')
        catalog = scan(args.image_dir)
        print('이미지',len(catalog),'개 / 자동 설치와 재부팅은 지원하지 않습니다.')
        if not catalog:
            raise SystemExit('승인한 BIGIP-버전-빌드.iso를 이미지 폴더에 넣은 뒤 다시 실행하세요.')
    if args.metrics_dir and not args.metrics_dir.is_dir():
        raise SystemExit('지표 저장 폴더를 먼저 생성하세요.')
    files = args.files or sorted(Path(__file__).parent.glob('l4-*.json'))
    if not files:
        raise SystemExit('연결 파일(l4-*.json)을 이 폴더에 넣어 주세요. 웹 콘솔의 장비 연결 메뉴에서 발급할 수 있습니다.')
    relays = {}
    for path in files:
        cfg = json.loads(path.read_text(encoding='utf-8-sig'))
        if (cfg['origin'] != ORIGIN or cfg['vendor'] not in ADAPTERS or not 1 <= int(cfg['port']) <= 65535
                or not cfg['host'] or urlsplit('https://' + cfg['host']).hostname != cfg['host'].lower()
                or any(ch in cfg['host'] for ch in '/@?#:') or len(bytes.fromhex(cfg['secret'])) != 32 or cfg['deviceId'] in relays):
            raise SystemExit('연결 파일 형식이 올바르지 않거나 장비가 중복됩니다. 최신 파일만 남겨 주세요.')
        if args.capture:
            if cfg['vendor'] not in ('F5','Alteon') or 'f5os' in str(cfg.get('model','')).lower():
                continue
            hosts=path.parent/'known_hosts'
            if not hosts.is_file():hosts=Path.home()/'.ssh'/'known_hosts'
            ssh_port=cfg.get('sshPort',22)
            if not hosts.is_file() or not str(ssh_port).isdigit() or not 1<=int(ssh_port)<=65535:
                print('검증한 known_hosts와 SSH 포트가 필요합니다.')
                continue
            alt=cfg['vendor']=='Alteon'
            print('Alteon' if alt else 'BIG-IP',cfg['name'],cfg['host'],'SSH',ssh_port)
            if alt:
                print('AlteonOS 33.0.15.0 기준 · 데이터 포트용입니다. 다른 버전은 장비에서 CLI 지원 여부를 확인하세요.')
                print('수집 중 이 프로그램을 종료하면 장비에서 자동 중지가 되지 않을 수 있습니다.')
            if input('해당 장비에서 패킷 수집 허용 시 CAPTURE 입력 > ').strip()!='CAPTURE':
                continue
            user=input('SSH 계정 > ').strip()
            if not user:continue
            pwd=getpass.getpass('SSH 비밀번호 > ')
            if not pwd:continue
            if alt:
                from alteon_capture import AlteonCapture,AlteonSource,configure_drop
                try:
                    drop=configure_drop(hosts,cfg['host'],pwd)
                except Problem as e:
                    print(str(e))
                    continue
                recorder=AlteonCapture(AlteonSource(cfg['host'],user,pwd,hosts,int(ssh_port),drop))
            else:
                recorder=Capture(BigIPCapture(cfg['host'],user,pwd,hosts,int(ssh_port)))
            relays[cfg['deviceId']]=Relay(cfg,None,capture=recorder)
            del pwd
            continue
        if root and cfg['vendor'] not in (('F5',) if args.ucs_dir else ('F5','Alteon')):
            continue
        is_alt=bool(root and cfg['vendor']=='Alteon')
        print('\n장비', cfg['name'], '|', cfg['vendor'], '|', cfg['host'], 'SSH' if is_alt else 'HTTPS', cfg.get('sshPort',22) if is_alt else cfg['port'])
        if cfg.get('caFile'):
            cfg['caFile'] = str(path.parent / cfg['caFile'])
        elif (path.parent / 'ca.pem').is_file():
            cfg['caFile'] = str(path.parent / 'ca.pem')
        user = input(('Alteon SSH' if is_alt else '장비 API')+' 계정 (Enter로 이 장비 건너뛰기) > ').strip()
        if not user:
            continue
        pwd = getpass.getpass('장비 비밀번호 (화면에 표시되지 않음) > ')
        if not pwd:
            raise SystemExit('빈 암호는 사용할 수 없습니다.')
        try:
            client = None if is_alt else HTTPS(cfg, user, pwd)
        except (ssl.SSLError, OSError):
            print('CA 파일을 읽을 수 없습니다. PEM 형식과 파일 위치를 확인하세요.')
            continue
        if root:
            code='DUMP' if is_alt else 'UCS'
            operation='Alteon /c/dump 평문 CFG 저장' if is_alt else 'BIG-IP TMOS의 UCS 백업'
            if input(operation+' 허용 시 '+code+' 입력 > ').strip()!=code:
                continue
            hosts=path.parent/'known_hosts'
            if not hosts.is_file():
                hosts=Path.home()/'.ssh'/'known_hosts'
            if not hosts.is_file():
                print('먼저 신뢰할 수 있는 SSH 호스트 키를 known_hosts 파일에 등록하세요.')
                continue
            try:
                ssh_port=int(cfg.get('sshPort',22))
                if not 1<=ssh_port<=65535:
                    raise ValueError()
                if is_alt:
                    from alteon_dump import Alteon
                    source=Alteon(cfg['host'],user,pwd,hosts,ssh_port)
                else:
                    account=input('SFTP 계정 (Enter로 HTTPS 로그인과 동일한 계정 사용) > ').strip()
                    spwd=getpass.getpass('SFTP 비밀번호 > ') if account else pwd
                    phrase=getpass.getpass('별도로 안전하게 보관 중인 UCS 복구 암호 (영문, 숫자, ._- 12~64자) > ')
                    validate_passphrase(phrase)
                    if phrase!=getpass.getpass('UCS 복구 암호 확인 > '):
                        raise Problem('복구 암호가 일치하지 않습니다.')
                    source=BigIP(client,account or user,spwd,phrase,hosts,ssh_port)
                vault=Vault(root,cfg,source)
                relays[cfg['deviceId']]=Relay(cfg,client,vault=vault)
                print('로컬 폴더',vault.folder,'다음 백업',vault.data['nextAt'] or '예약 꺼짐')
                if not is_alt:
                    del spwd, phrase
                del pwd
            except Problem as exc:
                print(str(exc))
            except Exception:
                print('백업 장비 준비 실패. SSH 포트, 로컬 기록과 쓰기 권한을 확인하세요.')
            continue
        if args.check:
            try:
                check = ADAPTERS[cfg['vendor']](client).execute({'kind':'sync'},False)['snapshot']
                print('HTTPS 조회 성공 / 서비스', len(check['services']), '/ 멤버', len(check['members']), '/ HA', check['haRole'])
                if check['note']:
                    print(check['note'])
            except Problem as exc:
                print('확인 필요 /', str(exc))
            except ssl.SSLCertVerificationError:
                print('인증서 검증 실패 / 관리 주소 SAN과 신뢰한 ca.pem 파일을 확인하세요.')
            except Exception as exc:
                print('확인 필요 /', type(exc).__name__, '관리망 연결 또는 응답 형식을 확인하세요.')
            continue
        write = args.allow_write and input('이 장비의 멤버 제어를 허용하려면 WRITE 입력 > ').strip() == 'WRITE'
        allowed = catalog is not None and cfg['vendor']=='F5' and input('이 BIG-IP 장비의 ISO 업로드를 허용하려면 UPLOAD 입력 > ').strip() == 'UPLOAD'
        relays[cfg['deviceId']] = Relay(cfg, client, write, args.metrics_dir, catalog if allowed else None)
        del pwd
    if args.check:
        return
    if not relays:
        raise SystemExit('선택한 장비가 없습니다.')
    with ThreadingHTTPServer(('127.0.0.1', 18742 if args.capture else PORT), Handler) as server:
        server.relays = relays
        stop=threading.Event()
        if args.capture:
            print('패킷 캡처 준비 완료 · 127.0.0.1:18742 · 브라우저에서 패킷 캡처 메뉴를 여세요.')
        elif root:
            threading.Thread(target=scheduler,args=([r.vault for r in relays.values()],stop),daemon=True).start()
            print('백업 준비 완료. 브라우저에서 구성 자동 백업 → 상태 불러오기를 선택하세요.')
        else:
            print('연결 준비 완료. 브라우저에서 장비 연결 → 지금 수집을 선택하세요.')
        print('PC 로컬 전용 / 종료 Ctrl+C / 장비 계정과 비밀번호는 메모리에만 유지됩니다.')
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            stop.set()
            if args.capture:
                from capture import ACTIVE
                jobs=[r.capture for r in relays.values() if r.capture and r.capture.vendor=='Alteon' and r.capture.info['phase'] in ACTIVE]
                for j in jobs:j.stop.set()
                if jobs:
                    print('Alteon 작업 종료 대기 중 · 종료 후 장비의 /maint/pktcap/data/cur를 확인하세요.')
                    deadline=time.monotonic()+40
                    while any(j.info['phase'] in ACTIVE for j in jobs) and time.monotonic()<deadline:time.sleep(.25)
            print('연결 종료 · 접수된 작업이 있으면 완료까지 기다립니다.')


if __name__ == '__main__':
    main()

