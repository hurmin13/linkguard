"""BIG-IP TMOS ISO distribution. Never installs software or changes boot settings."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import re
import threading
import time
from pathlib import Path

from vendors import Problem

NAME = re.compile(r"BIGIP-(\d+(?:\.\d+){2,4})-[a-zA-Z0-9][a-zA-Z0-9._-]{0,96}\.iso")
CHUNK = 512 * 1024
LIMIT = 32 * 1024**3
QUEUE = ThreadPoolExecutor(max_workers=2, thread_name_prefix='iso')


def file_info(path):
    if path.is_symlink() or not path.is_file() or not NAME.fullmatch(path.name) or '..' in path.name:
        raise Problem('BIG-IP 기본 ISO 파일 이름과 위치를 확인하세요.')
    size = path.stat().st_size
    if not 0 < size <= LIMIT:
        raise Problem('ISO 파일 크기를 확인하세요. 최대 32 GiB입니다.')
    return size


def digest(stream):
    h = hashlib.sha256()
    for block in iter(lambda: stream.read(4 * 1024**2), b''):
        h.update(block)
    stream.seek(0)
    return h.hexdigest()


def scan(folder):
    catalog = {}
    for p in sorted(Path(folder).glob('BIGIP-*.iso')):
        try:
            size = file_info(p)
            with p.open('rb') as f:
                sha = digest(f)
            entry = dict(name=p.name, size=size, sha256=sha)
            manifest = p.with_name(p.name + '.sha256')
            if manifest.exists():
                if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 4096:
                    raise Problem('검증 파일 형식을 확인하세요.')
                tokens = manifest.read_text(encoding='utf-8-sig').split()
                if not tokens or tokens[0].lower() != sha:
                    raise Problem('승인된 SHA-256과 일치하지 않습니다.')
                entry['manifest'] = True
            catalog[p.name] = (p, entry)
            print('ISO 등록', p.name, sha, flush=True)
        except (Problem, OSError, UnicodeError) as exc:
            print('ISO 제외', p.name, str(exc) if isinstance(exc, Problem) else '파일을 읽을 수 없습니다.', flush=True)
        if len(catalog) == 100:
            break
    return catalog


def volume(api):
    active = [v for v in api.request('/mgmt/tm/sys/software/volume')['items']
              if str(v.get('active')).lower() in ('true', 'yes', '1')]
    if len(active) != 1 or str(active[0].get('product', '')).upper() != 'BIG-IP':
        raise Problem('BIG-IP 활성 볼륨을 확인할 수 없습니다. F5OS 호스트 대신 TMOS 관리 주소를 확인하세요.')
    v = active[0]
    version = str(v['version'])
    if not re.fullmatch(r'\d+(\.\d+){1,5}', version):
        raise Problem('실행 중인 TMOS 버전을 확인할 수 없습니다.')
    return dict(version='TMOS ' + version, volume=str(v['name'])[:50])


def images(api):
    result = api.request('/mgmt/tm/sys/software/image')
    if 'items' not in result and result.get('kind') == 'tm:sys:software:image:imagecollectionstate' and not result.get('nextLink'):
        return []
    if result.get('nextLink') or not isinstance(result.get('items'), list):
        raise Problem('기존 이미지 목록이 불완전합니다.')
    return result['items']


def software_info(api, vendor):
    if vendor == 'F5':
        return volume(api)
    if vendor == 'Alteon':
        v = api.request('/config/agSoftwareVersion')['agSoftwareVersion']
    elif vendor == 'NetScaler':
        v = api.request('/nitro/v1/config/nsversion')['nsversion']
        v = (v[0] if isinstance(v, list) else v)['version']
    elif vendor == 'A10':
        data = api.request('/axapi/v3/version/oper')['version']['oper']
        v = data.get('sw-version') or data.get('software-version') or data.get('version')
    else:
        return None
    if isinstance(v, str) and re.search(r'\d+\.', v):
        return dict(version=v.strip()[:120])


def inspect(api, entry):
    api.deadline = time.monotonic() + 45
    info = volume(api)
    existing = images(api)
    if any(str(row['name']).lower() == entry['name'].lower() for row in existing):
        raise Problem('동일한 파일명이 장비에 존재합니다. 덮어쓰지 않았습니다.')
    return {**info, 'count': len(existing)}


def transfer(api, path, entry, progress):
    """Only POSTs octets to the fixed BIG-IP image worker. No redirects or shell commands."""
    name, size = entry['name'], entry['size']
    if file_info(path) != size or name != path.name:
        raise Problem('이미지 크기 또는 이름이 바뀌었습니다. 연결 프로그램을 다시 시작하세요.')
    with path.open('rb') as f:
        progress('hash', 0)
        if digest(f) != entry['sha256']:
            raise Problem('등록 이후 SHA-256이 바뀌어 전송을 중단했습니다.')
        progress('check', 0)
        info = inspect(api, entry)
        conn = http.client.HTTPSConnection(api.host, api.port, context=api.ctx, timeout=75)
        sent = 0
        actual = hashlib.sha256()
        try:
            while sent < size:
                block = f.read(min(CHUNK, size - sent))
                if not block:
                    raise Problem('전송 도중 원본 파일이 변경됐습니다. 장비 파일을 확인하세요.')
                end = sent + len(block)
                actual.update(block)
                if end == size and (f.read(1) or actual.hexdigest() != entry['sha256']):
                    raise Problem('전송 중 무결성 확인 실패. 장비의 불완전한 파일을 확인하세요.')
                headers = {**api.headers, 'Content-Type': 'application/octet-stream',
                           'Content-Range': f'{sent}-{end-1}/{size}'}
                progress('upload', sent)
                conn.request('POST', '/mgmt/cm/autodeploy/software-image-uploads/' + name,
                             body=block, headers=headers)
                response = conn.getresponse()
                raw = response.read(1024**2 + 1)
                if not 200 <= response.status < 300 or len(raw) > 1024**2:
                    raise Problem(f'이미지 전송 응답 오류 HTTP {response.status}. 여유 공간과 장비 권한을 확인하세요.')
                if raw:
                    ack = json.loads(raw)
                    if not isinstance(ack, dict) or ack.get('errorStack') or int(ack.get('code', 200)) >= 400:
                        raise Problem('장비가 전송 블록을 거부했습니다. 대상 이미지를 확인하세요.')
                sent = end
        finally:
            conn.close()
    progress('verify', size)
    api.deadline = time.monotonic() + 180
    for attempt in range(30):
        found = [v for v in images(api) if v['name'] == name]
        if len(found) == 1:
            item = found[0]
            if str(item.get('verified')).lower() in ('yes','true','1'):
                if (str(item.get('product','')).upper() != 'BIG-IP'
                    or item.get('version') != NAME.fullmatch(name).group(1)):
                    raise Problem('이미지의 제품 또는 버전 정보가 일치하지 않습니다.')
                return dict(name=name, size=sent, sha256=actual.hexdigest(), verified=True,
                            targetVersion=item['version'], **info)
        if attempt < 29:
            time.sleep(4)
    raise Problem('전송 후 장비의 이미지 검증 완료를 확인하지 못했습니다. 다시 보내기 전에 장비를 확인하세요.')


class Distributor:
    """One job per device; the two-worker queue is shared across devices on this PC."""
    def __init__(self, api, catalog, seal):
        self.api = api
        self.catalog = catalog
        self.seal = seal
        self.lock = threading.Lock()
        self.running = None
        self.jobs = {}

    def submit(self, job):
        import copy
        api = copy.copy(self.api)
        if job['kind'] == 'catalog':
            return {'images': [item for _, item in self.catalog.values()]}
        name, jid = job['image']['name'], job['jobId']
        if name not in self.catalog:
            raise Problem('관리 PC 이미지 폴더를 확인하고 연결 프로그램을 다시 시작하세요.')
        path, entry = self.catalog[name]
        if any(job['image'].get(k) != entry[k] for k in ('name','size','sha256')):
            raise Problem('선택한 이미지와 저장소 정보가 다릅니다.')
        if job['kind'] == 'inspect':
            return inspect(api, entry)
        if job['kind'] != 'stage':
            raise Problem('지원하지 않는 작업입니다.')
        with self.lock:
            if self.running or jid in self.jobs:
                raise Problem('동일 장비에서 이미 전송을 진행 중입니다.')
            self.running = jid
            self.jobs[jid] = dict(phase='queue', sent=0, size=entry['size'])
            if len(self.jobs)>100:
                del self.jobs[next(iter(self.jobs))]
        def update(phase, sent):
            if time.time() >= job['until'] - 120:
                raise Problem('작업 제한 시간이 지났습니다. 장비의 이미지를 확인하세요.')
            with self.lock:
                self.jobs[jid].update(phase=phase, sent=sent)
        def worker():
            try:
                result = dict(ok=True, **transfer(api, path, entry, update))
            except Problem as err:
                result = dict(ok=False,error=str(err)[:260])
            except Exception:
                result = dict(ok=False,error='HTTPS 전송 또는 장비 응답 확인 실패. 재전송 전에 장비 이미지 목록을 확인하세요.')
            with self.lock:
                self.jobs[jid].update(phase='done', **self.seal(dict(jobId=jid, **result)))
                self.running = None
            print('ISO', name, 'OK' if result['ok'] else 'CHECK', flush=True)
        QUEUE.submit(worker)
        return {'queued': True}

    def status(self, jid):
        with self.lock:
            return dict(self.jobs[jid])

