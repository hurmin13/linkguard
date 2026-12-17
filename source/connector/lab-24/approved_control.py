"""One signed, per-device, locally confirmed operational action. No config commit."""
import hmac
import json
import secrets
import time

import alteon_ro as a
import control_policy as policy
from dashboard import web_snapshot

KIND = 'alteon-change-v1'
PROTOCOL = 'approved-v1'


def snapshot(lab, rec, armed):
    result = web_snapshot(lab, rec)
    data, snap = rec['data'], result['snapshot']
    rows = data.get(a.REAL_OPER, [])
    states = {str(r['Index']): policy.ADMIN.get(str(r.get('Status')), '미확인') for r in rows}
    if len(states) != len(rows):
        raise policy.Refused(policy.MAPPING)
    groups = {(str(r['RealServGroupIndex']), str(r['ServIndex'])): r for r in data[a.OPER]}
    services = {s['id']: s for s in snap['services']}
    for m in snap['members']:
        group = services[m['serviceId']]['group']
        row = groups[group, m['name']]
        m['operReal'] = states.get(m['name'], '미확인')
        m['enabled'] = {'1': 1, '2': 0}.get(str(row.get('Status')), -1)
        m['groupRuntime'] = policy.RUNTIME.get(str(row.get('RuntimeStatus')), '미확인')
        m['blocked'] = ''
    if armed:
        snap['alteon']['control'] = PROTOCOL
        snap['note'] = snap['note'].replace('Alteon 읽기 전용', 'Alteon PC 1회 승인 필요', 1)
    result['writable'] = armed
    return result


def accepted(response):
    # Fail closed on redirects, explicit errors, unknown responses or an oversized body.
    if response.status == 204:
        return True
    if response.status != 200:
        return False
    raw = response.read(65537)
    if not raw or len(raw) > 65536:
        return False
    obj = json.loads(raw)
    positive = False
    for layer in (obj, obj.get('response', {})):
        if not isinstance(layer, dict):
            return False
        if layer.get('error') or layer.get('errors') or layer.get('errorcode', 0) not in (0, '0'):
            return False
        if 'status' in layer:
            if str(layer['status']).strip().lower() not in ('ok', 'success'):
                return False
            positive = True
    return positive


class ApprovalRelay:
    approved_control = True

    def __init__(self, slot, config):
        if not a.allowed(config) or not slot.manager.approvals or not slot.reader.control:
            raise ValueError()
        self.slot = slot
        self.config = dict(config)
        self.nonces = {}
        self.baseline = None

    def valid(self):
        s = self.slot
        return (self.approved_control and s.bridge is self and s.valid() and
                s.reader.control and s.reader.client.c == self.config and s.reader.client.pin and
                a.allowed(self.config) and s.host == self.config['host'] and not s.due)

    def challenge(self):
        with self.slot.lock:
            now = time.monotonic()
            self.nonces = {n:t for n,t in self.nonces.items() if t > now}
            if not self.valid() or len(self.nonces) >= 8:
                raise ValueError()
            n = secrets.token_hex(24)
            self.nonces[n] = now + 60
            return dict(nonce=n, writable=self.baseline is not None, control=PROTOCOL)

    def execute(self, body):
        s, c = self.slot, self.config
        sign = s.lab.relay.sign
        payload = body['payload']
        if not hmac.compare_digest(sign(c['secret'], 'request', payload), body['signature']):
            raise ValueError()
        job = json.loads(payload)
        with s.lock:
            if (not self.valid() or body['deviceId'] != c['deviceId'] or
                    any(job[k] != c[k] for k in ('deviceId','vendor','host','port')) or
                    not isinstance(job['jobId'], str) or not job['jobId'] or
                    job['kind'] not in ('sync', KIND) or type(job['exp']) is not int or
                    not 0 < job['exp'] - time.time() <= 120 or
                    self.nonces.pop(job['nonce'], 0) <= time.monotonic()):
                raise ValueError()
            self.sent = False
            change = job['kind'] == KIND
            try:
                if change:
                    self.nonces.clear()
                    result = self.change(job)
                else:
                    self.baseline = None
                    rec = s.fetch('WEB')
                    result = snapshot(s.lab, rec, True)
                    if not self.valid():
                        raise policy.Refused('PC 재연결이 필요합니다.')
                    self.baseline = (rec, result['snapshot'])
                result.update(ok=True)
            except Exception as exc:
                message = str(exc) if isinstance(exc, policy.Refused) else 'PC 수집 또는 검증 실패 · PC 진단 확인'
                if self.sent:
                    message = '전송 후 결과 미확인 · 자동 재시도 금지 · 재조회 필요'
                result = dict(ok=False, writable=False, sent=self.sent, error=message)
            finally:
                if change:
                    self.approved_control = False
                    self.baseline = None
                    s.forget()
                    s.session = 'closed'
            result['jobId'] = job['jobId']
            proof = json.dumps(result, ensure_ascii=False, separators=(',',':'))
            return dict(payload=proof, signature=sign(c['secret'], 'result', proof))

    def change(self, job):
        s = self.slot
        if not self.baseline or type(job.get('revision')) is not int:
            raise policy.Refused('제어 모드에서 먼저 웹 수집을 완료하세요.')
        original = policy.plan(*self.baseline, job)
        deadline = min(s.until, time.monotonic() + job['exp'] - time.time())

        def guard():
            if not self.valid() or time.monotonic() >= deadline or time.time() >= job['exp']:
                raise policy.Refused('장비 세션 또는 요청이 만료되었습니다.')
            if s.manager.closing.is_set():
                raise policy.Refused('연결 종료 중입니다.')

        def refresh():
            guard()
            rec = s.fetch('WEB', held=True)
            result = snapshot(s.lab, rec, False)
            guard()
            if policy.plan(rec, result['snapshot'], job)['fingerprint'] != original['fingerprint']:
                raise policy.Refused('상태 또는 영향 범위가 바뀌었습니다. 재조회 후 다시 검토하세요.')
            return result['snapshot']

        with a.exclusive(s.host):
            before = refresh()
            endpoints = [f"{v['vip']}:{v['port']} (그룹 {v['group']})"
                         for v in before['services'] if v['id'] in original['affected']]
            prompt = '\n'.join([original['description'], '요청자 ' + job['actor'],
                                '사유 ' + job['reason'], *endpoints[:8],
                                '외 ' + str(len(endpoints)-8) + '개' if len(endpoints)>8 else '',
                                '운영 상태를 1회 변경합니다. 기존 연결에 영향을 줄 수 있습니다.',
                                '이 장비에 이 변경을 승인하시겠습니까?'])
            if not s.lab.confirm(prompt, min(45, int(deadline - time.monotonic()) - 10), False):
                raise policy.Refused('PC 승인 취소 또는 시간 만료 · 전송 없음')
            before = refresh()
            reader = s.reader
            conn = reader.client.conn()  # new HTTPS connection, checks the stored fingerprint
            try:
                guard()
                body = json.dumps(original['body'], separators=(',',':')).encode('ascii')
                self.sent = True
                conn.request('PUT', original['path'], body=body, headers={
                    'Authorization':reader.auth, 'Content-Type':'application/json', 'Accept':'application/json'})
                if not accepted(conn.getresponse()):
                    raise policy.Refused('장비 응답 미확인')
            finally:
                conn.close()
            rec = s.fetch('WEB', held=True)
            result = snapshot(s.lab, rec, False)
            after = result['snapshot']
            if not policy.verify(before, after, job, rec):
                raise policy.Refused('변경 결과가 예상과 다릅니다.')
            return result
