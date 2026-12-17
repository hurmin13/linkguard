"""Pure BIG-IP Pool member checks. This module never connects to a device."""
from hashlib import sha256
from ipaddress import ip_address
import json
import re
from urllib.parse import quote


class Refused(ValueError):
    """Safe, fixed explanation for an incomplete or unsafe preflight."""


_BAD = '서명된 요청 또는 BIG-IP 응답의 필수 항목을 확인하세요.'
_MAP = 'Pool, 서비스 또는 멤버의 식별 정보가 일치하지 않습니다.'
_PARTIAL = '누락되거나 중복된 항목이 있어 전체 영향 범위를 확인할 수 없습니다.'
_IMPACT = '공유 Pool의 전체 서비스 또는 멤버 구성이 승인 대상과 다릅니다.'
_STATE = '세션 또는 상태가 불명확하거나 변경되었습니다.'
_BLOCK = '정책 적용, 동적 멤버, Forced Offline 또는 잠금 상태를 확인하세요.'
_SAFE = '각 서비스에 다른 IP의 정상 활성 멤버가 있어야 DIS할 수 있습니다.'
_ADMIN = {'user-enabled': 1, 'monitor-enabled': 1, 'user-disabled': 0}
_TARGET = ('user-disabled', 'user-enabled')
_INVALID = (KeyError, TypeError, ValueError, AttributeError, OverflowError)


def matches_target_session(value, enabled):
    """Compare the changed member only. The wire and saved values stay intact."""
    return (type(enabled) is int and enabled in (0, 1) and type(value) is str and
            _ADMIN.get(value) == enabled)


def _check(condition, message=_BAD):
    if not condition:
        raise Refused(message)


def _key(*parts):
    # Exactly the v2.8 vendors.key service and member identity encoding.
    return sha256(json.dumps(parts, separators=(',', ':')).encode()).hexdigest()[:32]


def _object_id(value):
    _check(type(value) is str and re.fullmatch('[a-f0-9]{32}', value), _MAP)
    return value


def _text(value, limit=255):
    _check(type(value) is str and value.strip() and value.isprintable() and len(value) <= limit)
    return value


def _port(value):
    _check(type(value) is int and 1 <= value <= 65535, _MAP)
    return value


def _address(value):
    _check(type(value) is str and '%' not in value, _MAP)
    ip = ip_address(value)
    _check(not ip.is_multicast and not ip.is_unspecified and not getattr(ip, 'ipv4_mapped', None), _MAP)
    return ip


def _path(value):
    # Match vendors.f5path for canonical partitioned paths only. Reject input
    # containing an escape sequence, separator alias or traversal component.
    _check(type(value) is str and value.startswith('/') and len(value) <= 1024, _MAP)
    pieces = value[1:].split('/')
    _check(len(pieces) >= 2 and all(
        re.fullmatch(r'[A-Za-z0-9_.: -]+', part) and part == part.strip()
        and part not in ('.', '..') for part in pieces), _MAP)
    return '~' + '~'.join(quote(part, safe=':-._~') for part in pieces)


def _endpoint(pool, member):
    path = '/mgmt/tm/ltm/pool/' + _path(pool) + '/members/' + _path(member)
    _check(len(path) <= 3000, _MAP)
    return path


def _node(full, address, port):
    leaf = full.rsplit('/', 1)[-1]
    node, sep, raw = leaf.rpartition('.' if leaf.count(':') > 1 else ':')
    _check(node and node == node.strip() and node not in ('.', '..') and sep
           and raw == str(_port(port)), _MAP)
    # Address-based nodes must point to their own address. Named nodes use
    # the separately observed address supplied by BIG-IP.
    if ':' in node or re.fullmatch(r'[0-9]+(?:\.[0-9]+){3}', node):
        _check(_address(node) == address, _MAP)
    return node


def _request(j):
    _check(j['kind'] == 'f5-member-v1' and j['vendor'] == 'F5' and _port(j['port']) == 443)
    _check(re.fullmatch(r'[A-Za-z0-9_-]{1,128}', j['deviceId']))
    _address(j['host'])  # The caller also enforces the registration and tenant allowlist.
    _check(type(j['revision']) is int and j['revision'] >= 0)
    _text(j['actor'], 300)
    _check(len(_text(j['reason'], 300).strip()) >= 2)
    for field in ('expected', 'enabled'):
        _check(type(j[field]) is int and j[field] in (0, 1), _STATE)
    _check(j['expected'] != j['enabled'], _STATE)
    _object_id(j['service'])
    _object_id(j['member'])
    _check(type(j['affected']) is list and j['service'] in j['affected'], _IMPACT)
    path = _endpoint(j['pool'], j['fullPath'])
    _node(j['fullPath'], _address(j['ip']), j['realPort'])
    return path


def _index(rows):
    _check(type(rows) is list, _PARTIAL)
    result = {}
    for row in rows:
        identity = _object_id(row['id'])
        _check(identity not in result, _PARTIAL)
        result[identity] = row
    return result


def _identity(snapshot, job):
    info = snapshot['f5']
    _check(info['kind'] == 'bigip-tenant' and type(info['incomplete']) is int
           and info['incomplete'] == 0, _PARTIAL)
    for data in (snapshot, info):
        for field in ('deviceId', 'vendor', 'host', 'port'):
            if field in data:
                _check(data[field] == job[field], _MAP)
    role = snapshot['haRole']
    _check(role in ('Active', 'Standalone'), 'Active 또는 Standalone BIG-IP에서만 제어할 수 있습니다.')
    return _text(info['hostname']), _text(snapshot['software']['version']), role


def _state(m, target, after, job, was_unknown):
    session, state = m['f5Session'], m['f5State']
    _check(m['blocked'] == '' and m['f5Ephemeral'] is False and state != 'user-down', _BLOCK)
    _check(type(m['enabled']) is int and session in _ADMIN and _ADMIN[session] == m['enabled'], _STATE)
    _check(state == m['health'] and (
        state in ('up', 'down') or
        (state == 'unknown' and (session == 'user-disabled' or (after and target and was_unknown)))
    ), _STATE)
    if target:
        if after:
            _check(matches_target_session(session, job['enabled']), _STATE)
        else:
            _check(m['enabled'] == job['expected'], _STATE)


def _inspect(snapshot, job, after=False, was_unknown=False):
    """Rebuild every selected Pool view, independent of the UI's filtering."""
    identity = _identity(snapshot, job)
    services = _index(snapshot['services'])
    members = _index(snapshot['members'])
    affected = sorted(sid for sid, s in services.items() if s['group'] == job['pool'])
    _check(affected == job['affected'], _IMPACT)
    target_ip = _address(job['ip'])
    names, service_facts, administrative, telemetry = set(), [], [], []
    grouped = {sid: {} for sid in services}
    for sid, service in services.items():
        name, pool = service['name'], service['group']
        _check(name not in names, _PARTIAL)
        names.add(name)
        _check(sid == _key('svc', name, service['vip'], service['port'], service['protocol'], pool), _MAP)
        _check(type(service['f5PoolSize']) is int and service['f5PoolSize'] >= 0, _PARTIAL)
        if pool == job['pool']:
            _check(service['f5Policy'] is False, _BLOCK)
            _path(name)
            _text(service['vip'])
            _text(service['protocol'])
            _port(service['port'])
        service_facts.append((sid, service['f5PoolSize'], service['f5Policy'], service.get('f5Monitor'),
                              service.get('algorithm'), service.get('persistence'), service.get('snat')))
    for mid, m in members.items():
        sid, full = m['serviceId'], m['f5Path']
        _check(sid in services and full not in grouped[sid], _PARTIAL)
        grouped[sid][full] = m
        targeted = services[sid]['group'] == job['pool'] and full == job['fullPath']
        # Predict the only administrative delta. Never request a health/state change.
        enabled, session = m['enabled'], m['f5Session']
        if targeted:
            if not after:
                enabled, session = job['enabled'], _TARGET[job['enabled']]
            elif matches_target_session(session, job['enabled']):
                # Only the comparison tuple uses the requested representation.
                # Other Pool members and raw post-change telemetry remain exact.
                session = _TARGET[job['enabled']]
        administrative.append((mid, sid, full, m['name'], m['ip'], m['port'], enabled, session,
                               m['f5Ephemeral'], m['blocked']))
        if services[sid]['group'] == job['pool']:
            telemetry.append((mid, m['f5Session'], m['f5State'], m['enabled'], m['health']))
    for sid, rows in grouped.items():
        _check(len(rows) == services[sid]['f5PoolSize'], _PARTIAL)
    shared, unknown = None, False
    for sid in affected:
        rows = grouped[sid]
        _check(job['fullPath'] in rows, _IMPACT)
        endpoints, mapping = set(), {}
        backup = False
        for full, m in rows.items():
            path = _endpoint(job['pool'], full)
            ip, port = _address(m['ip']), _port(m['port'])
            _check((ip, port) not in endpoints, _PARTIAL)
            endpoints.add((ip, port))
            node = _node(full, ip, port)
            _check(m['name'] == node and m['id'] == _key('member', sid, path, m['ip'], port, node), _MAP)
            target = full == job['fullPath']
            _state(m, target, after, job, was_unknown)
            mapping[full] = (ip, port, m['f5Session'], m['f5State'])
            if target:
                _check(ip == target_ip and port == job['realPort']
                       and (sid != job['service'] or m['id'] == job['member']), _MAP)
                unknown = m['f5State'] == 'unknown'
            elif ip != target_ip and m['enabled'] == 1 and m['health'] == 'up':
                backup = True
        _check(shared is None or mapping == shared, _IMPACT)
        shared = mapping
        _check(job['enabled'] == 1 or backup, _SAFE)
    stable = (identity, tuple(sorted(service_facts)), tuple(sorted(administrative)))
    return stable, tuple(sorted(telemetry)), unknown


def plan(snapshot, job):
    """Return the sole permitted session PATCH and a comparable confirmation fingerprint."""
    try:
        path = _request(job)
        stable, telemetry, _ = _inspect(snapshot, job)
        fields = ('deviceId', 'host', 'port', 'vendor', 'service', 'member', 'pool', 'fullPath',
                  'ip', 'realPort', 'expected', 'enabled', 'reason', 'actor', 'revision')
        fingerprint = (tuple(job[k] for k in fields), tuple(job['affected']), stable, telemetry)
        action = 'ENA' if job['enabled'] else 'DIS'
        text = (f"{stable[0][0]} ({job['host']}) · {job['pool']} · {job['fullPath']} "
                f"({job['ip']}, 포트 {job['realPort']}) · {action} · 영향 서비스 {len(job['affected'])}개")
        return dict(path=path, body={'session': _TARGET[job['enabled']]},
                    description=text, fingerprint=fingerprint)
    except Refused:
        raise
    except _INVALID:
        raise Refused(_BAD) from None


def verify(before, after, job):
    """Require the requested session on every alias and no other administrative drift."""
    try:
        _request(job)
        predicted, _, unknown = _inspect(before, job)
        received, _, _ = _inspect(after, job, after=True, was_unknown=unknown)
        return predicted == received
    except _INVALID:
        return False
