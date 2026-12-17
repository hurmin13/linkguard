"""Offline checks for one signed Alteon operation. No transport or persistence."""
import hashlib
from ipaddress import ip_address
import json
import re


class Refused(ValueError):
    """A fixed, displayable refusal. Never include raw rows, requests or credentials."""


GROUP_OPER = 'SlbOperEnhGroupRealServerTable'
REAL_OPER = 'SlbOperEnhRealServerTable'
VRRP = 'VrrpInfoVirtRtrTable'
VIRTUAL = 'SlbNewCfgEnhVirtServerTable'
SERVICE = 'SlbNewCfgEnhVirtServicesTable'
PART = 'SlbNewCfgEnhVirtServicesSeventhPartTable'
REAL = 'SlbNewCfgEnhRealServerTable'
GROUP = 'SlbNewCfgEnhGroupTable'
LIVE = 'SlbEnhVirtServicesInfoTable'

ADMIN = {'1': 'ENA', '2': 'DIS'}
CANDIDATE = {'2': 'ENA', '3': 'DIS'}
RUNTIME = {'1': 'running', '2': 'failed', '3': 'disabled', '4': 'overloaded'}
PROTO = {'2': 'UDP', '3': 'TCP', '4': 'Stateless', '5': 'TCP/UDP'}
HEALTH = {str(i): {2: 'up', 3: 'down'}.get(i, 'unknown') for i in range(1, 8)}
HA_ERROR = '두 HA 요약이 Active이고 모든 VRRP가 master인 장비만 제어할 수 있습니다.'
INVALID = '장비 응답 또는 변경 요청 형식이 올바르지 않습니다.'
MAPPING = '서비스·그룹·Real 운영 매핑이 누락되었거나 일치하지 않습니다.'
STATUS = '그룹 또는 Real의 관리 상태가 불명확하거나 일치하지 않습니다.'
IMPACT = '승인한 영향 범위와 실제 서비스 목록이 다릅니다.'
BACKUP = '영향 서비스별로 다른 IP의 정상 활성 Real이 필요합니다.'


def _require(ok, message=INVALID):
    if not ok:
        raise Refused(message)


def _id(value):
    _require(type(value) in (str, int) and value not in ('.', '..')
             and re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', str(value)), MAPPING)
    return str(value)


def _ip(value):
    _require(type(value) is str and '%' not in value, MAPPING)
    address = ip_address(value)
    _require(not address.is_unspecified and not address.is_multicast
             and not getattr(address, 'ipv4_mapped', None), MAPPING)
    return address


def _port(value):
    _require(type(value) in (str, int) and re.fullmatch(r'[1-9][0-9]{0,4}', str(value))
             and int(value) <= 65535, MAPPING)
    return int(value)


def _rows(rows, *fields):
    _require(type(rows) is list, MAPPING)
    out = {}
    for row in rows:
        _require(type(row) is dict, MAPPING)
        key = tuple(_id(row[field]) for field in fields)
        if len(key) == 1:
            key = key[0]
        _require(key not in out, '장비 표에 중복된 식별자가 있습니다.')
        out[key] = row
    return out


def _key(*parts):
    # Must agree with the frozen v2.8 adapter (vendors.key).
    return hashlib.sha256(json.dumps(parts, separators=(',', ':')).encode()).hexdigest()[:32]


def _group_path(group, real):
    return '/config/' + GROUP_OPER + '/' + _id(group) + '/' + _id(real)


def _job(j):
    _require(j['kind'] == 'alteon-change-v1' and j['scope'] in ('group', 'real'))
    _require(j['host'] in ('192.0.2.21', '192.0.2.22') and type(j['port']) is int
             and j['port'] == 443 and j.get('vendor', 'Alteon') == 'Alteon')
    for field in ('expected', 'enabled'):
        _require(type(j[field]) is int and j[field] in (0, 1))
    _require(j['expected'] != j['enabled'], '이미 요청한 관리 상태입니다.')
    for field in ('actor', 'reason'):
        value = j[field]
        _require(type(value) is str and value.isprintable() and value.strip()
                 and len(value) <= 300 and (field != 'reason' or len(value.strip()) >= 2))
    for field in ('service', 'member', 'group', 'real'):
        _require(_id(j[field]) == j[field])
    _require(type(j['realPort']) is int and _port(j['realPort']))
    _ip(j['ip'])
    _require(type(j['affected']) is list and j['service'] in j['affected'], IMPACT)


def _ha(data, raw):
    fields = ('haSwitchInfoState', 'vrrpInfoHAState') if raw else ('switchState', 'vrrpState')
    _require(all(str(data.get(k, '')).strip().lower() == 'active' for k in fields), HA_ERROR)
    rows = _rows(data.get(VRRP if raw else 'vrrp'), 'Index' if raw else 'index')
    _require(rows and all(str(row.get('State')) == '2' if raw else row.get('state') == 'master'
                          for row in rows.values()), HA_ERROR)
    return tuple(sorted(rows))


def _view(snap, j, after=False):
    """Resolve the full impact independently of the selected UI row."""
    _require(snap.get('haRole') == 'Active', HA_ERROR)
    routers = _ha(snap['alteon'], False)
    services = _rows(snap['services'], 'id')
    members = _rows(snap['members'], 'id')
    by_pair = _rows(snap['members'], 'serviceId', 'name')
    _require(j['service'] in services and j['member'] in members
             and services[j['service']]['group'] == j['group']
             and by_pair.get((j['service'], j['real'])) is members[j['member']], MAPPING)
    targets, backups = set(), set()
    global_change = j['scope'] == 'real'
    state = j['enabled'] if after else j['expected']
    selected_ip = _ip(j['ip'])
    for (sid, rid), m in by_pair.items():
        _require(sid in services and type(m['port']) is int and _port(m['port']), MAPPING)
        same_ip = _ip(m['ip']) == selected_ip
        _require(same_ip == (rid == j['real']), MAPPING)
        _require(type(m['enabled']) is int and m['enabled'] in (0, 1)
                 and m['operReal'] in ADMIN.values() and m['realAdmin'] in CANDIDATE.values(), STATUS)
        if rid == j['real'] and (global_change or services[sid]['group'] == j['group']):
            _require(m['ip'] == j['ip'] and (sid != j['service'] or m['port'] == j['realPort']), MAPPING)
            _require(m['blocked'] == '' and m['realAdmin'] == 'ENA', STATUS)
            if global_change:
                _require(m['operReal'] == ('ENA' if state else 'DIS'), STATUS)
            else:
                _require(m['operReal'] == 'ENA' and m['enabled'] == state, STATUS)
            targets.add(sid)
        elif (rid != j['real'] and not same_ip and m['blocked'] == ''
              and m['enabled'] == 1 and m['realAdmin'] == m['operReal'] == 'ENA'
              and m['health'] == 'up' and m['groupRuntime'] == 'running'):
            backups.add(sid)
    _require(sorted(targets) == j['affected'], IMPACT)
    if not global_change:
        _require(targets == {sid for sid, s in services.items() if s['group'] == j['group']}, IMPACT)
    if j['enabled'] == 0:
        _require(targets <= backups, BACKUP)
    return routers, services, members, by_pair


def _raw(d, view, j):
    """Cross-check candidate references against both operational tables and live ports."""
    routers, services, members, by_pair = view
    _require(_ha(d, True) == routers, HA_ERROR)
    virtual = _rows(d[VIRTUAL], 'VirtServerIndex')
    config = _rows(d[SERVICE], 'ServIndex', 'Index')
    extra = _rows(d[PART], 'ServSeventhPartIndex', 'SeventhPartIndex')
    groups = _rows(d[GROUP], 'Index')
    reals = _rows(d[REAL], 'Index')
    active = _rows(d[REAL_OPER], 'Index')
    ops = _rows(d[GROUP_OPER], 'RealServGroupIndex', 'ServIndex')
    live = _rows(d[LIVE], 'VirtServIndex', 'SvcIndex', 'RealServIndex')
    _require(extra.keys() <= config.keys() and reals.keys() == active.keys(), MAPPING)
    links = {}
    for gid, rid in ops:
        _require(gid in groups and rid in reals, MAPPING)
        links.setdefault(gid, set()).add(rid)
    for rid, real in reals.items():
        _require((_ip(real['IpAddr']) == _ip(j['ip'])) == (rid == j['real']), MAPPING)
        _require(str(active[rid].get('Status')) in ADMIN, STATUS)
    used_groups, used_services, used_pairs, used_live = set(), set(), set(), set()
    for (vid, idx), row in config.items():
        virt = virtual[vid]
        vip = virt.get('VirtServerIpAddress') or virt.get('VirtServerIpv6Addr')
        _ip(vip)
        port, proto = _port(row['VirtPort']), PROTO[str(row['UDPBalance'])]
        direct, indirect = row.get('RealGroup'), extra.get((vid, idx), {}).get('RealGroup')
        _require(not direct or not indirect or str(direct) == str(indirect), MAPPING)
        gid = _id(direct or indirect)
        sid = _key('svc', [vid, idx], vip, port, proto, gid)
        s = services[sid]
        _require(gid in groups and s['group'] == gid and s['vip'] == vip and s['port'] == port
                 and s['protocol'] == proto and sid not in used_services, MAPPING)
        used_groups.add(gid)
        used_services.add(sid)
        for rid in links.get(gid, ()):
            op, real, run = ops[gid, rid], reals[rid], live[vid, idx, rid]
            m = by_pair[sid, rid]
            ip, rp = op['IP'], _port(run['Rport'])
            _require(ip == real['IpAddr'] == m['ip'] and _port(run['Vport']) == port
                     and rp == m['port'] and (row.get('RealPort') in (None, '', 0, '0')
                                             or _port(row['RealPort']) == rp), MAPPING)
            _require(m['id'] == _key('member', sid, _group_path(gid, rid), ip, rp, rid), MAPPING)
            # State on group rows is a command. It cannot stand in for Status.
            _require(ADMIN.get(str(op.get('Status'))) == ('ENA' if m['enabled'] else 'DIS')
                     and ADMIN.get(str(active[rid].get('Status'))) == m['operReal']
                     and CANDIDATE.get(str(real.get('State'))) == m['realAdmin'], STATUS)
            _require(str(op.get('RuntimeStatus')) in RUNTIME and str(run.get('State')) in HEALTH
                     and m['groupRuntime'] == RUNTIME[str(op['RuntimeStatus'])]
                     and m['health'] == HEALTH[str(run['State'])], MAPPING)
            used_pairs.add((sid, rid))
            used_live.add((vid, idx, rid))
    _require(used_services == services.keys() and used_pairs == by_pair.keys()
             and used_live == live.keys() and links.keys() <= used_groups, MAPPING)


def _stable(snap, view, j, predicted=False):
    """Compare static identities and every administrative state, ignoring volatile telemetry."""
    routers, services, members, _ = view
    ids = tuple(sorted((sid, s['name'], s['group'], s['vip'], s['port'], s['protocol'],
                        s.get('algorithm'), s.get('persistence'), s.get('snat'))
                       for sid, s in services.items()))
    states = []
    for mid, m in members.items():
        enabled, oper = m['enabled'], m['operReal']
        if predicted and m['serviceId'] in j['affected'] and m['name'] == j['real']:
            if j['scope'] == 'group':
                enabled = j['enabled']
            else:
                oper = 'ENA' if j['enabled'] else 'DIS'
        states.append((mid, m['serviceId'], m['name'], m['ip'], m['port'], enabled,
                       m['realAdmin'], oper, m['blocked'], m.get('check')))
    facts = snap['alteon']
    return facts.get('hostname'), facts.get('model'), routers, ids, tuple(sorted(states))


def plan(rec, snap, job):
    """Return one fixed endpoint and one field, never an arbitrary command."""
    try:
        _job(job)
        _require(rec['status'] == 'ok' and rec['host'] == job['host']
                 and all(e['result'] == 'OK' for e in rec['events']), '장비의 전체 재조회가 필요합니다.')
        view = _view(snap, job)
        _raw(rec['data'], view, job)
        group, real = job['group'], job['real']
        if job['scope'] == 'group':
            path, field, scope = _group_path(group, real), 'State', f'그룹 {group}'
        else:
            path, field, scope = '/config/' + REAL_OPER + '/' + real, 'Status', '전체 그룹'
        value = 1 if job['enabled'] else 2
        telemetry = tuple(sorted((mid, m['health'], m['groupRuntime']) for mid, m in view[2].items()))
        fingerprint = (job['host'], path, field, value, job['actor'], job['reason'], job.get('revision'),
                       job['service'], job['member'], tuple(job['affected']),
                       _stable(snap, view, job), telemetry)
        description = (f"{job['host']} · {scope} · Real {real} ({job['ip']}:{job['realPort']}) · "
                       f"{ADMIN[str(3-value)]} → {ADMIN[str(value)]} · 영향 서비스 {len(job['affected'])}개")
        return dict(path=path, body={field: value}, description=description,
                    fingerprint=fingerprint, affected=list(job['affected']))
    except Refused:
        raise
    except (KeyError, ValueError, TypeError, AttributeError, OverflowError):
        raise Refused(INVALID) from None


def verify(before, after, job, record=None):
    """Return False on incomplete readback, changed identity, HA loss or unexpected drift."""
    try:
        _job(job)
        first = _view(before, job)
        last = _view(after, job, after=True)
        if record is not None:
            _require(record['host']==job['host'] and record['status']=='ok' and
                     all(e['result']=='OK' for e in record['events']))
            _raw(record['data'], last, job)
        return _stable(before, first, job, predicted=True) == _stable(after, last, job)
    except (KeyError, ValueError, TypeError, AttributeError, OverflowError):
        return False
