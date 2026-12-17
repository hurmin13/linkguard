"""Vendor REST adapters. Only device-discovered, unambiguous members are writable."""
import base64
import collections
import hashlib
import http.client
import json
import os
import ssl
import time
from urllib.parse import quote, urlsplit


class Problem(Exception):
    """A short message safe to return to the console."""


class HTTPS:
    def __init__(self, config, username, password):
        self.host = config['host']
        self.port = int(config['port'])
        self.ctx = ssl.create_default_context(cafile=config.get('caFile') or os.getenv('L4_CA_FILE') or None)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.credentials = (username, password)
        self.headers = {'Accept': 'application/json'}
        if config['vendor'] == 'NetScaler':
            self.headers.update({'X-NITRO-USER': username, 'X-NITRO-PASS': password})
        elif config['vendor'] != 'A10':
            self.headers['Authorization'] = 'Basic ' + base64.b64encode((username + ':' + password).encode()).decode()
        self.deadline = 0

    def request(self, path, method='GET', data=None):
        if not path.startswith('/') or path.startswith('//') or time.monotonic() > self.deadline:
            raise Problem('조회 시간이 초과됐습니다. 연결과 장비 응답을 확인하세요.')
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=10)
        headers = dict(self.headers)
        if data is not None:
            headers['Content-Type'] = 'application/json'
        try:
            conn.request(method, path, json.dumps(data).encode() if data is not None else None, headers)
            response = conn.getresponse()
            if response.status in (401, 403):
                raise Problem('장비 인증 또는 API 권한을 확인하세요. HTTP ' + str(response.status))
            if not 200 <= response.status < 300:
                raise Problem('관리 API가 요청을 거절했습니다. HTTP ' + str(response.status))
            raw = response.read(16 * 1024 * 1024 + 1)
            if len(raw) > 16 * 1024 * 1024:
                raise Problem('장비 응답이 16 MiB를 초과했습니다.')
            if not raw and method != 'GET':
                return {}
            result = json.loads(raw)
            if not isinstance(result, dict) or str(result.get('status', '')).lower().startswith('err') or result.get('errorcode', 0) not in (0, '0') or (result.get('response') or {}).get('status') == 'fail':
                raise Problem('관리 API 응답에 오류가 있습니다. 장비 권한과 지원 버전을 확인하세요.')
            return result
        finally:
            conn.close()


def key(*parts):
    return hashlib.sha256(json.dumps(parts, separators=(',', ':')).encode()).hexdigest()[:32]


def pathpart(name):
    if not name or name in ('.', '..') or '/' in str(name) or '\\' in str(name):
        raise Problem('장비 객체 경로가 올바르지 않습니다.')
    return quote(str(name), safe=':-._~')


def f5path(name):
    parts = name.lstrip('/').split('/')
    if len(parts) < 2 or any('~' in p for p in parts):
        raise Problem('F5 파티션 또는 객체 경로를 확인하세요.')
    return '~' + '~'.join(pathpart(p) for p in parts)


def split_port(value):
    addr, sep, port = str(value).rpartition('.' if str(value).count(':') > 1 else ':')
    return (addr if sep else str(value), int(port) if port.isdigit() else 0)


def rows(data, label):
    if not isinstance(data.get(label), list):
        raise Problem(label + ' 목록 형식을 확인하세요.')
    return data[label]


def optional(fn, default):
    try:
        return fn()
    except (Problem, ValueError, KeyError, TypeError, AttributeError, OverflowError, OSError, http.client.HTTPException):
        return default


def measured(item, current=None, inbound=None, outbound=None, unit=1):
    # Counter precision is preserved across the bridge, even above JS 2**53.
    for name, value in (('current', current), ('inBits', inbound), ('outBits', outbound)):
        if isinstance(value, float) and value.is_integer():
            value = int(value)
        if not str(value).isascii() or not str(value).isdecimal() or len(str(value)) > 20:
            continue
        if name != 'current':
            item[name] = str(int(value) * unit)
        elif int(value) < 2**53:
            item[name] = int(value)


class Adapter:
    def __init__(self, api):
        self.api = api

    def load(self):
        self.services, self.members, self.commands = [], [], {}
        self.notes = set()
        self.ha = '미확인'
        self.collect()
        refs = collections.Counter(s['group'] for s in self.services)
        if len({s['id'] for s in self.services}) != len(self.services) or len({m['id'] for m in self.members}) != len(self.members):
            raise Problem('중복된 서비스 또는 멤버가 있어 수집을 중단했습니다.')
        for m in self.members:
            group, _, _, _ = self.commands[m['id']]
            if refs[group] != 1:
                m['blocked'] = '여러 서비스에서 같은 그룹을 사용합니다.'
            if self.ha.lower() in ('standby', 'offline', 'secondary', 'inactive'):
                m['blocked'] = '대기 장비에서는 제어할 수 없습니다.'
        return {'services': self.services, 'members': self.members, 'haRole': self.ha,
                'note': ' '.join(sorted(self.notes))}

    def service(self, identity, name, vip, port, proto, group, lb='—', persist='—', snat='—'):
        item = dict(id=key('svc', identity, vip, port, proto, group), name=str(name),
                    vip=str(vip), port=int(port), protocol=str(proto), group=str(group),
                    algorithm=str(lb), persistence=str(persist), snat=str(snat))
        self.services.append(item)
        return item

    def member(self, service, name, ip, port, admin, health, path, method, body, blocked='', sessions=None):
        mid = key('member', service['id'], path.split('?')[0], ip, port, name)
        self.members.append(dict(id=mid, serviceId=service['id'], name=str(name), ip=str(ip),
                                 port=int(port), enabled=admin, health=health, sessions=sessions,
                                 blocked=blocked or ('관리 상태가 불명확합니다.' if admin < 0 else '')))
        self.commands[mid] = (service['group'], path, method, body)

    def execute(self, job, writable):
        self.api.deadline = time.monotonic() + 100
        self.begin()
        try:
            current = self.load()
            if job['kind'] == 'sync':
                # Optional diagnostics must not alter member-control preflight.
                if hasattr(self, 'metrics'):
                    optional(self.metrics, None)
                if hasattr(self, 'cpu') and time.monotonic() < self.api.deadline - 12:
                    value = optional(self.cpu, None)
                    if value is not None:
                        current['cpu'] = value
                if time.monotonic() < self.api.deadline - 12:
                    from software import software_info
                    vendor = type(self).__name__
                    os_info = optional(lambda: software_info(self.api, vendor), None)
                    if os_info:
                        current['software'] = os_info
                return dict(snapshot=current, writable=writable)
            if job['kind'] != 'change' or not writable:
                raise Problem('조회 전용입니다. 제어 모드로 연결 프로그램을 다시 실행하세요.')
            mid, target = job['member'], job['enabled']
            item = next((m for m in self.members if m['id'] == mid and m['serviceId'] == job['service']), None)
            if not item or item['enabled'] != job['expected'] or item['enabled'] == target:
                raise Problem('장비의 멤버 매핑 또는 상태가 바뀌었습니다. 다시 수집하세요.')
            if item['blocked']:
                raise Problem(item['blocked'])
            if not target and not any(m['id'] != mid and m['serviceId'] == item['serviceId'] and m['enabled'] == 1 and m['health'] == 'up' for m in self.members):
                raise Problem('다른 정상 활성 멤버가 없어 DIS를 중단했습니다.')
            if int(time.time()) > job['exp']:
                raise Problem('작업 유효 시간이 지났습니다.')
            _, path, method, body = self.commands[mid]
            try:
                self.api.request(path, method, body(bool(target)))
                verified = self.load()
                match = next((m for m in verified['members'] if m['id'] == mid), None)
                if not match or match['enabled'] != target:
                    raise Problem('변경 결과가 일치하지 않습니다. 장비에서 다시 확인하세요.')
                return {'member': match}
            except Exception as ex:
                raise Problem('변경 결과 미확인. 자동으로 재시도하지 않습니다. 장비에서 확인 후 다시 수집하세요.') from ex
        finally:
            self.end()

    def begin(self):
        pass

    def end(self):
        pass


class F5(Adapter):
    def cpu(self):
        # Only per-core idle samples with a known unit are used.
        data = self.api.request('/mgmt/tm/sys/cpu')
        idle = []
        stack = [data.get('entries')]
        while stack:
            entry = stack.pop()
            if not isinstance(entry, dict):
                continue
            if 'fiveSecAvgIdle' in entry:
                val = entry['fiveSecAvgIdle'].get('value')
                if isinstance(val, (int, float)) and 0 <= val <= 100:
                    idle.append(val)
            else:
                stack.extend(x for x in entry.values() if isinstance(x, dict))
        return round(100 - sum(idle) / len(idle), 1) if idle else None

    def collection(self, path):
        base = path.split('?')[0]
        items, seen = [], set()
        while path:
            if path in seen or len(seen) > 200:
                raise Problem('F5 페이지 응답이 반복됩니다.')
            seen.add(path)
            obj = self.api.request(path)
            items.extend(rows(obj, 'items'))
            url = urlsplit(obj.get('nextLink', ''))
            if url.path and url.path != base:
                raise Problem('F5 페이지 경로가 변경되었습니다.')
            path = url.path + '?' + url.query if url.path else ''
        return items

    def metrics(self):
        modes = optional(lambda: {p['fullPath']: p.get('loadBalancingMode')
                                  for p in self.collection('/mgmt/tm/ltm/pool?$select=fullPath,loadBalancingMode&$top=500')}, {})
        for s in self.services:
            if modes.get(s['group']):
                s['algorithm'] = str(modes[s['group']])
        values = self.api.request('/mgmt/tm/ltm/virtual/stats').get('entries', {})
        by_name = {s['name']: s for s in self.services}
        for rec in values.values():
            entry = rec['nestedStats']['entries']
            s = by_name.get(entry['tmName']['description'])
            if s:
                measured(s, *[entry.get('clientside.' + k, {}).get('value')
                              for k in ('curConns', 'bitsIn', 'bitsOut')])

    def failover(self):
        obj = self.api.request('/mgmt/tm/cm/failover-status')
        entry = next(iter(obj['entries'].values()), {})
        return str(entry.get('nestedStats', {}).get('entries', {}).get('status', {}).get('description', '미확인')).title()

    def collect(self):
        self.ha = optional(self.failover, '미확인')
        vs = self.collection('/mgmt/tm/ltm/virtual?$select=fullPath,destination,ipProtocol,pool,persist,sourceAddressTranslation,rules,policiesReference&$top=500')
        cache = {}
        for v in vs:
            group = v.get('pool')
            if not group or group == 'none':
                self.notes.add('기본 Pool이 없는 VS는 제외했습니다.')
                continue
            ip, port = split_port(v.get('destination', '').rsplit('/', 1)[-1])
            if not ip:
                raise Problem('F5 VIP 주소를 해석하지 못했습니다.')
            name = v['fullPath']
            persist = ', '.join(str(p.get('name', '')) for p in v.get('persist', []) if isinstance(p, dict)) or '—'
            s = self.service(name, name, ip, port, v.get('ipProtocol', 'TCP').upper(), group,
                             persist=persist, snat=(v.get('sourceAddressTranslation') or {}).get('type', '—'))
            path = '/mgmt/tm/ltm/pool/' + f5path(group) + '/members'
            if group not in cache:
                cache[group] = self.collection(path + '?$top=500')
            for m in cache[group]:
                fullname = m['fullPath']
                node, mport = split_port(fullname.rsplit('/', 1)[-1])
                session = {'user-enabled': 1, 'monitor-enabled': 1, 'user-disabled': 0}.get(m.get('session'), -1)
                health = {'up': 'up', 'down': 'down'}.get(m.get('state'), 'unknown')
                lock = 'Forced Offline 또는 동적 멤버입니다.' if m.get('state') == 'user-down' or m.get('ephemeral') in ('true', True) else ''
                if v.get('rules') or (v.get('policiesReference') or {}).get('items'):
                    lock = 'iRule 또는 정책이 연결된 서비스입니다.'
                if self.ha not in ('Active', 'Standalone'):
                    lock = 'F5 Active 상태를 확인할 수 없습니다.'
                self.member(s, node, m.get('address') or node, mport, session, health,
                            path + '/' + f5path(fullname), 'PATCH',
                            lambda enabled: {'session': 'user-enabled' if enabled else 'user-disabled'}, lock)


class Alteon(Adapter):
    def table(self, name):
        return rows(self.api.request('/config/' + name), name)

    def collect(self):
        virtuals = {str(x['VirtServerIndex']): x for x in self.table('SlbNewCfgEnhVirtServerTable')}
        services = self.table('SlbNewCfgEnhVirtServicesTable')
        parts = optional(lambda: self.table('SlbNewCfgEnhVirtServicesSeventhPartTable'), [])
        groups = {(str(x['ServSeventhPartIndex']), str(x['SeventhPartIndex'])): x.get('RealGroup') for x in parts}
        oper = self.table('SlbOperEnhGroupRealServerTable')
        runtime = optional(lambda: self.table('SlbEnhVirtServicesInfoTable'), [])
        by_service = {(str(x['VirtServIndex']), str(x['SvcIndex']), str(x['RealServIndex'])): x for x in runtime}
        by_id = {}
        if any(not x.get('IP') for x in oper):
            by_id = {str(x['Index']): x.get('IpAddr') for x in self.table('SlbNewCfgEnhRealServerTable')}
        incomplete = False
        for v in services:
            vid, sid = str(v['ServIndex']), str(v['Index'])
            virt = virtuals.get(vid)
            group = str(v.get('RealGroup') or groups.get((vid, sid)) or '')
            if not group or not virt:
                incomplete = True
                continue
            port = int(v.get('VirtPort') or 0)
            proto = {2: 'UDP', 3: 'TCP', 4: 'Stateless', 5: 'TCP/UDP'}.get(int(v.get('UDPBalance') or 0), '—')
            vip = virt.get('VirtServerIpAddress') or virt.get('VirtServerIpv6Addr')
            if not vip:
                incomplete = True
                continue
            s = self.service([vid, sid], (virt.get('VirtServerVname') or vid) + ' / ' + str(port), vip, port, proto, group)
            for r in oper:
                if str(r['RealServGroupIndex']) != group:
                    continue
                rid = str(r['ServIndex'])
                live = by_service.get((vid, sid, rid))
                address = r.get('IP') or by_id.get(rid)
                if not address:
                    incomplete = True
                    continue
                rp = int((live or {}).get('Rport') or v.get('RealPort') or 0)
                state = int(r.get('Status') or r.get('State') or 0)
                health = {1: 'up', 2: 'down'}.get(int(r.get('RuntimeStatus') or 0), 'unknown')
                if live:
                    health = {2: 'up', 3: 'down'}.get(int(live.get('State') or 0), 'unknown')
                locked = ''
                if not live or int(live.get('Vport') or 0) != port or not rp or not int(live.get('Rport') or 0):
                    locked = '운영 테이블에서 서비스와 Real Port를 확인하지 못했습니다.'
                self.member(s, rid, address, rp, {1: 1, 2: 0}.get(state, -1), health,
                            '/config/SlbOperEnhGroupRealServerTable/' + pathpart(group) + '/' + pathpart(rid),
                            'PUT', lambda enabled: {'State': 1 if enabled else 2}, locked)
        if services and not self.services:
            raise Problem('Alteon 서비스와 그룹을 매핑할 수 없습니다. Enhanced REST 테이블을 확인하세요.')
        self.notes.add('후보 구성과 운영 테이블을 결합했습니다. 미적용 설정이 있으면 제어 전 확인하세요.')
        if incomplete:
            self.notes.add('일부 매핑이 누락되어 제어를 잠갔습니다.')
            for m in self.members:
                m['blocked'] = '불완전한 서비스 매핑입니다.'


class A10(Adapter):
    def begin(self):
        user, password = self.api.credentials
        auth = self.api.request('/axapi/v3/auth', 'POST', {'credentials': {'username': user, 'password': password}})
        self.api.headers['Authorization'] = 'A10 ' + auth['authresponse']['signature']

    def end(self):
        optional(lambda: self.api.request('/axapi/v3/logoff', 'POST', {}), None)
        self.api.headers.pop('Authorization', None)

    def metrics(self):
        # Stop optional lookups before they consume the relay's control deadline.
        deadline = min(self.api.deadline - 12, time.monotonic() + 15)
        for s in self.services:
            if time.monotonic() >= deadline:
                break
            path = ('/axapi/v3/slb/virtual-server/' + pathpart(s['name']) + '/port/' +
                    str(s['port']) + '+' + pathpart(s['protocol']) + '/stats')
            row = self.api.request(path).get('port', {})
            stats = row.get('stats') or row
            measured(s, stats.get('curr_conn'), stats.get('total_fwd_bytes'),
                     stats.get('total_rev_bytes'), unit=8)

    def collect(self):
        root = '/axapi/v3/slb/'
        virtuals = rows(self.api.request(root + 'virtual-server'), 'virtual-server-list')
        groups = {g['name']: g for g in rows(self.api.request(root + 'service-group'), 'service-group-list')}
        servers = {r['name']: r for r in rows(self.api.request(root + 'server'), 'server-list')}
        for v in virtuals:
            for p in v.get('port-list', []):
                group = p.get('service-group')
                if not group:
                    self.notes.add('직접 연결된 서비스 그룹이 없는 포트는 제외했습니다.')
                    continue
                g = groups[group]
                s = self.service(v['name'], v['name'], v.get('ip-address') or v.get('ipv6-address') or '—',
                                 p['port-number'], p['protocol'], group, g.get('lb-method', '—'))
                op = optional(lambda: self.api.request(root + 'service-group/' + pathpart(group) + '/oper')['service-group'], {})
                stats = op.get('member-list') or op.get('oper', {}).get('member-list') or []
                for m in g.get('member-list', []):
                    name, port = m['name'], int(m['port'])
                    ip = m.get('host') or servers.get(name, {}).get('host') or m.get('server-ipv6-addr') or name
                    info = next((x for x in stats if x.get('name', x.get('server')) == name and str(x.get('port')) == str(port)), {})
                    if not info:
                        info = optional(lambda: self.api.request(root + 'service-group/' + pathpart(group) + '/member/' + pathpart(name) + '+' + str(port) + '/oper')['member'], {})
                    info = info.get('oper', info)
                    health = {'up': 'up', 'down': 'down'}.get(str(info.get('state', info.get('status', ''))).lower(), 'unknown')
                    admin = {'enable': 1, 'disable': 0}.get(m.get('member-state', 'enable'), -1)
                    self.member(s, name, ip, port, admin, health, root + 'service-group/' + pathpart(group) + '/member/' + pathpart(name) + '+' + str(port),
                                'POST', lambda enabled, n=name, p=port: {'member': {'name': n, 'port': p, 'member-state': 'enable' if enabled else 'disable'}})
        if virtuals and not self.services:
            raise Problem('A10 기본 서비스 그룹을 찾을 수 없습니다. 포트 구성을 확인하세요.')


class NetScaler(Adapter):
    def metrics(self):
        entries = rows(self.api.request('/nitro/v1/stat/lbvserver'), 'lbvserver')
        by_name = {r['name']: r for r in entries}
        for s in self.services:
            rec = by_name.get(s['name'], {})
            measured(s, rec.get('curclntconnections'), rec.get('totalrequestbytes'),
                     rec.get('totalresponsebytes'), unit=8)

    def collect(self):
        root = '/nitro/v1/config/'
        def table(name, bulk=False):
            return rows(self.api.request(root + name + ('?bulkbindings=yes' if bulk else '')), name)
        vs = {x['name']: x for x in table('lbvserver')}
        bindings = table('lbvserver_servicegroup_binding', True)
        members = table('servicegroup_servicegroupmember_binding', True)
        for b in bindings:
            v, group = vs[b['name']], b['servicegroupname']
            s = self.service(v['name'], v['name'], v['ipv46'], v['port'], v['servicetype'], group, v.get('lbmethod', '—'), v.get('persistencetype', '—'))
            for m in members:
                if m['servicegroupname'] != group:
                    continue
                name, port = m.get('servername'), int(m['port'])
                admin = {'ENABLED': 1, 'DISABLED': 0}.get(str(m.get('state', '')).upper(), -1)
                health = {'UP': 'up', 'DOWN': 'down'}.get(str(m.get('svrstate', '')).upper(), 'unknown')
                action = 'enable' if admin == 0 else 'disable'
                self.member(s, name or m.get('ip'), m.get('ip') or name, port, admin, health,
                            root + 'servicegroup?action=' + action, 'POST',
                            lambda enabled, n=name, p=port, g=group: {'servicegroup': {'servicegroupname': g, 'servername': n, 'port': p}},
                            '' if name and port else '서버 이름과 포트가 필요합니다.')
        self.notes.add('LB vServer에 바인딩된 Service Group 멤버만 수집합니다.')


ADAPTERS = {'F5': F5, 'Alteon': Alteon, 'A10': A10, 'NetScaler': NetScaler}

