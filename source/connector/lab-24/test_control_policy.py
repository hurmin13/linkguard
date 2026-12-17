"""Entirely synthetic Alteon tables. No lab registry, network or file fixtures."""
from copy import deepcopy
import hashlib
import json
import unittest

import control_policy as p


def object_id(*parts):
    return hashlib.sha256(json.dumps(parts, separators=(',', ':')).encode()).hexdigest()[:32]


def fixture(scope='group', enable=0):
    # Two services share the selected group. A third refers to the same Real
    # through another group. Each has an independently measured standby Real.
    groups = ('blue', 'blue', 'green')
    reals = {'node-a': '192.0.2.20', 'node-b': '192.0.2.21'}
    d = {'haSwitchInfoState': 'Active', 'vrrpInfoHAState': 'ACTIVE',
         p.VRRP: [dict(Index=i, State=2) for i in (1, 2)],
         p.VIRTUAL: [dict(VirtServerIndex='web', VirtServerIpAddress='192.0.2.1')],
         p.SERVICE: [], p.PART: [], p.REAL: [], p.GROUP: [],
         p.GROUP_OPER: [], p.REAL_OPER: [], p.LIVE: []}
    rec = dict(status='ok', host='192.0.2.21', events=[dict(result='OK')], data=d)
    snap = dict(haRole='Active', services=[], members=[], alteon=dict(
        hostname='fixture', model='test', switchState='active', vrrpState='Active',
        vrrp=[dict(index=str(i), state='master') for i in (1, 2)]))
    for rid, ip in reals.items():
        d[p.REAL].append(dict(Index=rid, IpAddr=ip, State=2))
        off = bool(enable and scope == 'real' and rid == 'node-a')
        d[p.REAL_OPER].append(dict(Index=rid, Status=2 if off else 1))
    for gid in ('blue', 'green'):
        d[p.GROUP].append(dict(Index=gid))
        for rid, ip in reals.items():
            off = bool(enable and scope == 'group' and gid == 'blue' and rid == 'node-a')
            d[p.GROUP_OPER].append(dict(RealServGroupIndex=gid, ServIndex=rid, IP=ip,
                                        Status=2 if off else 1, RuntimeStatus=3 if off else 1))
    for index, gid in enumerate(groups, 1):
        port = 440 + index
        sid = object_id('svc', ['web', str(index)], '192.0.2.1', port, 'TCP', gid)
        d[p.SERVICE].append(dict(ServIndex='web', Index=index, VirtPort=port, RealPort=8443,
                                 UDPBalance=3, RealGroup=gid))
        snap['services'].append(dict(id=sid, name='web / '+str(port), group=gid, port=port,
                                     protocol='TCP', vip='192.0.2.1'))
        for rid, ip in reals.items():
            path = '/config/SlbOperEnhGroupRealServerTable/' + gid + '/' + rid
            mid = object_id('member', sid, path, ip, 8443, rid)
            off = bool(enable and rid == 'node-a' and (scope == 'real' or gid == 'blue'))
            disabled = off and scope == 'group'
            d[p.LIVE].append(dict(VirtServIndex='web', SvcIndex=index, RealServIndex=rid,
                                  Vport=port, Rport=8443, State=4 if off else 2))
            snap['members'].append(dict(id=mid, serviceId=sid, name=rid, ip=ip, port=8443,
                                        enabled=0 if disabled else 1, blocked='', realAdmin='ENA',
                                        operReal='DIS' if off and scope == 'real' else 'ENA',
                                        health='unknown' if off else 'up',
                                        groupRuntime='disabled' if disabled else 'running'))
    selected = snap['members'][0]
    job = dict(kind='alteon-change-v1', scope=scope, service=selected['serviceId'],
               member=selected['id'], group='blue', real='node-a', ip=selected['ip'],
               port=443, realPort=8443, host=rec['host'], vendor='Alteon',
               enabled=enable, expected=1-enable, reason='정기 점검', actor='test', revision=1,
               affected=sorted(s['id'] for s in snap['services']
                               if scope == 'real' or s['group'] == 'blue'))
    return rec, snap, job


class ControlPolicy(unittest.TestCase):
    def test_fixed_endpoints_and_operational_fields(self):
        for scope, path, field in (
                ('group', '/config/SlbOperEnhGroupRealServerTable/blue/node-a', 'State'),
                ('real', '/config/SlbOperEnhRealServerTable/node-a', 'Status')):
            for enable in (0, 1):
                with self.subTest(scope=scope, enable=enable):
                    rec, snap, job = fixture(scope, enable)
                    initial = deepcopy((rec, snap, job))
                    result = p.plan(rec, snap, job)
                    self.assertEqual(result['path'], path)
                    self.assertEqual(result['body'], {field: 1 if enable else 2})
                    self.assertEqual(result['affected'], job['affected'])
                    self.assertEqual((rec, snap, job), initial)
                    self.assertTrue(p.verify(snap, fixture(scope, 1-enable)[1], job))
                    self.assertFalse(p.verify(snap, snap, job))

    def test_stable_order_and_reapproval(self):
        rec, snap, j = fixture()
        fp = p.plan(rec, snap, j)['fingerprint']
        for rows in rec['data'].values():
            if isinstance(rows, list):
                rows.reverse()
        snap['members'].reverse()
        snap['services'].reverse()
        snap['alteon']['vrrp'].reverse()
        self.assertEqual(fp, p.plan(rec, snap, j)['fingerprint'])
        self.assertNotEqual(fp, p.plan(rec, snap, dict(j, revision=2))['fingerprint'])
        rec['data'][p.LIVE][-1]['State'] = 3
        snap['members'][-1]['health'] = 'down'
        self.assertNotEqual(fp, p.plan(rec, snap, j)['fingerprint'])

    def test_unknown_or_inconsistent_ha(self):
        for change in ({'haSwitchInfoState': 'init', 'vrrpInfoHAState': 'NONE'},
                       {'haSwitchInfoState': 'standby'}, {'vrrpInfoHAState': ''},
                       {p.VRRP: []}, {p.VRRP: [dict(Index=1, State=2), dict(Index=2, State=3)]},
                       {p.VRRP: [dict(State=2)]}, {p.VRRP: [dict(Index=1, State=2)]}):
            rec, snap, job = fixture()
            rec['data'].update(change)
            snap['note'] = '실습 환경 · 관리 포트만 연결'
            with self.subTest(change=change), self.assertRaises(p.Refused):
                p.plan(rec, snap, job)
        for role in ('미확인', 'Standalone', 'Standby', 'Offline', None):
            rec, snap, job = fixture('real', 1)
            snap['haRole'] = role
            with self.subTest(role=role), self.assertRaises(p.Refused):
                p.plan(rec, snap, job)

    def test_illegal_jobs_and_host_confusion(self):
        rec, snap, j = fixture()
        for change in (dict(member='unknown'), dict(service=j['affected'][-1], member='none'),
                       dict(kind='change'), dict(scope='config'), dict(real='../admin'),
                       dict(group='blue%2Fgreen'), dict(affected=j['affected'][:1]),
                       dict(affected=j['affected'][::-1]), dict(affected=j['affected']*2),
                       dict(vendor='F5'), dict(host='192.0.2.22'), dict(port=8443),
                       dict(realPort=443), dict(realPort=True), dict(enabled=False),
                       dict(expected=0), dict(expected=1.0), dict(enabled=2), dict(ip='192.0.2.21'),
                       dict(actor=' '), dict(reason=' '), dict(reason='a\nb'), dict(reason='x'*301)):
            with self.subTest(change=change), self.assertRaises(p.Refused):
                p.plan(rec, snap, {**j, **change})
        for host in ('192.0.2.250', 'localhost', '192.0.2.21:443'):
            with self.subTest(host=host), self.assertRaises(p.Refused):
                p.plan(dict(rec, host=host), snap, dict(j, host=host))

    def test_incomplete_and_duplicate_data(self):
        rec, snap, job = fixture()
        for invalid in (None, {}, dict(rec, status='partial'), dict(rec, events=[dict(result='AUTH')])):
            with self.assertRaises(p.Refused):
                p.plan(invalid, snap, job)
        for name, rows in rec['data'].items():
            if not isinstance(rows, list):
                continue
            bad = deepcopy(rec)
            del bad['data'][name]
            with self.subTest(missing=name), self.assertRaises(p.Refused):
                p.plan(bad, snap, job)
            if rows:
                bad['data'][name] = rows + rows[:1]
                with self.subTest(duplicate=name), self.assertRaises(p.Refused):
                    p.plan(bad, snap, job)

    def test_never_substitute_command_or_candidate_for_observed_status(self):
        for table, change in ((p.GROUP_OPER, dict(Status=None, State=1)),
                              (p.GROUP_OPER, dict(Status=2, State=1)),
                              (p.GROUP_OPER, dict(RuntimeStatus=0)),
                              (p.GROUP_OPER, dict(IP='192.0.2.99')),
                              (p.REAL_OPER, dict(Status=None, State=1)),
                              (p.REAL_OPER, dict(Status=2)), (p.REAL, dict(State=3)),
                              (p.LIVE, dict(State=0)), (p.LIVE, dict(Rport=9443)),
                              (p.LIVE, dict(Vport=0)), (p.SERVICE, dict(RealPort=9443)),
                              (p.SERVICE, dict(UDPBalance=2)), (p.SERVICE, dict(RealGroup='green'))):
            rec, snap, job = fixture()
            rec['data'][table][0].update(change)
            with self.subTest(table=table, change=change), self.assertRaises(p.Refused):
                p.plan(rec, snap, job)

    def test_inconsistent_group_and_unreferenced_memberships(self):
        rec, snap, job = fixture('real')
        d = rec['data']
        d[p.PART].append(dict(ServSeventhPartIndex='web', SeventhPartIndex='1', RealGroup='green'))
        with self.assertRaises(p.Refused):
            p.plan(rec, snap, job)
        d[p.PART][0]['RealGroup'] = 'blue'
        del d[p.SERVICE][0]['RealGroup']
        p.plan(rec, snap, job)
        d[p.GROUP].append(dict(Index='unused'))
        d[p.GROUP_OPER].append(dict(d[p.GROUP_OPER][0], RealServGroupIndex='unused'))
        with self.assertRaises(p.Refused):
            p.plan(rec, snap, job)

    def test_global_scope_needs_every_group(self):
        rec, snap, job = fixture('real')
        job['affected'] = fixture('group')[2]['affected']
        with self.assertRaisesRegex(p.Refused, p.IMPACT):
            p.plan(rec, snap, job)
        rec, snap, job = fixture('real')
        snap['members'][4]['port'] = 9443
        with self.assertRaises(p.Refused):
            p.plan(rec, snap, job)

    def test_verified_real_ports_can_differ_by_service(self):
        for scope in ('group', 'real'):
            rec, snap, job = fixture(scope)
            after = fixture(scope, 1)[1]
            rec['data'][p.SERVICE][1]['RealPort'] = 9443
            for i in (2, 3):
                rec['data'][p.LIVE][i]['Rport'] = 9443
                for sample in (snap, after):
                    m = sample['members'][i]
                    m['port'] = 9443
                    path = '/config/SlbOperEnhGroupRealServerTable/blue/' + m['name']
                    m['id'] = object_id('member', m['serviceId'], path, m['ip'], 9443, m['name'])
            self.assertEqual(p.plan(rec, snap, job)['affected'], job['affected'])
            self.assertTrue(p.verify(snap, after, job))
            after['members'][2]['port'] = 8443
            self.assertFalse(p.verify(snap, after, job))

    def test_backup_required_for_each_service(self):
        for scope, pos in (('group', 3), ('real', 5)):
            for change in (dict(health='down'), dict(health='unknown'), dict(enabled=-1),
                           dict(operReal='DIS'), dict(realAdmin='DIS'), dict(enabled=0),
                           dict(groupRuntime='failed'), dict(groupRuntime='overloaded'),
                           dict(ip='192.0.2.20'), dict(blocked='잠금'), dict(realAdmin='미확인')):
                rec, snap, job = fixture(scope)
                snap['members'][pos].update(change)
                with self.subTest(scope=scope, change=change), self.assertRaises(p.Refused):
                    p.plan(rec, snap, job)
            rec, snap, job = fixture(scope)
            rec['data'][p.LIVE][pos]['State'] = 3
            snap['members'][pos]['health'] = 'down'
            with self.assertRaisesRegex(p.Refused, p.BACKUP):
                p.plan(rec, snap, job)

    def test_readback_requires_exact_administrative_delta(self):
        for scope in ('group', 'real'):
            _, before, job = fixture(scope)
            for pos, change in ((1, dict(enabled=0)), (1, dict(operReal='DIS')),
                                (1, dict(realAdmin='DIS')), (0, dict(ip='192.0.2.30')),
                                (0, dict(name='other')), (0, dict(port=8888)),
                                (3, dict(health='down')), (5, dict(id='new')),
                                (5, dict(operReal='DIS')), (2, dict(enabled=1, operReal='ENA'))):
                after = fixture(scope, 1)[1]
                after['members'][pos].update(change)
                with self.subTest(scope=scope, pos=pos, change=change):
                    self.assertFalse(p.verify(before, after, job))
            after = fixture(scope, 1)[1]
            after['services'][0]['name'] = 'renamed'
            self.assertFalse(p.verify(before, after, job))
            after = fixture(scope, 1)[1]
            after['alteon']['vrrp'][0]['state'] = 'init'
            self.assertFalse(p.verify(before, after, job))
            after = fixture(scope, 1)[1]
            after['members'].pop()
            self.assertFalse(p.verify(before, after, job))
            self.assertFalse(p.verify(before, None, job))


if __name__ == '__main__':
    unittest.main()
