"""Synthetic, offline tests of BIG-IP member policy. No connector imports."""
from copy import deepcopy
import hashlib
import json
import unittest
from urllib.parse import quote

import f5_policy as p


def key(*parts):
    return hashlib.sha256(json.dumps(parts, separators=(',', ':')).encode()).hexdigest()[:32]


def path(value):
    return '~' + '~'.join(quote(s, safe=':-._~') for s in value[1:].split('/'))


def rekey(s, m):
    uri = '/mgmt/tm/ltm/pool/' + path(s['group']) + '/members/' + path(m['f5Path'])
    m['id'] = key('member', s['id'], uri, m['ip'], m['port'], m['name'])


def fixture(enable=0, state='up', pool='/Common/apps/web', node='web-a', ip='192.0.2.21'):
    snap = dict(haRole='Active', software=dict(version='17.5.1.3'),
                f5=dict(kind='bigip-tenant', hostname='test.local', incomplete=0),
                services=[], members=[])
    for n, group in enumerate((pool, pool, '/Common/unrelated'), 1):
        name = '/Common/vs' + str(n)
        vip = '192.0.2.' + str(n)
        sid = key('svc', name, vip, 443, 'TCP', group)
        s = dict(id=sid, name=name, vip=vip, port=443, protocol='TCP',
                 group=group, f5PoolSize=2, f5Policy=False)
        snap['services'].append(s)
        for i, (label, addr) in enumerate(((node, ip), ('web-b', '192.0.2.22'))):
            chosen = group == pool and i == 0
            session = 'user-disabled' if enable and chosen else 'user-enabled'
            health = state if chosen else 'up'
            full = '/Common/' + label + ('.' if ':' in label else ':') + '80'
            member = dict(serviceId=sid, name=label, ip=addr, port=80,
                          f5Path=full, f5Ephemeral=False, f5Session=session, f5State=health,
                          enabled=0 if session == 'user-disabled' else 1, health=health, blocked='')
            rekey(s, member)
            snap['members'].append(member)
    m = snap['members'][0]
    job = dict(kind='f5-member-v1', deviceId='ded603ae-d778-4446-8de1-ad0529a3b027',
               host='192.0.2.100', vendor='F5', port=443, service=m['serviceId'], member=m['id'],
               pool=pool, fullPath=m['f5Path'], ip=m['ip'], realPort=80, expected=1-enable,
               enabled=enable, actor='tester', reason='정기 점검', revision=3,
               affected=sorted(s['id'] for s in snap['services'] if s['group'] == pool))
    return snap, job


def readback(before, job):
    result = deepcopy(before)
    for m in result['members']:
        if m['serviceId'] in job['affected'] and m['f5Path'] == job['fullPath']:
            m.update(enabled=job['enabled'], f5Session='user-enabled' if job['enabled'] else 'user-disabled')
    return result


class F5Policy(unittest.TestCase):
    def test_only_session_field_shared_pool(self):
        for enabled in (0, 1):
            for ha in ('Active', 'Standalone'):
                snap, j = fixture(enabled)
                snap['haRole'] = ha
                orig = deepcopy((snap, j))
                result = p.plan(snap, j)
                self.assertEqual(result['path'], '/mgmt/tm/ltm/pool/~Common~apps~web/members/~Common~web-a:80')
                self.assertEqual(result['body'], {'session': 'user-enabled' if enabled else 'user-disabled'})
                self.assertEqual((snap, j), orig)
                self.assertTrue(p.verify(snap, readback(snap, j), j))
                self.assertFalse(p.verify(snap, snap, j))

    def test_disabled_down_and_unknown_enable_without_forcing_health(self):
        for state in ('up', 'down', 'unknown'):
            snap, j = fixture(1, state)
            self.assertEqual(p.plan(snap, j)['body'], {'session': 'user-enabled'})
            self.assertTrue(p.verify(snap, readback(snap, j), j))
        snap, j = fixture(0, 'unknown')
        with self.assertRaises(p.Refused):
            p.plan(snap, j)

    def test_monitor_enabled_dis_and_normalized_enable_readback(self):
        snap, j = fixture()
        for i in (0, 2):
            snap['members'][i]['f5Session'] = 'monitor-enabled'
        p.plan(snap, j)
        self.assertTrue(p.verify(snap, readback(snap, j), j))
        snap, j = fixture(1)
        after = readback(snap, j)
        for i in (0, 2):
            after['members'][i]['f5Session'] = 'monitor-enabled'
        self.assertTrue(p.verify(snap, after, j))
        after['members'][2]['f5Session'] = 'user-disabled'
        self.assertFalse(p.verify(snap, after, j))

    def test_safe_partition_and_ipv6(self):
        snap, j = fixture(pool='/Common/web pool', node='2001:db8::1', ip='2001:db8::1')
        self.assertEqual(p.plan(snap, j)['path'],
                         '/mgmt/tm/ltm/pool/~Common~web%20pool/members/~Common~2001:db8::1.80')
        snap, j = fixture(node='192.0.2.77')
        with self.assertRaises(p.Refused):
            p.plan(snap, j)
        for pool in ('/Common/../web', 'Common/web', '/Common/a%2fb', '/Common/x~u',
                     '/Common/web?query', '//Common/web', '/Common/a\\b', '/Common/x#1'):
            with self.subTest(pool=pool), self.assertRaises(p.Refused):
                p.plan(*fixture(pool=pool))

    def test_wrong_job_and_out_of_scope_changes(self):
        snap, j = fixture()
        for change in (dict(kind='change'), dict(vendor='Alteon'), dict(deviceId=''),
                       dict(port=80), dict(realPort=443), dict(realPort=True),
                       dict(member=snap['members'][2]['id']), dict(service='a'*32),
                       dict(fullPath='/Common/web-b:80'), dict(ip='192.0.2.22'),
                       dict(pool='/Common/unrelated'), dict(reason=' '), dict(actor=''),
                       dict(revision=-1), dict(revision=False), dict(expected=True), dict(expected=0),
                       dict(enabled=False), dict(enabled=-1), dict(affected=j['affected'][::-1]),
                       dict(affected=j['affected'][:1]), dict(affected=j['affected']*2)):
            with self.subTest(change=change), self.assertRaises(p.Refused):
                p.plan(snap, dict(j, **change))
        with self.assertRaises(p.Refused):
            p.plan(dict(snap, deviceId='other'), j)

    def test_missing_identity_and_incomplete_collection(self):
        for changes in (dict(haRole='Standby'), dict(haRole='미확인'), dict(software={}),
                        dict(software={'version': ''}), dict(members=[])):
            snap, j = fixture()
            with self.subTest(changes=changes), self.assertRaises(p.Refused):
                p.plan(dict(snap, **changes), j)
        for changes in (dict(kind='f5os'), dict(incomplete=1), dict(incomplete=False), dict(hostname='')):
            snap, j = fixture()
            snap['f5'].update(changes)
            with self.assertRaises(p.Refused):
                p.plan(snap, j)
        for field in ('members', 'services'):
            snap, j = fixture()
            snap[field].append(deepcopy(snap[field][0]))
            with self.assertRaises(p.Refused):
                p.plan(snap, j)

    def test_policy_ephemeral_forced_offline_and_ambiguous_states(self):
        for changes in (dict(f5Policy=True), dict(f5Policy=None), dict(f5PoolSize=3),
                        dict(f5PoolSize=1), dict(f5PoolSize=False), dict(name='/Common/other')):
            snap, j = fixture()
            snap['services'][1].update(changes)
            with self.subTest(changes=changes), self.assertRaises(p.Refused):
                p.plan(snap, j)
        for change in (dict(f5Ephemeral=True), dict(f5Ephemeral=None), dict(blocked='조회 전용'),
                       dict(f5State='user-down', health='unknown'), dict(f5State=None),
                       dict(f5Session='unknown'), dict(f5Session='user-disabled'),
                       dict(enabled=True), dict(health='down'), dict(f5Path='/Common/other:80'),
                       dict(ip='192.0.2.77'), dict(port=443), dict(name='renamed')):
            snap, j = fixture()
            snap['members'][2].update(change)
            with self.subTest(change=change), self.assertRaises(p.Refused):
                p.plan(snap, j)

    def test_unrelated_policy_isolated_but_admin_drift_detected(self):
        snap, j = fixture()
        snap['services'][2]['f5Policy'] = True
        snap['members'][4].update(f5State='user-down', health='unknown', blocked='강제 중단')
        p.plan(snap, j)
        after = readback(snap, j)
        self.assertTrue(p.verify(snap, after, j))
        after['members'][4].update(f5Session='user-disabled', enabled=0)
        self.assertFalse(p.verify(snap, after, j))

    def test_all_aliases_and_full_pool_agree(self):
        snap, j = fixture()
        other = snap['members'][3]
        other.update(ip='192.0.2.55')
        rekey(snap['services'][1], other)
        with self.assertRaises(p.Refused):
            p.plan(snap, j)
        snap, j = fixture()
        snap['members'].pop(3)
        snap['services'][1]['f5PoolSize'] = 1
        with self.assertRaises(p.Refused):
            p.plan(snap, j)

    def test_last_distinct_healthy_server_dis_protection(self):
        for change in (dict(f5State='down', health='down'), dict(enabled=0, f5Session='user-disabled'),
                       dict(ip='192.0.2.21'), dict(ip='192.0.2.21', port=81, f5Path='/Common/web-b:81')):
            snap, j = fixture()
            for i in (1, 3):
                other = snap['members'][i]
                other.update(change)
                rekey(snap['services'][i//2], other)
            with self.subTest(change=change), self.assertRaises(p.Refused):
                p.plan(snap, j)

    def test_readback_checks_each_view_and_administrative_delta(self):
        snap, j = fixture()
        for index, change in ((2, dict(f5Session='user-enabled', enabled=1)),
                              (1, dict(f5State='down', health='down')),
                              (0, dict(f5State='user-down', health='unknown')),
                              (5, dict(f5Path='/Common/replaced:80')),
                              (4, dict(ip='192.0.2.99')), (4, dict(f5Session='monitor-enabled'))):
            after = readback(snap, j)
            after['members'][index].update(change)
            self.assertFalse(p.verify(snap, after, j))
        after = readback(snap, j)
        after['f5']['hostname'] = 'another.local'
        self.assertFalse(p.verify(snap, after, j))
        self.assertFalse(p.verify(snap, None, j))
        after = readback(snap, j)
        after['haRole'] = 'Standalone'
        self.assertFalse(p.verify(snap, after, j))

    def test_fingerprint_is_order_independent_and_tracks_intent(self):
        snap, j = fixture()
        original = p.plan(snap, j)['fingerprint']
        snap['members'].reverse()
        snap['services'].reverse()
        snap['cpu'] = 42
        self.assertEqual(original, p.plan(snap, j)['fingerprint'])
        self.assertNotEqual(original, p.plan(snap, dict(j, revision=4))['fingerprint'])
        self.assertNotEqual(original, p.plan(snap, dict(j, actor='other'))['fingerprint'])
        for m in snap['members']:
            if m['f5Path'] == j['fullPath'] and m['serviceId'] in j['affected']:
                m.update(f5State='down', health='down')
        self.assertNotEqual(original, p.plan(snap, j)['fingerprint'])

    def test_target_ena_normalization_only(self):
        snap, j = fixture(enable=1, state='down')
        after = readback(snap, j)
        for index in (0,2):
            after['members'][index]['f5Session']='monitor-enabled'
        raw = deepcopy(after)
        self.assertTrue(p.verify(snap,after,j))
        self.assertEqual(after,raw)
        for indices in ((1,3),(4,),(5,)):
            drift = deepcopy(after)
            for i in indices:
                drift['members'][i]['f5Session']='monitor-enabled'
            self.assertFalse(p.verify(snap,drift,j))

    def test_dis_still_requires_disabled_and_healthy_backup(self):
        snap, j = fixture(state='down')
        after = readback(snap,j)
        for index in (0,2):
            after['members'][index].update(f5Session='monitor-enabled',enabled=1)
        self.assertFalse(p.verify(snap,after,j))
        for index in (1,3):
            snap['members'][index].update(f5State='down',health='down')
        with self.assertRaises(p.Refused):
            p.plan(snap,j)


if __name__ == '__main__':
    unittest.main()
