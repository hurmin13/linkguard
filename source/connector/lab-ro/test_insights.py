"""Synthetic, in-memory tests of projected Alteon records. No device or file access."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import alteon_ro as a
import inventory as inv


def fixture():
    return {
        'haSwitchInfoState': 'init', 'vrrpInfoHAState': 'NONE',
        a.VRRP: [{'Index': n, 'State': 1} for n in range(1, 5)],
        a.VIRTUAL: [{'VirtServerIndex': 'v', 'VirtServerIpAddress': '192.0.2.12'}],
        a.SERVICE: [{'ServIndex': 'v', 'Index': 's', 'VirtPort': 443, 'RealGroup': 'g'}],
        a.REAL: [{'Index': n, 'IpAddr': f'192.0.2.{n}', 'State': 2} for n in (1, 2, 3)],
        a.OPER: [{'RealServGroupIndex': 'g', 'ServIndex': str(n), 'Status': 1}
                 for n in (1, 2)],
        a.LIVE: [{'VirtServIndex': 'v', 'SvcIndex': 's', 'RealServIndex': n,
                  'Vport': 443, 'Rport': 8443, 'State': 3} for n in (1, 2)]
    }


def service(d):
    return inv.insights(d)['serviceRows'][0]


class Insights(unittest.TestCase):
    def test_initialization_does_not_imply_role(self):
        d=fixture()
        report=inv.summary({'data': d, 'events': []})
        self.assertEqual(report['role'],inv.U)
        self.assertEqual(report['insights'],inv.insights(d))
        self.assertEqual(report['insights']['vrrpCounts'],{'init':4})
        self.assertIn('init 4개',report['insights']['haReason'])
        self.assertIn('HA 역할 미확인 · 제어 잠금',report['alarms'])

    def test_role_requires_consensus(self):
        for label,code,router in [('Active',2,'master'),('Standby',3,'backup')]:
            d={'haSwitchInfoState':label,'vrrpInfoHAState':label.upper(),
               a.VRRP:[{'State':code,'Index':1},{'State':str(code),'Index':'2'}]}
            self.assertEqual(inv.role(d),label)
            self.assertIn(router,inv.insights(d)['haReason'])
            d['vrrpInfoHAState']='init'
            self.assertEqual(inv.role(d),inv.U)
            d['vrrpInfoHAState']=label
            d[a.VRRP][1]['Index']='1'
            self.assertEqual(inv.role(d),inv.U)
            self.assertIn('중복',inv.insights(d)['haReason'])

    def test_empty_missing_and_mixed_vrrp_are_distinct(self):
        d={'haSwitchInfoState':'active','vrrpInfoHAState':'active'}
        reasons=set()
        for states in (None,[],[2,3],[4],[8],[3]):
            if states is not None:
                d[a.VRRP]=[{'State':s} for s in states]
            self.assertEqual(inv.role(d),inv.U)
            facts=inv.insights(d)
            reasons.add(facts['haReason'])
            self.assertEqual(sum(facts['vrrpCounts'].values()),len(states or []))
        self.assertEqual(len(reasons),6)

    def test_group_admin_and_measured_health_are_independent(self):
        d=fixture()
        row=service(d)
        self.assertEqual((row['service'],row['vip'],row['vport'],row['group']),
                         ('v/s','192.0.2.12',443,'g'))
        self.assertEqual((row['members'],row['up'],row['failed'],row['unknown'],row['enabledFailed']),
                         (2,0,2,0,2))
        self.assertEqual(row['risk'],'전체 멤버 Health 실패')
        d[a.OPER][0]['Status']=2
        self.assertEqual(service(d)['enabledFailed'],1)
        del d[a.OPER][0]['Status']
        self.assertIsNone(service(d)['enabledFailed'])
        d[a.LIVE][0]['State']=2
        row=service(d)
        self.assertEqual((row['up'],row['failed'],row['enabledFailed']),(1,1,1))
        self.assertIn('일부',row['risk'])

    def test_live_row_missing_unsupported_or_conflicting_is_not_failed(self):
        for status in ('absent','unrecognized','port','duplicate'):
            d=fixture()
            if status=='absent':
                del d[a.LIVE]
            elif status=='unrecognized':
                d[a.LIVE][0]['State']=100
            elif status=='port':
                d[a.LIVE][0]['Vport']=80
            else:
                d[a.LIVE].append(dict(d[a.LIVE][0]))
            row=service(d)
            self.assertEqual(row['unknown'],2 if status=='absent' else 1)
            self.assertEqual(row['failed'],2-row['unknown'])
            self.assertNotIn('전체',row['risk'])

    def test_non_up_health_is_not_always_failed(self):
        d=fixture()
        d[a.LIVE][0]['State']=4
        row=service(d)
        self.assertEqual((row['up'],row['failed'],row['unknown']),(0,1,0))
        self.assertIn('up 상태 멤버 없음',row['risk'])

    def test_placeholder_not_counted_and_no_group_not_empty(self):
        d=fixture()
        d[a.SERVICE].extend([{'ServIndex':'v','Index':'b','RealGroup':'empty'},
                             {'ServIndex':'v','Index':'c'}])
        report=inv.summary({'data':d,'events':[]})
        self.assertEqual(len(report['links']),4)
        self.assertIn('Health failed 2/2건',report['alarms'])
        _,empty,missing=report['insights']['serviceRows']
        self.assertEqual(empty['members'],0)
        self.assertIsNone(missing['members'])
        self.assertNotEqual(empty['risk'],missing['risk'])
        del d[a.OPER]
        self.assertIsNone(service(d)['members'])
        self.assertIsNone(service(d)['failed'])
        self.assertIsNone(inv.insights(d)['unreferencedReals'])

    def test_unreferenced_ids_use_all_oper_groups(self):
        d=fixture()
        self.assertEqual(inv.insights(d)['unreferencedReals'],['3'])
        d[a.OPER].append({'RealServGroupIndex':'other','ServIndex':'3'})
        self.assertEqual(inv.insights(d)['unreferencedReals'],[])
        d[a.OPER]=[]
        self.assertEqual(inv.insights(d)['unreferencedReals'],['1','2','3'])
        del d[a.REAL]
        self.assertIsNone(inv.insights(d)['unreferencedReals'])

    def test_ambiguous_members_never_report_all_failed(self):
        for field in ('ServIndex','RealServGroupIndex'):
            d=fixture()
            d[a.OPER][0][field]=None
            self.assertIsNone(service(d)['members'])
            self.assertIsNone(inv.insights(d)['unreferencedReals'])
        d=fixture()
        d[a.OPER].append(dict(d[a.OPER][0]))
        self.assertIsNone(service(d)['failed'])
        self.assertIn('중복',service(d)['risk'])


if __name__=='__main__':
    unittest.main()
