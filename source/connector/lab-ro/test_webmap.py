"""Offline projection tests using only synthetic Alteon tables and the v2.8 adapter."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import alteon_ro as a
import dashboard
import inventory as inv
import unify_lab as lab


def sample():
    # The first two services deliberately share their VIP, port, group and Real.
    # Only the virtual service index separates their runtime health records.
    return {
        a.VIRTUAL:[dict(VirtServerIndex='vs',VirtServerIpAddress='192.0.2.10')],
        a.SERVICE:[dict(ServIndex='vs',Index=i,VirtPort=443,UDPBalance=3,
                        RealGroup='pool',PBind=i+1,RealPort=8443) for i in (1,2)]
                   +[dict(ServIndex='vs',Index=3,VirtPort=80,UDPBalance=3,PBind=5)],
        a.PART:[dict(ServSeventhPartIndex='vs',SeventhPartIndex=3,RealGroup='empty')],
        a.GROUP:[dict(Index='pool',Metric=4,HealthID='TCP'),dict(Index='empty',Metric=1)],
        a.REAL:[dict(Index=7,IpAddr='192.0.2.20',State=2)],
        a.OPER:[dict(RealServGroupIndex='pool',ServIndex='7',Status=1)],
        a.LIVE:[dict(VirtServIndex='vs',SvcIndex=i,RealServIndex=7,Vport=443,
                     Rport=8443,State=i+1,RtRealHealth='test'+str(i)) for i in (1,2)],
        a.VRRP:[dict(Index=1,State=1)],
        'PortInfoTable':[dict(Link=2),dict(Link=1)],
        'IpIntfInfoTable':[dict(Status=2)],
        'haSwitchInfoState':'init','vrrpInfoHAState':'NONE',
    }


def project(d):
    return dashboard.web_snapshot(lab,{'status':'ok','data':d,'events':[]})


class WebMap(unittest.TestCase):
    def test_empty_service_keeps_metadata_no_synthetic_member(self):
        result=project(sample())
        self.assertFalse(result['writable'])
        snap=result['snapshot']
        self.assertEqual(len(snap['services']),3)
        self.assertEqual(len(snap['members']),2)
        empty=next(s for s in snap['services'] if s['group']=='empty')
        self.assertEqual((empty['algorithm'],empty['persistence']),('roundRobin','cookie'))
        self.assertNotIn(empty['id'],[m['serviceId'] for m in snap['members']])
        self.assertIn('멤버 없는 서비스 1건',snap['note'])
        self.assertTrue(all('잠금' in m['blocked'] for m in snap['members']))

    def test_all_groups_empty(self):
        d=sample()
        d[a.OPER]=[]
        d[a.LIVE]=[]
        snap=project(d)['snapshot']
        self.assertEqual((len(snap['services']),snap['members']),(3,[]))
        self.assertIn('멤버 없는 서비스 3건',snap['note'])
        self.assertNotIn('Health 실패',snap['note'])

    def test_reordered_rows_shared_real_and_matching_roles(self):
        d=sample()
        reverse=list(reversed(inv.topology(d)))
        with patch.object(inv,'topology',return_value=reverse):
            snap=project(d)['snapshot']
        services={s['id']:s for s in snap['services']}
        values={services[m['serviceId']]['persistence']:(m['health'],m['runtimeCheck'])
                for m in snap['members']}
        self.assertEqual(values,{'clientip':('up','test1'),'disabled':('down','test2')})
        self.assertEqual(snap['haRole'],inv.U)
        self.assertIn('포트 down 1/2',snap['note'])
        self.assertIn('IP 인터페이스 down 1/1',snap['note'])
        self.assertIn('그룹 ENA 멤버 2건 중 Health 실패 1건',snap['note'])
        if hasattr(inv,'insights'):
            self.assertIn(inv.insights(d)['haReason'],snap['note'])
        self.assertLessEqual(len(snap['note']),480)

    def test_unmeasured_health_is_unknown(self):
        d=sample()
        d[a.LIVE]=[]
        d[a.OPER][0]['RuntimeStatus']=1
        snap=project(d)['snapshot']
        self.assertTrue(all(m['health']=='unknown' for m in snap['members']))
        self.assertIn('Health 미확인 2건',snap['note'])

    def test_group_dis_not_counted_as_enabled(self):
        d=sample()
        d[a.OPER][0]['Status']=2
        snap=project(d)['snapshot']
        self.assertTrue(all(m['enabled']==0 and m['realAdmin']=='ENA' for m in snap['members']))
        self.assertNotIn('그룹 ENA',snap['note'])

    def test_unknown_admin_and_invalid_metrics_never_inferred(self):
        d=sample()
        d[a.OPER][0].update(Status=0,State=1)
        d.update(sysName=0,agSwitchUpTime=123,slbStatCPSSwitch=False,
                 switchCapSLBSessionsCurrEnt=2**54,slbStatThroughputSwitch=0)
        snap=project(d)['snapshot']
        self.assertTrue(all(m['enabled']==-1 for m in snap['members']))
        self.assertNotIn('그룹 ENA',snap['note'])
        self.assertEqual(snap['alteon']['uptime'],'123')
        self.assertEqual(snap['alteon']['throughput'],'0')
        for field in ('cps','sessions','hostname'):
            self.assertNotIn(field,snap['alteon'])

    def test_duplicate_id_or_missing_member_rejected(self):
        for table in (a.SERVICE,a.VIRTUAL,a.PART,a.OPER,a.LIVE,a.GROUP,a.REAL):
            with self.subTest(table=table):
                d=sample()
                d[table].append(dict(d[table][0]))
                with self.assertRaises(lab.Problem):
                    project(d)
        d=sample()
        d[a.OPER][0].pop('ServIndex')
        with self.assertRaises(lab.Problem):
            project(d)

    def test_conflicting_identities_or_lost_rows_rejected(self):
        d=sample()
        rows=inv.topology(d)
        for change in (dict(ip='192.0.2.99'),dict(real='other'),dict(group='empty'),
                       dict(vip='192.0.2.11'),dict(rport=9999),dict(service='unknown')):
            bad=[dict(rows[0],**change),*rows[1:]]
            with self.subTest(change=change),patch.object(inv,'topology',return_value=bad):
                with self.assertRaises(lab.Problem):
                    project(d)
        with patch.object(inv,'topology',return_value=rows[1:]):
            with self.assertRaises(lab.Problem):
                project(d)

    def test_auth_failure_never_runs_adapter(self):
        rec={'status':'failed','events':[dict(result='HTTP_401',http=401,path='test')]}
        with patch.dict(lab.relay.ADAPTERS,{},clear=True):
            with self.assertRaisesRegex(lab.Problem,'HTTP_401'):
                dashboard.web_snapshot(lab,rec)


if __name__=='__main__':
    unittest.main(verbosity=2)
