"""No network except loopback. Credential and pin fixtures are generated in memory."""
import sys,time,json,os,tempfile,secrets,threading,http.client,contextlib,io,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import alteon_ro as a
import inventory as inv
import dashboard as b
import unify_lab as lab
from simulation import Sandbox,Refused

def config(host):
    return dict(host=host,port=443,origin=lab.relay.ORIGIN,deviceId='fixture_'+host.replace('.', '_'),
                vendor='Alteon',name='fixture',secret=secrets.token_hex(32))

class Wire:
    def __init__(self,host,fail=None,code=401):
        self.c=config(host)
        self.pin=secrets.token_bytes(32)
        self.fail=fail
        self.code=code
        self.calls=[]
        self.connections=0
    def conn(self):
        self.connections+=1
        return self
    def request(self,method,path,headers):
        assert method=='GET' and path in a.PATHS and headers['Authorization'].startswith('Basic ')
        self.calls.append(path)
    def getresponse(self):
        key=self.calls[-1].split('/')[-1]
        status=self.code if key==self.fail else 200
        data={key:[]} if key in a.TABLES else {n:0 for n in a.PROPS[key]}
        return SimpleNamespace(status=status,read=lambda size:json.dumps(data).encode(),
            getheader=lambda name:'Basic realm="private"',will_close=False)
    def close(self):
        pass

def reader(wire):
    return a.Reader(wire,'fixture',secrets.token_urlsafe(16))

class RO(unittest.TestCase):
    def test_scope(self):
        for c in [dict(config(a.HOSTS[0]),vendor='F5'),config('192.0.2.1'),dict(config(a.HOSTS[0]),port=8443)]:
            self.assertFalse(a.allowed(c))
            with self.assertRaises(a.Block): a.tls(lab,c)
    def test_no_write_or_arbitrary_path(self):
        w=Wire(a.HOSTS[0])
        with self.assertRaises(a.Block): reader(w).read('?action=apply')
        with self.assertRaises(lab.StopDevice): lab.Client.request(w,'/config/'+a.OPER,'PUT',{})
        self.assertFalse(w.calls)
    def test_pin_mismatch(self):
        with self.assertRaises(lab.StopDevice): lab.check_pin(b'wrong',secrets.token_bytes(32))
    def test_stops_first_401(self):
        w=Wire(a.HOSTS[1],a.VIRTUAL)
        r=reader(w)
        got=r.collect()
        self.assertEqual(len(w.calls),1)
        self.assertIsNone(r.auth)
        self.assertEqual(got['events'][0]['challenge'],'basic')
        self.assertNotIn('realm',json.dumps(got))
        with self.assertRaises(a.Block): r.collect()
        self.assertEqual(len(w.calls),1)
    def test_stops_optional_401(self):
        w=Wire(a.HOSTS[1],a.LIVE)
        rec=reader(w).collect()
        self.assertEqual(len(w.calls),5)
        self.assertEqual(rec['status'],'failed')
        self.assertTrue(rec['events'][-1]['path'].endswith(a.LIVE))
        with self.assertRaisesRegex(lab.Problem,'HTTP_401'): b.web_snapshot(lab,rec)
    def test_no_follow_redirect_or_login_retry(self):
        for code in (302,403,429,500):
            w=Wire(a.HOSTS[1],a.SERVICE,code)
            r=reader(w)
            self.assertEqual(r.collect()['status'],'failed')
            self.assertTrue(r.fatal)
            self.assertEqual(len(w.calls),2)
    def test_reuse(self):
        w=Wire(a.HOSTS[0])
        r=reader(w)
        self.assertEqual(r.collect()['status'],'ok')
        self.assertEqual((len(w.calls),w.connections),(18,1))
    def test_partial(self):
        rec=reader(Wire(a.HOSTS[0],a.CERT,404)).collect()
        self.assertEqual(rec['status'],'partial')
        self.assertNotIn(a.CERT,rec['data'])
    def test_projection(self):
        obj=a.project(a.CERT,{a.CERT:[dict(ID='cert',Extra='forbidden',Expirty='')]})
        self.assertNotIn('forbidden',str(obj))
        self.assertIsNone(a.safe_value('-----BEGIN PRIVATE KEY-----'))
        with self.assertRaises(a.Block): a.project(a.GROUP,{'status':'error'})
    def test_ha(self):
        d={'haSwitchInfoState':'active','vrrpInfoHAState':'ACTIVE',a.VRRP:[{'State':2}]}
        self.assertEqual(inv.role(d),'Active')
        d[a.VRRP].append({'State':3})
        self.assertEqual(inv.role(d),inv.U)
        self.assertEqual(inv.role({'agFormFactor':'Standalone'}),inv.U)
        self.assertEqual(inv.role({'haSwitchInfoState':'init','vrrpInfoHAState':'NONE'}),inv.U)
    def test_no_unmeasured_values(self):
        self.assertIsNone(inv.memory({}))
        self.assertEqual(inv.memory({'mpMemStatsFree':60,'mpMemStatsTotal':100}),40)
        self.assertTrue(inv.diff({},{})['missing'])
        self.assertEqual(inv.topology({a.SERVICE:[{'Index':1}]})[0]['health'],inv.U)
    def test_exercises(self):
        with contextlib.redirect_stdout(io.StringIO()):
            lab.exercise('Alteon')
            lab.exercise('F5')

class Session(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder=Path(tmp.name)
        self.w={h:Wire(h) for h in a.HOSTS}
        def pinpath(c):
            return folder/(c['host']+'.sha256')
        for w in self.w.values():
            pinpath(w.c).write_text(w.pin.hex())
        for p in (patch.object(a,'HOME',folder),patch.object(lab,'pin_path',pinpath),
                  patch.object(a,'registry',lambda _:({h:w.c for h,w in self.w.items()},[])),
                  patch.object(a,'tls',lambda _,c:self.w[c['host']])):
            p.start()
            self.addCleanup(p.stop)
        server=lab.SoleServer(('127.0.0.1',0),b.handler(lab))
        self.addCleanup(server.server_close)
        self.server=server
        self.m=server.manager=b.Manager(lab,server)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.shutdown)
        self.h=a.HOSTS[0]
        self.slot=self.m.slots[self.h]
        self.form=dict(user='fixture',password=secrets.token_hex(),web=True,auto=True)
    def post(self,path,data,origin=None,token=''):
        conn=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=3)
        try:
            conn.request('POST','/'+path,body=json.dumps(data),headers={
                'Origin':origin or lab.relay.ORIGIN,'Content-Type':'application/json','X-L4-Local':token})
            r=conn.getresponse()
            return r.status,json.loads(r.read())
        finally:
            conn.close()
    def test_exclusive(self):
        with a.exclusive(self.h):
            with self.assertRaisesRegex(a.Block,'BUSY'):
                with a.exclusive(self.h):
                    pass
            with a.exclusive(a.HOSTS[1]):
                pass
    def test_port(self):
        self.assertTrue(lab.check_port(self.server))
        with self.assertRaises(OSError):
            lab.SoleServer(self.server.server_address,b.handler(lab))
    def test_local_protection(self):
        origin='http://127.0.0.1:'+str(self.server.server_port)
        self.assertEqual(self.post('local',{'op':'status'},origin)[0],403)
        self.assertEqual(self.post('local',{'op':'status'},lab.relay.ORIGIN,self.m.token)[0],403)
        self.assertEqual(self.post('local',{'op':'status'},origin,self.m.token)[0],200)
    def test_independent_batch_and_pause(self):
        self.w[a.HOSTS[1]].fail=a.SERVICE
        self.m.handle(dict(op='collect',forms={h:self.form for h in a.HOSTS}))
        other=self.m.slots[a.HOSTS[1]]
        self.assertTrue(self.slot.valid())
        self.assertFalse(other.valid())
        other.tick()
        self.assertEqual(len(self.w[a.HOSTS[1]].calls),2)
        self.assertNotIn(self.form['password'],json.dumps(self.m.handle(dict(op='status'))))
        for f in a.HOME.rglob('*.json*'):
            text=f.read_text('utf8')
            self.assertNotIn(self.form['password'],text)
            self.assertNotIn(self.w[self.h].c['secret'],text)
            self.assertNotIn('Authorization',text)
    def test_status_without_authentication(self):
        data={'deviceId':self.w[self.h].c['deviceId']}
        self.assertEqual(self.post('lab-state',data,'https://invalid.example')[0],403)
        self.assertEqual(self.post('lab-state',data)[1]['mode'],'pc')
        self.assertFalse(self.w[self.h].calls)
        self.slot.enter(self.form)
        self.assertEqual(self.post('lab-state',data)[1]['mode'],'web')
        self.slot.until=0
        self.slot.tick()
        self.assertIsNone(self.slot.reader)
        self.assertEqual(self.post('lab-state',data)[1]['mode'],'pc')
    def test_schedule(self):
        self.slot.enter(self.form)
        self.slot.due=1
        self.w[self.h].fail=a.VIRTUAL
        self.slot.tick()
        self.slot.tick()
        self.assertEqual(len(self.w[self.h].calls),19)
        self.assertFalse(self.slot.due)
        self.assertFalse(self.slot.bridge)
    def test_signed_sync_replay_and_change(self):
        self.slot.enter(self.form)
        c=self.w[self.h].c
        did=c['deviceId']
        status,challenge=self.post('challenge',dict(deviceId=did))
        self.assertEqual(status,200)
        nonce=challenge['nonce']
        job={k:c[k] for k in ('host','port','vendor','deviceId')}
        job.update(nonce=nonce,kind='sync',exp=int(time.time())+110,jobId='qa')
        payload=json.dumps(job)
        env=dict(deviceId=did,payload=payload,signature=lab.relay.sign(c['secret'],'request',payload))
        status,result=self.post('execute',env)
        self.assertEqual(status,200)
        self.assertTrue(json.loads(result['payload'])['ok'])
        self.assertEqual(self.post('execute',env)[0],403)
        env['payload']=json.dumps(dict(job,kind='change'))
        env['signature']=lab.relay.sign(c['secret'],'request',env['payload'])
        self.assertEqual(self.post('execute',env)[0],403)
        self.assertEqual(len(self.w[self.h].calls),36)

class Policy(unittest.TestCase):
    def setUp(self):
        rows=[dict(service=s,group=g,real=r,ip='192.0.2.'+r,rport=443,admin='ENA',
                    realAdmin='ENA',health='up',groupRuntime='running')
                for s,g in [('a','pool'),('b','pool'),('c','other')] for r in ('1','2')]
        self.sim=Sandbox('fixture','Active',rows,{'ops':{('fixture',s,k) for s in 'abc' for k in ('admin','realAdmin')}})
    def test_group_impact_and_history(self):
        p=self.sim.plan('ops','1','DIS','정기 점검','pool')
        self.assertEqual(p['services'],['a','b'])
        with self.assertRaises(Refused): self.sim.apply_mock(p,['a'])
        result=self.sim.apply_mock(p,['a','b'])
        self.assertEqual(result['readback'],p['after'])
        self.assertEqual(self.sim.links[-2]['admin'],'ENA')
        with self.assertRaises(Refused): self.sim.plan('ops','2','DIS','안전 시험','pool')
        with self.assertRaises(Refused): self.sim.apply_mock(p,['a','b'])
        self.assertEqual(len(self.sim.history),1)
    def test_global(self):
        for state in ('DIS','ENA'):
            p=self.sim.plan('ops','1',state,'정기 점검')
            self.assertEqual(p['services'],list('abc'))
            self.sim.apply_mock(p,'abc')
        self.assertEqual(len(self.sim.history),2)
    def test_role_reason_and_scope(self):
        for role in ('Standby','미확인'):
            self.sim.role=role
            with self.assertRaises(Refused): self.sim.plan('ops','1','DIS','사유')
        self.sim.role='Active'
        for args in [('ops','1','DIS',''),('viewer','1','DIS','사유')]:
            with self.assertRaises(Refused): self.sim.plan(*args)
        self.sim.grants['ops'].remove(('fixture','b','realAdmin'))
        with self.assertRaises(Refused): self.sim.plan('ops','1','DIS','정기 점검')

if __name__=='__main__':
    unittest.main(verbosity=2)

