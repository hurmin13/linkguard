"""Only simulated HTTPS and a local ephemeral signed loopback relay."""
import sys,json,secrets,tempfile,unittest,time,threading,http.client
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parent))
import f5_read as f
import bridge_base as base

class Fake:
    def __init__(self):self.calls=[];self.error=None;self.code=401;self.empty=False
    def request(self,method,path,headers):
        assert method=='GET' and f.allowed_path(path)
        self.calls.append(path)
    def close(self):pass
    def getresponse(self):
        path=self.calls[-1]
        status=self.code if path==self.error else 200
        if path==f.NAMES:o=dict(hostname="tenant.example.test")
        elif path==f.VOLUME:o=dict(items=[dict(active=True,version='17.5.1.3',product='BIG-IP',name='HD1.1')])
        elif path.startswith(f.VS+'?'):
            o=dict(items=[dict(fullPath='/Common/VS',destination='/Common/192.0.2.10:443',pool='/Common/pool')])
            if self.empty:o=dict(kind='tm:ltm:virtual:virtualcollectionstate')
        elif '/members?' in path:o=dict(items=[dict(fullPath='/Common/m:443',address='192.0.2.15',session='monitor-enabled',state='up')])
        elif path.startswith(f.POOL+'?'):o=dict(items=[dict(fullPath='/Common/pool',loadBalancingMode='round-robin')])
        elif path.endswith('failover-status'):o={'entries':{'one':{'nestedStats':{'entries':{'status':{'description':'ACTIVE'}}}}}}
        else:o={'entries':{}}
        return SimpleNamespace(status=status,read=lambda size:json.dumps(o).encode())

class Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        p=Path(temp.name)
        self.device=Fake()
        for target,name,value in [(f,'HOME',p),(f,'ROOT',p/'links'),(base,'STORE',p/'pins'),
                (f.Transport,'connection',lambda obj:self.device)]:
            patcher=patch.object(target,name,value);patcher.start();self.addCleanup(patcher.stop)
        f.ROOT.mkdir()
        for i,h in enumerate(f.HOSTS):
            c=dict(name='Test '+str(i),deviceId='fixture'+str(i),vendor='F5',port=443,host=h,
                   origin=base.relay.ORIGIN,secret=secrets.token_hex(32))
            (f.ROOT/('l4-'+c['deviceId']+'.json')).write_text(json.dumps(c),'utf8')
        self.server=base.SoleServer(('127.0.0.1',0),f.Handler)
        self.addCleanup(self.server.server_close)
        self.m=self.server.manager=f.Manager(self.server)
        self.s=self.m.slots[f.HOSTS[0]]
        self.c=self.s.c
    def start(self):
        self.s.enter('mock',secrets.token_hex(8),'')
    def test_no_other_target(self):
        for bad in [dict(host='192.0.2.250'),dict(vendor='Alteon'),dict(port=8443),dict(name='F5OS')]:
            self.assertFalse(f.allowed(dict(self.c,**bad)))
    def test_read_only(self):
        api=f.Transport(self.c)
        api.start('mock',secrets.token_hex());api.deadline=time.monotonic()+10
        for path,method in [(f.VS,'PATCH'),('/mgmt/tm/sys/config','GET'),('https://example.test/','GET'),(f.POOL+'/~Common~..%2Fabc/members','GET'),(f.VS+'?$filter=bad','GET')]:
            with self.assertRaises(f.Abort):api.request(path,method)
        self.assertFalse(self.device.calls)
    def test_scoped(self):
        self.start()
        self.assertTrue(self.s.valid())
        self.assertEqual(len([x for x in self.m.slots.values() if x.valid()]),1)
        self.assertEqual(self.s.hostname,'tenant.example.test')
        saved=json.loads(next((f.HOME/'records'/self.s.host).glob('*.json')).read_text('utf8'))
        snap=saved['snapshot']
        self.assertEqual(snap['software']['version'],'TMOS 17.5.1.3')
        self.assertEqual(snap['haRole'],'Active')
        self.assertEqual(snap['services'][0]['algorithm'],'round-robin')
        self.assertEqual(snap['members'][0]['enabled'],1)
        self.assertNotIn(self.c['secret'],json.dumps(saved))
        self.assertEqual(saved['source'],'PC')
    def test_optional_auth_failure_stops(self):
        for path in [f.NAMES,f.VOLUME,'/mgmt/tm/cm/failover-status','/mgmt/tm/ltm/virtual/stats']:
            self.device.calls=[];self.device.error=path
            self.start()
            self.assertEqual(self.device.calls.count(path),1)
            self.assertEqual(self.device.calls[-1],path)
            self.assertEqual(self.s.phase,'auth')
            self.assertIsNone(self.s.api)
    def test_no_redirect(self):
        self.device.error=f.NAMES;self.device.code=302
        self.start()
        self.assertEqual(self.device.calls,[f.NAMES])
        self.assertFalse(self.s.valid())
    def test_unmapped_empty_collection(self):
        self.device.empty=True;self.start()
        self.assertTrue(self.s.valid())
        self.assertFalse(any('/members?' in c for c in self.device.calls))

    def test_network_projection_and_member_metadata(self):
        def response():
            path=self.device.calls[-1].split('?')[0]
            if path in [v[0]for v in f.NETWORK.values()]:
                row=dict(fullPath='/Common/example',tag=100,address='192.0.2.10/24',
                         vlan='/Common/example',network='default',gw='192.0.2.1',
                         expirationDate=1820034000,ignored='must not persist')
                return SimpleNamespace(status=200,read=lambda n:json.dumps(dict(items=[row])).encode())
            return Fake.getresponse(self.device)
        self.device.getresponse=response
        self.s.enter('mock',secrets.token_hex(8),'',network=True)
        self.assertTrue(self.s.valid())
        snap=self.s.fetch('WEB')['snapshot']
        self.assertNotIn('must not persist',json.dumps(snap))
        self.assertEqual(snap['services'][0]['f5PoolSize'],1)
        self.assertEqual(snap['members'][0]['f5Path'],'/Common/m:443')
        self.assertTrue(snap['members'][0]['f5Ephemeral'])
        self.assertEqual(snap['f5']['network']['vlans']['rows'][0],dict(fullPath='/Common/example',tag='100'))
        self.assertEqual(snap['f5']['network']['certificates']['rows'][0]['expirationDate'],'1820034000')
        self.assertNotIn('control',snap['f5'])
        self.assertFalse(f.allowed_path('/mgmt/tm/sys/file/ssl-key'))
        self.assertFalse(f.allowed_path('/mgmt/tm/sys/file/ssl-cert?$select=other'))

    def test_default_process_does_not_arm(self):
        self.s.enter('mock',secrets.token_hex(8),'',control=True)
        self.assertFalse(self.s.valid())
        self.assertEqual(self.device.calls,[])
    def test_mismatched_certificate_no_login(self):
        base.STORE.mkdir()
        base.pin_path(self.c).write_text(secrets.token_hex(32))
        with patch.object(f.ssl,'get_server_certificate',return_value=f.ssl.DER_cert_to_PEM_cert(b'bad cert')):
            self.start()
        self.assertFalse(self.device.calls);self.assertFalse(self.s.valid())
    def test_signed_web(self):
        def post(path,body):
            conn=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=3)
            try:
                conn.request('POST','/'+path,body=json.dumps(dict(body,deviceId=self.c['deviceId'])),
                    headers={'Origin':base.relay.ORIGIN,'Content-Type':'application/json'})
                r=conn.getresponse();return r.status,json.loads(r.read())
            finally:conn.close()
        threading.Thread(target=self.server.serve_forever,daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.assertTrue(base.check_port(self.server))
        self.start()
        code,st=post('lab-state',{})
        self.assertEqual((code,st['mode'],st['phase'],st['writable']),(200,'web','web',False))
        ch=post('challenge',{})[1]
        self.assertFalse(ch['writable'])
        def req(kind):
            j={k:self.c[k]for k in ('host','port','vendor','deviceId')}
            j.update(exp=int(time.time()+80),jobId='fixture',nonce=ch['nonce'],kind=kind)
            raw=json.dumps(j)
            return dict(payload=raw,signature=base.relay.sign(self.c['secret'],'request',raw))
        for kind in ['change','alteon-change-v1','stage','capture','ucs']:
            self.assertEqual(post('execute',req(kind))[0],403)
        job=req('sync')
        self.assertEqual(post('execute',dict(job,signature='bad'))[0],403)
        code,res=post('execute',job)
        self.assertEqual(code,200)
        self.assertTrue(secrets.compare_digest(base.relay.sign(self.c['secret'],'result',res['payload']),res['signature']))
        data=json.loads(res['payload']);self.assertTrue(data['ok']);self.assertFalse(data['writable'])
        self.assertEqual(post('execute',job)[0],403)
        self.s.stop()
        self.assertEqual(post('challenge',{})[0],404)

if __name__=='__main__':unittest.main()
