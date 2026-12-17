"""Use temporary bytes and local fakes only. No managed appliance or real ISO required."""
import contextlib
import io
import json
import hashlib
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "connector"))
import software
from l4_connect import Relay, sign
from vendors import Problem

NAME = 'BIGIP-17.5.1.8-0.0.1.iso'

class Device:
    port,ctx,headers=443,None,{}
    def __init__(self,host):
        self.host=host
    def request(self,path):
        if path=='/mgmt/tm/sys/software/volume':
            return {'items':[dict(active=True,name='HD1.1',product='BIG-IP',version='17.5.1.3')]}
        if path!='/mgmt/tm/sys/software/image':
            raise AssertionError(path)
        return {'items':[dict(name=NAME,product='BIG-IP',version='17.5.1.8',verified='yes')] if self.host in uploaded else []}


uploaded={}
class Connection:
    status=200
    def __init__(self,host,*args,**kwargs):
        self.host=host
    def request(self,method,path,body,headers):
        assert method=='POST' and path.endswith('/software-image-uploads/'+NAME)
        if self.host not in uploaded:
            barrier.wait(timeout=5)
        uploaded.setdefault(self.host,bytearray()).extend(body)
    def getresponse(self):
        return self
    def read(self,n):
        return b'{}'
    def close(self):
        pass


class TestSoftware(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.p=Path(self.tmp.name)/NAME
        self.data=b'abcd'*(software.CHUNK//2+10)
        self.p.write_bytes(self.data)
        self.sha=hashlib.sha256(self.data).hexdigest()
        self.entry=dict(name=NAME,size=len(self.data),sha256=self.sha)
        self.cat={NAME:(self.p,self.entry)}
        uploaded.clear()

    def test_local_approval(self):
        other=self.p.with_name('F5OS-A-1.8.4.iso')
        other.write_bytes(self.data)
        manifest=self.p.with_name(NAME+'.sha256')
        manifest.write_text('b'*64)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(software.scan(self.tmp.name),{})
            manifest.write_text(self.sha+'  '+NAME)
            found=software.scan(self.tmp.name)
        self.assertEqual(list(found.keys()),[NAME])
        self.assertTrue(found[NAME][1]['manifest'])

    def test_changed_file_denied_before_network(self):
        self.p.write_bytes(b'Z'*len(self.data))
        with patch('software.http.client.HTTPSConnection') as conn:
            with self.assertRaisesRegex(Problem,'SHA-256'):
                software.transfer(Device("a"),self.p,self.entry,lambda *a:None)
            conn.assert_not_called()

    def test_control_mode_cannot_upload(self):
        cfg=dict(deviceId="1",host="a",port=443,vendor="F5",secret="e"*64,name="lab")
        r=Relay(cfg,Device("a"),True)
        nonce=r.challenge()
        self.assertFalse(nonce['iso'])
        data=json.dumps(dict(deviceId="1",host="a",port=443,vendor="F5",nonce=nonce['nonce'],jobId="qa",kind="stage",exp=int(time.time())+15,image=self.entry))
        result=r.execute(dict(payload=data,signature=sign(cfg['secret'],'request',data)))
        self.assertFalse(json.loads(result['payload'])['ok'])

    def test_two_targets_in_parallel(self):
        global barrier
        barrier=threading.Barrier(2)
        with patch('software.http.client.HTTPSConnection',Connection):
            relays=[software.Distributor(Device(addr),self.cat,lambda x:dict(proof=x)) for addr in ('tenant','i2600')]
            for r in relays:
                self.assertTrue(r.submit(dict(jobId='job',image=self.entry,kind='stage',until=time.time()+300))['queued'])
            for r in relays:
                for _ in range(650):
                    if r.status('job')['phase']=='done':break
                    time.sleep(.01)
                result=r.status('job')
                self.assertTrue(result['proof']['ok'],result)
                self.assertTrue(result['proof']['verified'])
                self.assertEqual(result['proof']['sha256'],self.sha)
                self.assertEqual(uploaded[r.api.host],self.data)

if __name__=='__main__':
    unittest.main()

