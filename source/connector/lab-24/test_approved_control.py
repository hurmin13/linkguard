"""Offline server/relay tests. The HTTPS client is replaced before opening a session."""
import json
import secrets
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import alteon_ro as a
import approved_control as control
import test_control_policy as t
import test_ro as ro
import unify_lab as lab


class MockDevice(ro.Wire):
    def __init__(self, host, scope='group', enable=0):
        super().__init__(host)
        self.rec, _, self.job = t.fixture(scope, enable)
        self.job['host'] = host
        self.method = None
        self.puts = []
        self.status = 200
        self.discard = False
        self.reply = b'{"response":{"status":"ok"}}'

    def request(self, method, path, headers, body=None):
        self.method = method
        if method == 'GET':
            return super().request(method, path, headers)
        assert method == 'PUT'
        self.puts.append((path,json.loads(body)))
        if not self.discard:
            self.rec,_,_ = t.fixture(self.job['scope'],1-self.job['enabled'])

    def getresponse(self):
        if self.method == 'PUT':
            if not self.status:
                raise TimeoutError()
            return SimpleNamespace(status=self.status,read=lambda size:self.reply)
        key = self.calls[-1].split('/')[-1]
        r = super().getresponse()
        d = self.rec['data']
        obj = {key:d.get(key,[])} if key in a.TABLES else {n:d.get(n,0) for n in a.PROPS[key]}
        r.read = lambda size:json.dumps(obj).encode()
        return r


class RelayTests(unittest.TestCase):
    setUp = ro.Session.setUp
    post = ro.Session.post

    def init(self, scope='group', enable=0, i=0):
        self.h = a.HOSTS[i]
        self.slot = self.m.slots[self.h]
        self.m.approvals = True
        self.w[self.h] = self.device = MockDevice(self.h,scope,enable)
        self.c = self.device.c
        lab.pin_path(self.c).write_text(self.device.pin.hex())
        result = self.slot.enter(dict(self.form,control=True,auto=False))
        self.assertEqual(result,'조회 완료')
        self.assertTrue(self.slot.state()['armed'])
        self.assertIn('/config/'+a.REAL_OPER,self.device.calls)
        result = self.run_job('sync')
        self.assertTrue(result['ok'])
        self.assertTrue(result['writable'])
        self.assertEqual(result['snapshot']['alteon']['control'],control.PROTOCOL)

    def body(self, kind=control.KIND):
        c = self.c
        code, proof = self.post('challenge',dict(deviceId=c['deviceId']))
        self.assertEqual(code,200)
        job = dict(self.device.job if kind != 'sync' else {})
        job.update({k:c[k] for k in ('deviceId','host','port','vendor')})
        job.update(kind=kind,nonce=proof['nonce'],exp=int(time.time())+115,jobId=secrets.token_hex())
        raw = json.dumps(job)
        return dict(payload=raw,deviceId=c['deviceId'],signature=lab.relay.sign(c['secret'],'request',raw))

    def run_job(self,kind=control.KIND):
        code, proof = self.post('execute',self.body(kind))
        self.assertEqual(code,200)
        self.assertTrue(secrets.compare_digest(proof['signature'],
            lab.relay.sign(self.c['secret'],'result',proof['payload'])))
        return json.loads(proof['payload'])

    def test_default_read_only_and_wrong_mode(self):
        self.assertFalse(self.m.approvals)
        for auto, web, flag in [(False,True,False),(True,True,True),(False,False,True)]:
            self.m.approvals=flag
            self.slot.enter(dict(self.form,control=True,auto=auto,web=web))
            self.assertIsNone(self.slot.reader)
        self.slot.enter(self.form)
        self.assertFalse(self.slot.state()['armed'])
        self.assertNotIn('/config/'+a.REAL_OPER,self.w[self.h].calls)

    def test_one_shot_both_scopes_both_hosts(self):
        for scope in ('group','real'):
            for enable in (0,1):
                self.init(scope,enable,enable)
                with patch.object(lab,'confirm',return_value=True) as prompt:
                    res=self.run_job()
                self.assertTrue(res['ok'],res.get('error'))
                self.assertFalse(res['writable'])
                self.assertNotIn('control',res['snapshot']['alteon'])
                self.assertIsNone(self.slot.reader)
                self.assertIsNone(self.slot.bridge)
                self.assertEqual(len(self.device.calls),5*(len(a.PLAN)+1))
                self.assertEqual(prompt.call_count,1)
                self.assertIn(self.h,prompt.call_args.args[0])
                self.assertIn(self.device.job['reason'],prompt.call_args.args[0])
                expected=('/config/'+a.OPER+'/blue/node-a',{'State':2-enable}) if scope=='group' else (
                         '/config/'+a.REAL_OPER+'/node-a',{'Status':2-enable})
                self.assertEqual(self.device.puts,[expected])

    def test_legacy_unsigned_replay_and_cancel(self):
        self.init()
        self.assertEqual(self.post('execute',self.body('change'))[0],403)
        body=self.body()
        self.assertEqual(self.post('execute',dict(body,signature='invalid'))[0],403)
        with patch.object(lab,'confirm',return_value=False):
            code,res=self.post('execute',body)
        self.assertEqual(code,200)
        self.assertFalse(json.loads(res['payload'])['sent'])
        self.assertNotEqual(self.post('execute',body)[0],200)
        self.assertEqual(self.device.puts,[])

    def test_changed_after_confirmation_or_expired(self):
        for drift in ('ha','health','pin','expired'):
            self.init()
            def change(*args):
                d=self.device.rec['data']
                if drift=='ha':
                    d['haSwitchInfoState']='init'
                elif drift=='health':
                    d[a.LIVE][1]['State']=3
                elif drift=='pin':
                    lab.pin_path(self.c).write_text(secrets.token_hex(32))
                else:
                    self.slot.until=0
                return True
            with patch.object(lab,'confirm',side_effect=change):
                res=self.run_job()
            self.assertFalse(res['ok'])
            self.assertFalse(res['sent'])
            self.assertFalse(self.device.puts)

    def test_no_retry_after_401_error_redirect_timeout_or_missing_delta(self):
        for status in (401,403,302,0,200,204):
            self.init()
            self.device.status=status
            self.device.discard=True
            self.device.reply=b'{"response":{"status":"error"}}'
            with patch.object(lab,'confirm',return_value=True):
                res=self.run_job()
            self.assertFalse(res['ok'])
            self.assertTrue(res['sent'])
            self.assertEqual(len(self.device.puts),1)
            self.assertEqual(len(self.device.calls),(5 if status==204 else 4)*(len(a.PLAN)+1))
            self.assertIsNone(self.slot.reader)

    def test_control_get_401_independent_and_no_retry(self):
        self.init()
        self.device.fail=a.REAL_OPER
        self.assertFalse(self.run_job('sync')['ok'])
        self.assertIsNone(self.slot.bridge)
        self.assertFalse(self.device.puts)
        self.assertEqual(self.slot.session,'auth')
        self.init(i=1)
        self.assertTrue(self.slot.state()['armed'])

    def test_operator_cannot_elevate_read_only_bridge(self):
        self.init()
        self.slot.enter(dict(self.form,control=False))
        self.assertEqual(self.post('execute',self.body())[0],403)
        self.assertFalse(self.device.puts)

    def test_optional_operational_query_stays_read_only(self):
        self.init()
        self.m.approvals=False
        self.slot.enter(dict(self.form,control=False,auto=False,realStatus=True))
        res=self.run_job('sync')
        self.assertTrue(res['ok'])
        self.assertFalse(res['writable'])
        self.assertNotIn('control',res['snapshot']['alteon'])
        self.assertEqual(res['snapshot']['members'][0]['operReal'],'ENA')
        self.assertEqual(self.post('execute',self.body())[0],403)
        self.assertFalse(self.device.puts)
