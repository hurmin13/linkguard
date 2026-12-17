"""Signed local relay to a synthetic BIG-IP. No device, real pin, dialog or external socket."""
from hashlib import sha256
import http.client
import json
from pathlib import Path
import secrets
import socket
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import test_f5_read as support
import f5_approved as approved


base, f = support.base, support.f
LEAF = b'synthetic public test fixture'
PIN = sha256(LEAF).digest()
POOL = '/Common/test'
MEMBER = '/Common/server-a:8080'
PATH = '/mgmt/tm/ltm/pool/~Common~test/members/~Common~server-a:8080'
TRANSPORT_CONNECTION = f.Transport.connection


class Synthetic:
    """Emulates both GET collections and one session PATCH. Never records headers."""
    def __init__(self):
        self.leaf = LEAF
        self.sock = SimpleNamespace(getpeercert=lambda binary_form: self.leaf)
        self.calls = []
        self.patches = []
        self.session = 'monitor-enabled'
        self.health = 'up'
        self.monitor = '/Common/http'
        self.backup = 'up'
        self.patch_status = 200
        self.patch_reply = None
        self.normalized = False
        self.apply = True
        self.failed_get = None
        self.post_auth_error = False
        self.timeout = False
        self.policy = False

    def connect(self):
        pass

    def close(self):
        pass

    def request(self, method, path, body=None, headers=None):
        if not headers or not headers.get('Authorization', '').startswith('Basic '):
            raise AssertionError('missing synthetic auth')
        self.calls.append((method, path))
        if method == 'PATCH':
            self.patches.append((path, json.loads(body)))
        elif method != 'GET' or not f.allowed_path(path) or body is not None:
            raise AssertionError('unexpected method or path')

    def getresponse(self):
        method, path = self.calls[-1]
        status = 200
        if method == 'PATCH':
            if self.timeout:
                raise TimeoutError()
            status = self.patch_status
            session = self.patches[-1][1]['session']
            if self.apply and status in (200, 204):
                self.session = session
                if self.normalized and session == 'user-enabled':
                    self.session = session = 'monitor-enabled'
            obj = self.patch_reply if self.patch_reply is not None else dict(fullPath=MEMBER, session=session)
        elif path == self.failed_get or (self.patches and self.post_auth_error):
            status, obj = 401, {}
        elif path == f.NAMES:
            obj = dict(hostname='synthetic.test')
        elif path == f.VOLUME:
            obj = dict(items=[dict(active=True, version='17.5.1.3', product='BIG-IP', name='HD1.1')])
        elif path.endswith('/failover-status'):
            obj = {'entries': {'item': {'nestedStats': {'entries': {'status': {'description': 'ACTIVE'}}}}}}
        elif path.startswith(f.VS + '?'):
            obj = dict(items=[
                dict(fullPath='/Common/vs'+str(i), destination=f'/Common/192.0.2.{i}:443',
                     pool=POOL, rules=['/Common/rule'] if self.policy and i == 2 else [],
                     policiesReference=dict(items=[])) for i in (1, 2)])
        elif path.startswith(f.POOL + '?'):
            obj = dict(items=[dict(fullPath=POOL, loadBalancingMode='round-robin', monitor=self.monitor)])
        elif '/members?' in path:
            obj = dict(items=[
                dict(fullPath=MEMBER, address='192.0.2.20', session=self.session,
                     ephemeral=False, state=self.health),
                dict(fullPath='/Common/server-b:8080', address='192.0.2.21',
                     session='user-enabled', ephemeral='false', state=self.backup)])
        else:
            obj = {'entries': {}}
        return SimpleNamespace(status=status, read=lambda limit: json.dumps(obj).encode()[:limit])


class ApprovalTests(unittest.TestCase):
    def _mock(self, obj, field, replacement):
        patcher = patch.object(obj, field, replacement)
        result = patcher.start()
        self.addCleanup(patcher.stop)
        return result

    def setUp(self):
        # Replace all device addresses *before* the common setup constructs its registry.
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self._mock(base, 'BASE', Path(temp.name))
        self._mock(f, 'HOSTS', tuple(f'192.0.2.{i}' for i in range(101, 105)))
        self._mock(base.relay, 'ORIGIN', 'https://synthetic.example.test')
        self._mock(base, 'stage', lambda *args: None)
        self.dialog = self._mock(approved, 'confirm', Mock(return_value=True))
        self._mock(approved.subprocess, 'run', Mock(side_effect=AssertionError('no subprocess')))
        self.pin = self._mock(f, 'saved_pin', Mock(return_value=PIN))
        self._mock(f.ssl, 'get_server_certificate', Mock(return_value=f.ssl.DER_cert_to_PEM_cert(LEAF)))
        self._mock(f.ssl, 'SSLContext', Mock(side_effect=lambda *a: Mock(verify_flags=0)))
        self._mock(f.ssl, 'create_default_context', Mock(side_effect=lambda **kw: Mock(
            verify_mode=f.ssl.CERT_REQUIRED, check_hostname=True)))
        self.device = Synthetic()
        self._mock(http.client, 'HTTPSConnection', lambda *a, **kw: self.device)
        create_connection = socket.create_connection

        def loopback_only(address, *args, **kwargs):
            if address != ('127.0.0.1', self.server.server_port):
                raise AssertionError('external network forbidden')
            return create_connection(address, *args, **kwargs)

        self._mock(socket, 'create_connection', loopback_only)
        support.Tests.setUp(self)
        self.device = Synthetic()
        # Exercise the real per-connection pin checks against synthetic TLS only.
        self._mock(f.Transport, 'connection', TRANSPORT_CONNECTION)
        thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': .01}, daemon=True)
        thread.start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.s.stop)

    def post(self, route, data=None, origin=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)
        try:
            body = {'deviceId': self.c['deviceId'], **(data or {})}
            conn.request('POST', '/'+route, body=json.dumps(body),
                         headers={'Origin': origin or base.relay.ORIGIN, 'Content-Type': 'application/json'})
            r = conn.getresponse()
            return r.status, json.loads(r.read())
        finally:
            conn.close()

    def signed(self, kind, **payload):
        status, ch = self.post('challenge')
        self.assertEqual(status, 200)
        job = {k: self.c[k] for k in ('host', 'port', 'deviceId', 'vendor')}
        job.update(kind=kind, nonce=ch['nonce'], exp=int(time.time())+90, jobId=secrets.token_hex(8))
        job.update(payload)
        raw = json.dumps(job)
        return dict(payload=raw, signature=base.relay.sign(self.c['secret'], 'request', raw))

    def execute(self, wrapper):
        code, reply = self.post('execute', wrapper)
        self.assertEqual(code, 200)
        expected = base.relay.sign(self.c['secret'], 'result', reply['payload'])
        self.assertTrue(secrets.compare_digest(expected, reply['signature']))
        result = json.loads(reply['payload'])
        self.assertEqual(result['jobId'], json.loads(wrapper['payload'])['jobId'])
        return result

    def enter(self, control=True):
        self.s.enter('synthetic', secrets.token_hex(8), '', control=control)

    def arm(self):
        self.m.approvals = True
        self.enter()
        self.assertTrue(self.s.valid())
        self.assertFalse(self.post('challenge')[1]['writable'])
        data = self.execute(self.signed('sync'))
        self.assertTrue(data['ok'])
        self.assertTrue(data['writable'])
        self.assertTrue(self.post('challenge')[1]['writable'])
        snap = data['snapshot']
        m = snap['members'][0]
        self.assertEqual(m['f5Path'], MEMBER)
        self.assertEqual(len(snap['services']), 2)
        self.assertEqual(snap['services'][0]['f5Monitor'], self.device.monitor)
        self.change = dict(service=m['serviceId'], member=m['id'], pool=POOL, fullPath=m['f5Path'],
                           ip=m['ip'], realPort=m['port'], expected=m['enabled'], enabled=1-m['enabled'],
                           affected=sorted(s['id'] for s in snap['services']), actor='tester',
                           reason='합성 테스트', revision=5)
        return self.signed(approved.KIND, **self.change)

    def closed(self):
        self.assertIsNone(self.s.api)
        self.assertIsNone(self.s.bridge)
        self.assertFalse(self.s.valid())
        self.assertEqual(self.post('challenge')[0], 404)

    def no_send(self, wrapper, dialogs=0):
        data = self.execute(wrapper)
        self.assertFalse(data['ok'])
        self.assertFalse(data['sent'])
        self.assertFalse(self.device.patches)
        self.assertEqual(self.dialog.call_count, dialogs)
        self.closed()

    def unconfirmed(self, wrapper):
        data = self.execute(wrapper)
        self.assertFalse(data['ok'])
        self.assertTrue(data['sent'])
        self.assertIn('미확인', data['error'])
        self.assertEqual(len(self.device.patches), 1)
        self.dialog.assert_called_once()
        self.closed()
        return data

    def test_read_only_handler_and_manager(self):
        self.enter()
        self.assertFalse(self.s.valid())
        self.assertFalse(self.device.calls)
        self.enter(control=False)
        self.assertTrue(self.s.valid())
        for kind in (approved.KIND, 'change', 'stage', 'ucs'):
            self.assertEqual(self.post('execute', self.signed(kind))[0], 403)
        self.assertFalse(self.execute(self.signed('sync'))['writable'])
        self.assertFalse(self.device.patches)
        self.dialog.assert_not_called()

    def test_control_requires_pin_and_previous_web_snapshot(self):
        self.m.approvals = True
        self.pin.return_value = None
        self.enter()
        self.assertFalse(self.s.valid())
        self.assertFalse(self.device.calls)
        self.pin.return_value = PIN
        self.enter()
        self.no_send(self.signed(approved.KIND))

    def test_origin_signature_expiry_device_and_reuse(self):
        self.m.approvals = True
        self.enter()
        self.assertEqual(self.post('challenge', origin='https://other.invalid')[0], 403)
        for invalid in (dict(deviceId='other'), dict(vendor='other'), dict(port=8443),
                        dict(host='192.0.2.200'), dict(exp=int(time.time()-5)), dict(exp=int(time.time()+300))):
            self.assertEqual(self.post('execute', self.signed('sync', **invalid))[0], 403)
        sync = self.signed('sync')
        self.assertEqual(self.post('execute', dict(sync, signature='invalid'))[0], 403)
        self.assertTrue(self.execute(sync)['ok'])
        self.assertEqual(self.post('execute', sync)[0], 403)
        self.assertFalse(self.device.patches)
        self.dialog.assert_not_called()

    def test_missing_shared_service_is_refused(self):
        self.arm()
        self.change['affected'] = [self.change['service']]
        self.no_send(self.signed(approved.KIND, **self.change))

    def test_permission_revoked_before_send(self):
        wrapper = self.arm()
        self.m.approvals = False
        self.assertEqual(self.post('execute', wrapper)[0], 403)
        self.dialog.assert_not_called()
        self.assertFalse(self.device.patches)

    def test_declined_approval_is_consumed(self):
        wrapper = self.arm()
        self.dialog.return_value = False
        self.no_send(wrapper, 1)
        self.assertEqual(self.post('execute', wrapper)[0], 404)

    def test_monitor_drift_requires_fresh_confirmation(self):
        wrapper = self.arm()
        self.device.monitor = '/Common/https'
        self.no_send(wrapper)

    def test_policy_on_shared_alias_blocks_change(self):
        wrapper = self.arm()
        self.device.policy = True
        self.no_send(wrapper)

    def test_last_healthy_backup_lost_after_dialog(self):
        wrapper = self.arm()
        self.dialog.side_effect = lambda *_: setattr(self.device, 'backup', 'down') or True
        self.no_send(wrapper, 1)

    def test_expiry_while_awaiting_operator(self):
        wrapper = self.arm()
        self.dialog.side_effect = lambda *_: setattr(self.s, 'until', 0) or True
        self.no_send(wrapper, 1)

    def test_changed_saved_pin_before_dialog(self):
        wrapper = self.arm()
        self.pin.return_value = sha256(b'other fixture').digest()
        self.no_send(wrapper)

    def test_changed_leaf_after_confirmation_no_credentials_sent(self):
        wrapper = self.arm()
        counts = []
        def changed(*args):
            counts.append(len(self.device.calls))
            self.device.leaf = b'changed certificate'
            return True
        self.dialog.side_effect = changed
        self.no_send(wrapper, 1)
        self.assertEqual(counts, [len(self.device.calls)])

    def test_get_401_immediately_stops(self):
        wrapper = self.arm()
        count = len(self.device.calls)
        self.device.failed_get = f.NAMES
        self.no_send(wrapper)
        self.assertEqual(self.device.calls[count:], [('GET', f.NAMES)])

    def test_patch_401_not_retried(self):
        wrapper = self.arm()
        self.device.patch_status = 401
        r = self.unconfirmed(wrapper)
        self.assertIn('401', r['error'])
        self.assertEqual(self.device.calls[-1], ('PATCH', PATH))

    def test_patch_timeout_not_retried(self):
        wrapper = self.arm()
        self.device.timeout = True
        self.unconfirmed(wrapper)
        self.assertEqual(self.device.calls[-1], ('PATCH', PATH))

    def test_mismatched_patch_response_unknown(self):
        wrapper = self.arm()
        self.device.patch_reply = dict(session='user-disabled', fullPath='/Common/other:8080')
        self.unconfirmed(wrapper)

    def test_unmodified_readback_not_success(self):
        wrapper = self.arm()
        self.device.apply = False
        self.unconfirmed(wrapper)
        self.assertEqual(self.device.calls[-1][0], 'GET')

    def test_readback_401_no_second_request(self):
        wrapper = self.arm()
        self.device.post_auth_error = True
        self.unconfirmed(wrapper)
        self.assertEqual(self.device.calls[-2:], [('PATCH', PATH), ('GET', f.NAMES)])

    def success(self, session):
        wrapper = self.arm()
        replay = self.signed(approved.KIND, **self.change)
        result = self.execute(wrapper)
        self.assertTrue(result['ok'])
        self.assertTrue(result['sent'])
        self.assertFalse(result['writable'])
        self.assertEqual(self.device.patches, [(PATH, {'session': session})])
        self.assertEqual([m['f5Session'] for m in result['snapshot']['members']
                          if m['f5Path'] == MEMBER], [session, session])
        self.assertEqual(self.device.calls.count(('GET', f.NAMES)), 5)
        self.assertEqual(self.device.calls[-1][0], 'GET')
        self.assertEqual(self.post('execute', wrapper)[0], 404)
        self.assertEqual(self.post('execute', replay)[0], 404)
        self.dialog.assert_called_once()
        self.closed()

    def test_single_approved_dis(self):
        self.success('user-disabled')

    def test_single_approved_ena_204(self):
        self.device.session = 'user-disabled'
        self.device.health = 'unknown'
        self.device.patch_status = 204
        self.success('user-enabled')

    def test_normalized_ena_preserves_device_report(self):
        self.device.session = 'user-disabled'
        self.device.health = 'down'
        self.device.normalized = True
        result = self.execute(self.arm())
        self.assertTrue(result['ok'])
        self.assertEqual(self.dialog.call_args.args[2], 'ENA')
        self.assertEqual(self.device.patches, [(PATH, {'session':'user-enabled'})])
        changed = [m for m in result['snapshot']['members'] if m['f5Path']==MEMBER]
        self.assertEqual([(m['f5Session'],m['enabled'],m['health']) for m in changed],
                         [('monitor-enabled',1,'down')]*2)
        self.closed()

    def test_refuse_wrong_path_in_normalized_response(self):
        self.device.session = 'user-disabled'
        self.device.patch_reply = dict(session='monitor-enabled',fullPath='/Common/other:8080')
        self.unconfirmed(self.arm())

    def test_refuse_dis_reply_that_still_reports_ena(self):
        self.device.patch_reply = dict(session='monitor-enabled',fullPath=MEMBER)
        self.unconfirmed(self.arm())
        self.assertEqual(self.dialog.call_args.args[2], 'DIS')

    def test_normalized_response_cannot_replace_readback(self):
        self.device.session = 'user-disabled'
        self.device.patch_reply = dict(session='monitor-enabled',fullPath=MEMBER)
        self.device.apply = False
        self.unconfirmed(self.arm())
        self.assertEqual(self.device.calls[-1][0], 'GET')


class ManualApproval(unittest.TestCase):
    def test_confirm_rejects_wrong_command_or_missing_explicit_success(self):
        with patch.object(approved.subprocess, 'run') as runner:
            for action, timeout in [('DIS',4),('ENA',46),('unknown',10)]:
                self.assertFalse(approved.confirm('test', timeout, action))
            runner.assert_not_called()
            for code, output in [(1,'APPROVED'),(0,'REJECTED'),(0,''),(0,'APPROVED NO')]:
                runner.return_value=SimpleNamespace(returncode=code,stdout=output)
                self.assertFalse(approved.confirm('test',45,'ENA'))
            runner.return_value=SimpleNamespace(returncode=0,stdout='APPROVED\n')
            self.assertTrue(approved.confirm('test',45,'ENA'))
            self.assertEqual(runner.call_args.args[0][-2:],['44','ENA'])
            runner.side_effect=approved.subprocess.TimeoutExpired('test',45)
            self.assertFalse(approved.confirm('test',45,'DIS'))

    def test_dialog_source_compiles(self):
        compile(approved._DIALOG,'confirmation','exec')

    def test_only_manual_consent_before_expiry_can_succeed(self):
        import sys
        import io
        for mode in ('idle','early','cancel','expired','confirm'):
            with self.subTest(mode=mode):
                gui=Mock()
                window=gui.Tk.return_value
                window.winfo_screenwidth.return_value=1280
                window.winfo_screenheight.return_value=800
                window.winfo_reqwidth.return_value=600
                window.winfo_reqheight.return_value=400
                now=[0.0]
                def events():
                    cancel,yes=[call.kwargs['command'] for call in gui.Button.call_args_list]
                    self.assertEqual(gui.Button.call_args_list[1].kwargs['state'],'disabled')
                    window.attributes.assert_called_once_with('-topmost',True)
                    if mode=='idle':return
                    if mode=='early':return yes()
                    now[0]=1.0
                    next(c.args[1] for c in window.after.call_args_list if c.args[0]==1000)()
                    if mode=='cancel':return cancel()
                    if mode=='expired':now[0]=45.0
                    yes()
                window.mainloop.side_effect=events
                output=io.StringIO()
                with patch.dict(sys.modules,{'tkinter':gui}), patch.object(sys,'argv',['-c','44','DIS']), \
                        patch.object(sys,'stdin',io.StringIO('test')),patch.object(sys,'stdout',output), \
                        patch.object(time,'monotonic',side_effect=lambda:now[0]):
                    exec(approved._DIALOG, {})
                self.assertEqual(output.getvalue().strip(),'APPROVED' if mode=='confirm' else 'REJECTED')


if __name__ == '__main__':
    unittest.main()
