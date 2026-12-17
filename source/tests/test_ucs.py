"""Exercise real TLS, pinned SSH and SFTP on loopback. Only synthetic archive bytes."""
import io
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import paramiko
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'connector'))
from vendors import HTTPS, Problem
from ucs import Vault,BigIP,KST,next_run,receive


class Login(paramiko.ServerInterface):
    def check_auth_password(self,user,pwd):
        return paramiko.AUTH_SUCCESSFUL if (user,pwd)==('lab',password) else paramiko.AUTH_FAILED
    def get_allowed_auths(self,user):
        return 'password'
    def check_channel_request(self,kind,chanid):
        return paramiko.OPEN_SUCCEEDED if kind=='session' else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


class Directory(paramiko.SFTPServerInterface):
    def stat(self,path):
        if path=='/var/local/ucs':
            return paramiko.SFTPAttributes.from_stat(remote.stat())
        if not path.startswith('/var/local/ucs/l4u_'):
            return paramiko.SFTP_PERMISSION_DENIED
        f=remote/Path(path).name
        if not f.exists():return paramiko.SFTP_NO_SUCH_FILE
        return paramiko.SFTPAttributes.from_stat(f.stat())
    lstat=stat
    def open(self,path,flags,attr):
        if flags!=os.O_RDONLY or not path.startswith('/var/local/ucs/l4u_'):
            return paramiko.SFTP_PERMISSION_DENIED
        h=paramiko.SFTPHandle(flags)
        h.readfile=(remote/Path(path).name).open('rb')
        return h
    def remove(self,path):
        if not path.startswith('/var/local/ucs/l4u_') or deny_cleanup:
            return paramiko.SFTP_PERMISSION_DENIED
        (remote/Path(path).name).unlink()
        return paramiko.SFTP_OK


class Device(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_POST(self):
        body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        assert self.path=='/mgmt/tm/sys' and body['command']=='save'
        assert body['options'][1]=={'passphrase':phrase}
        name=body['options'][0]['ucs']
        assert Path(name).name==name and name.startswith('l4u_') and name.endswith('.ucs')
        (remote/name).write_bytes(archive)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())


def finished(vault):
    for _ in range(500):
        result=vault.command({'op':'status'})
        if result['phase']=='idle':return result
        time.sleep(.02)
    raise AssertionError('job did not finish: '+vault.phase)


class Backup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global remote,password,phrase
        cls.tmp=tempfile.TemporaryDirectory()
        cls.base=base=Path(cls.tmp.name)
        remote=base/'device'
        remote.mkdir()
        phrase=secrets.token_hex(16)
        password=secrets.token_hex(12)
        ca=str(base/'test.crt')
        key=str(base/'test.key')
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',ca,'-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1'],check=True,stderr=subprocess.DEVNULL)
        cls.server=ThreadingHTTPServer(('127.0.0.1',0),Device)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(ca,key)
        cls.server.socket=tls.wrap_socket(cls.server.socket,server_side=True)
        threading.Thread(target=cls.server.serve_forever,daemon=True).start()
        cls.config=dict(deviceId="id1",name="F5-Tenant/1",vendor="F5",host="127.0.0.1",port=cls.server.server_port,caFile=ca,secret=secrets.token_hex(32))
        cls.listen=socket.socket()
        cls.listen.bind(('127.0.0.1',0))
        cls.listen.listen(5)
        sshkey=paramiko.RSAKey.generate(2048)
        cls.port=cls.listen.getsockname()[1]
        cls.hosts=base/'known_hosts'
        cls.hosts.write_text(f'[127.0.0.1]:{cls.port} {sshkey.get_name()} {sshkey.get_base64()}\n')
        def serve():
            while True:
                try:c,_=cls.listen.accept()
                except OSError:return
                conn=paramiko.Transport(c)
                conn.add_server_key(sshkey)
                conn.set_subsystem_handler("sftp",paramiko.SFTPServer,Directory)
                conn.start_server(event=threading.Event(),server=Login())
        threading.Thread(target=serve,daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.listen.close()
        cls.tmp.cleanup()

    def setUp(self):
        global archive,deny_cleanup
        archive=b'Salted__'+os.urandom(550000)
        deny_cleanup=False
        for f in remote.iterdir():f.unlink()
        (remote/'preexisting.ucs').write_bytes(b'must stay')
        self.src=BigIP(HTTPS(self.config,'lab',password),'lab',password,phrase,self.hosts,self.port)
        self.root=self.base/self._testMethodName
        self.v=Vault(self.root,self.config,self.src)

    def test_transfer_recheck_and_tamper(self):
        self.v.enqueue('manual')
        s=finished(self.v)
        self.assertEqual(s['history'][0]['status'],'success',s)
        self.assertEqual([f.name for f in remote.iterdir()],['preexisting.ucs'])
        name=s['latest']['name']
        self.assertEqual(s['latest']['sha256'],hashlib.sha256(archive).hexdigest())
        self.assertTrue((self.v.folder/(name+'.sha256')).exists())
        self.assertNotIn(phrase,self.v.ledger.read_text())
        self.assertNotIn(password,json.dumps(s))
        self.v.enqueue('verify')
        self.assertEqual(finished(self.v)['history'][0]['status'],'success')
        (self.v.folder/name).write_bytes(b'a'*len(archive))
        self.v.enqueue('verify')
        checked=finished(self.v)
        self.assertIsNone(checked['latest'])
        self.assertEqual(checked['history'][0]['status'],'failed')

    def test_schedule_restart_and_dedup(self):
        plan=dict(clock='02:00',frequency='weekly',weekday=0)
        t=dt.datetime(2026,12,13,23,45,tzinfo=KST)
        self.assertEqual(next_run(plan,t),'2026-12-14T02:00:00+09:00')
        self.v.command(dict(op='plan',plan=plan))
        back=Vault(self.root,self.config,self.src)
        due=dt.datetime.fromisoformat(back.data['nextAt'])
        back.tick(due)
        back.tick(due)
        self.assertEqual(len(finished(back)['history']),1)
        self.assertEqual(back.data['history'][0]['trigger'],'scheduled')
        back.tick(due+dt.timedelta(days=7,minutes=16))
        self.assertEqual(back.data['history'][0]['status'],'skipped')
        self.assertEqual(back.data['plan'],plan)

    def test_failure_preserves_latest_and_remote(self):
        global archive
        self.v.enqueue('manual')
        good=finished(self.v)['latest']
        self.v.command(dict(op='plan',plan=dict(clock='01:30',frequency='daily',weekday=1)))
        archive=b'\x1f\x8b'+os.urandom(4000)
        self.v.enqueue('manual')
        info=finished(self.v)
        self.assertEqual(info['latest'],good)
        self.assertEqual(info['history'][0]['status'],'failed')
        self.assertEqual(info['plan']['frequency'],'off')
        self.assertTrue((remote/info['history'][0]['remote']).exists())
        self.assertFalse(any(self.v.folder.glob('*.part')))

    def test_no_cleanup_permission(self):
        global deny_cleanup
        deny_cleanup=True
        self.v.enqueue('manual')
        state=finished(self.v)
        self.assertEqual(state['latest']['status'],'warning')
        self.assertTrue((remote/state['latest']['remote']).exists())

    def test_wrong_host_key_no_device_write(self):
        known=self.base/'untrusted_hosts'
        known.write_text('')
        self.src.hosts=known
        self.v.enqueue('manual')
        self.assertEqual(finished(self.v)['history'][0]['status'],'failed')
        self.assertEqual(len(list(remote.iterdir())),1)

    def test_short_transfer_does_not_publish(self):
        dest=self.v.folder/'partial.ucs'
        class Download:
            def lstat(self,name):
                return (remote/'preexisting.ucs').stat()
            def open(self,name,mode):
                return io.BytesIO(b'short')
        (remote/'preexisting.ucs').write_bytes(archive)
        with self.assertRaisesRegex(Problem,'잘렸'):
            receive(Download(),'/var/local/ucs/test.ucs',dest,lambda *a:None)
        self.assertFalse(dest.exists())
        self.assertFalse(any(dest.parent.glob('*.part')))

    def test_forged_schedule_refused(self):
        self.v.command(dict(op='plan',plan=dict(clock='02:00',frequency='daily',weekday=4)))
        self.v.ledger.write_text(self.v.ledger.read_text().replace('02:00','02:01'))
        with self.assertRaises(Problem):
            Vault(self.root,self.config,self.src)


if __name__=='__main__':
    unittest.main()

