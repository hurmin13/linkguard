"""Loopback-only Alteon SSH, synthetic CLI output, mixed scheduler and ledger regression tests."""
import datetime as dt
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import socket
import sys
import tempfile
import threading
import time
import unittest

import paramiko
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'connector'))
from alteon_dump import Alteon, extract, read_script
from ucs import Vault
from vendors import Problem

START = b'script start "Alteon Application Switch" 4  /**** DO NOT EDIT THIS LINE!\n'
BODY = b'/c/slb/real 1\n    ena\n    rip 192.0.2.42\n'
END = b'script end  /**** DO NOT EDIT THIS LINE!\n'
CFG = START+BODY+END
PROMPT = b'>> ALT-6024 - Main# '
DECLINE = b'Include private keys? [y/n]: '
DUMP = b'/c/dump\n'


class Chunks:
    def __init__(self,*parts):
        self.sent=[]
        self.parts=iter(parts)
    def sendall(self,s): self.sent.append(s)
    def recv(self,n): return next(self.parts,b'')
    def settimeout(self,t): pass


class Shell(paramiko.ServerInterface):
    def __init__(self, expected):
        self.expected=expected
        self.ready=threading.Event()
    def check_auth_password(self,user,pwd):
        return paramiko.AUTH_SUCCESSFUL if (user,pwd)==('lab',self.expected) else paramiko.AUTH_FAILED
    def get_allowed_auths(self,user): return 'password'
    def check_channel_request(self,kind,channel_id):
        return paramiko.OPEN_SUCCEEDED if kind=='session' else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
    def check_channel_pty_request(self,*a): return True
    def check_channel_shell_request(self,channel):
        self.ready.set()
        return True


def finished(vault):
    for _ in range(500):
        status=vault.command({'op':'status'})
        if status['phase']=='idle':
            return status
        time.sleep(.02)
    raise AssertionError(vault.phase)


class Backup(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.config=dict(vendor="Alteon",deviceId="device-a",name="ALT-6024-A",secret=secrets.token_hex(32))

    def test_fragmentation(self):
        lines=BODY.replace(b'ena\n',b'ena\n    name app#1\n')
        raw=(START+lines+END).replace(b'\n',b'\r\n')
        ch=Chunks(b'Banner\r\n>> Main',b'# ',b'/c/dump\r\n',*(bytes([c]) for c in raw+PROMPT))
        self.assertEqual(read_script(ch,lambda *a:None),START+lines+END)
        self.assertEqual(ch.sent,[DUMP])
        ch=Chunks(PROMPT,b'/c/dump\r\n'+START+BODY[:14]+b'\x1b[7m--Mo',b're--\x1b[0m',b'\r        ',b'\r'+BODY[14:]+END+PROMPT)
        self.assertEqual(read_script(ch,lambda *a:None),CFG)
        self.assertEqual(ch.sent,[DUMP,b' '])
        self.assertEqual(extract(CFG.replace(b'/c/',b'/cfg/')),CFG.replace(b'/c/',b'/cfg/'))

    def test_reject_partial_private_and_invalid(self):
        for bad in [b'',START+END,START+BODY, BODY+END, CFG+CFG, START+BODY+START+END, CFG+END,
                    START+BODY+b'-----BEGIN RSA PRIVATE KEY-----\n'+END, START+BODY+b'\x00\n'+END,
                    START+BODY+b'--More--\n'+END, CFG+b'Permission denied\n']:
            with self.subTest(bad=bad),self.assertRaises(Problem):
                extract(bad)
        for parts in [(CFG,), (b'% Invalid command\n',), (b'Save config? [y/n]: ',),
                      (b'Passphrase: ',),(DECLINE,DECLINE),(START+BODY+PROMPT,)]:
            ch=Chunks(PROMPT,*parts)
            with self.subTest(parts=parts),self.assertRaises(Problem):
                read_script(ch,lambda *a:None)
            self.assertIn(ch.sent,[[DUMP],[DUMP,b'n\n']])

    def test_ssh_export_local_verify_and_retention(self):
        listener=socket.socket()
        self.addCleanup(listener.close)
        listener.bind(('127.0.0.1',0))
        listener.listen(1)
        port=listener.getsockname()[1]
        key=paramiko.RSAKey.generate(2048)
        hosts=self.root/'known_hosts'
        hosts.write_text(f'[127.0.0.1]:{port} {key.get_name()} {key.get_base64()}\n')
        password=secrets.token_hex(16)
        replies=[]
        errors=[]
        def serve():
            try:
                with paramiko.Transport(listener.accept()[0]) as conn:
                    conn.add_server_key(key)
                    login=Shell(password)
                    conn.start_server(server=login)
                    ch=conn.accept(5)
                    if ch is None or not login.ready.wait(5):
                        return
                    ch.settimeout(4)
                    for question in (b'Login Banner\r\n'+PROMPT, b'/c/dump\r\n'+DECLINE,
                                     b'n\r\n'+START+BODY+b'--More--'):
                        ch.sendall(question)
                        replies.append(ch.recv(256))
                    ch.sendall(b'\r        \r'+END+PROMPT)
                    ch.recv(16)
            except (EOFError,ConnectionResetError):
                pass
            except Exception as exc:
                errors.append(exc)
        def start():
            t=threading.Thread(target=serve,daemon=True)
            t.start()
            return t
        src=Alteon('127.0.0.1','lab',password,hosts,port)
        v=Vault(self.root,self.config,src)
        t=start()
        v.enqueue('manual')
        state=finished(v)
        t.join(5)
        self.assertFalse(errors)
        self.assertEqual(replies,[DUMP,b'n\n',b' '])
        self.assertEqual(state['history'][0]['status'],'success',state)
        last=state['latest']
        self.assertTrue(state['folder'].startswith('ALT_'))
        self.assertNotIn('remote',last)
        file=v.folder/last['name']
        self.assertEqual(file.suffix,'.cfg')
        self.assertEqual(file.read_bytes(),CFG)
        digest=hashlib.sha256(CFG).hexdigest()
        self.assertEqual(last['sha256'],digest)
        self.assertEqual(file.with_suffix('.cfg.sha256').read_text(),digest+'  '+file.name+'\n')
        self.assertNotIn(password,v.ledger.read_text())
        self.assertNotIn("192.0.2.42",json.dumps(state))
        wrong=paramiko.RSAKey.generate(2048)
        hosts.write_text(f'[127.0.0.1]:{port} {wrong.get_name()} {wrong.get_base64()}\n')
        t=start()
        v.enqueue('manual')
        failed=finished(v)
        t.join(5)
        self.assertEqual(failed['history'][0]['status'],'failed')
        self.assertEqual(failed['latest'],last)
        self.assertEqual(list(v.folder.glob('*.cfg')),[file])
        self.assertFalse(list(v.folder.glob('*.part')))
        self.assertEqual(replies,[DUMP,b'n\n',b' '])
        v.enqueue('verify')
        self.assertEqual(finished(v)['history'][0]['status'],'success')
        file.write_bytes(CFG.replace(b'.42',b'.43'))
        v.enqueue('verify')
        self.assertIsNone(finished(v)['latest'])

    def test_mixed_ledger_and_schedule(self):
        class Sample:
            def collect(self,p): return CFG
        plan=dict(frequency="weekly",weekday=2,clock="02:36")
        f5=dict(self.config,vendor='F5',name='BIGIP')
        legacy=Vault(self.root,f5,None)
        old=dict(legacy.data,plan=plan,nextAt='2027-01-06T02:36:00+09:00')
        raw=json.dumps(old)
        sig=hmac.new(f5['secret'].encode(),b'ucs-local-v1\n'+raw.encode(),hashlib.sha256).hexdigest()
        legacy.ledger.write_text(json.dumps(dict(data=raw,signature=sig)))
        alt=Vault(self.root,self.config,Sample())
        self.assertNotEqual(alt.folder,legacy.folder)
        self.assertIsNone(alt.data['nextAt'])
        ack=alt.command(dict(op='plan',plan=plan))
        due=dt.datetime.fromisoformat(ack['nextAt'])
        restarted=Vault(self.root,self.config,Sample())
        self.assertEqual(restarted.data['plan'],plan)
        restarted.tick(due)
        state=finished(restarted)
        self.assertEqual(state['latest']['trigger'],'scheduled')
        self.assertEqual(dt.datetime.fromisoformat(state['nextAt']),due+dt.timedelta(days=7))
        self.assertEqual(Vault(self.root,f5,None).data,old)
        self.assertRaises(Problem,Vault,self.root,dict(self.config,secret=secrets.token_hex(32)),Sample())


if __name__=='__main__':unittest.main()
