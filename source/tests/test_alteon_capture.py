"""Synthetic Alteon data capture tests. Only loopback SSH and in-memory data."""
from contextlib import contextmanager
import hashlib
import io
import json
from pathlib import Path
import secrets
import socket
import stat
import struct
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import paramiko
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'connector'))
from alteon_capture import (AlteonCapture,AlteonSource,Drop,ROOT,CUR,STOP,Console,
                           parse_status,alteon_command,pinned)
from vendors import Problem

PLAN=dict(host="192.0.2.22",port="443",mode="alteon",direction="both",peer="",vlan="111",
          flag="any",count=100,seconds=60,snap=1518,proto="tcp",
          alteon=dict(portDirection="both",ingress="vlan",extra=True,excludeMp=True,optimize=True))
EXPECTED=ROOT+'capture -v 111 -s 1518 -c 100 -E -m -O tcp and host 192.0.2.22 and port 443'
FILE=struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,1518,1)+struct.pack("<IIII",12,5000,14,14)+bytes(14)
def action(recorder,op,actor='lab'):
    return recorder.command(dict(op=op,plan=PLAN,id='test-run',actorId=actor))

def wait(recorder,*expected):
    for _ in range(350):
        s=action(recorder,'status')['capture']
        if s['phase'] in expected:return s
        time.sleep(.01)
    raise AssertionError(str(s))

class Sender:
    def __init__(self,start="Capture status: idle\nCaptured packets: 0",stop="Capture is stopped\n1 packet captured",immediate=False):
        self.start=start
        self.after=stop
        self.commands=[]
        self.state=start
        self.immediate=immediate
        self.drop=None
    @contextmanager
    def session(self):
        yield self
    def call(self,line,timeout=None):
        self.commands.append(line)
        if line==CUR:return self.state
        if line==STOP:self.state=self.after;return "Captured"
        if line==EXPECTED:
            self.state=self.after if self.immediate else "Capture is running\nCaptured packets: 0"
            return "Started"
        raise AssertionError('unexpected command')

class Shell(paramiko.ServerInterface):
    def __init__(self,secret):
        self.pwd=secret
        self.ready=threading.Event()
    def check_auth_password(self,user,pwd):
        return paramiko.AUTH_SUCCESSFUL if (user,pwd)==('lab',self.pwd) else paramiko.AUTH_FAILED
    def get_allowed_auths(self,user):return 'password'
    def check_channel_request(self,kind,chanid):
        return paramiko.OPEN_SUCCEEDED if kind=='session' else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
    def check_channel_pty_request(self,*a):return True
    def check_channel_shell_request(self,channel):
        self.ready.set()
        return True

class TestAlteon(unittest.TestCase):
    def test_options(self):
        self.assertEqual(alteon_command(PLAN),EXPECTED)
        physical=dict(PLAN,vlan='',port='',proto='ip',alteon=dict(PLAN['alteon'],ingress='1-2'))
        self.assertEqual(alteon_command(physical),ROOT+'capture -p 1-2 -s 1518 -c 100 -E -m -O host 192.0.2.22')
        for invalid in [dict(count=0),dict(host=''),dict(mode='0.0'),dict(vlan='4091'),dict(vlan='-1'),dict(port='65536'),dict(flag='syn'),
                        dict(snap=9101),dict(raw='-M'),dict(seconds=0),dict(alteon=dict(PLAN['alteon'],extra='-M')),
                        dict(alteon=dict(PLAN['alteon'],ingress='3')),dict(alteon=dict(PLAN['alteon'],decrypt=True))]:
            with self.subTest(invalid=invalid),self.assertRaises(Problem):
                alteon_command(dict(PLAN,**invalid))

    def test_protect_buffer(self):
        for reply in ("Capture status: running\n0 packets captured","Capture status: stopped\nSaved", "Idle - 0 packets",
                      "Capture state: inactive\n4 packets captured","Capture status: idle, Captured packets: 1, buffer empty", "Capture is idle. Captured packets: 0. Decrypted output"):
            sender=Sender(reply)
            c=AlteonCapture(sender)
            action(c,'start')
            wait(c,'failed')
            self.assertEqual(sender.commands,[CUR])
        self.assertEqual(parse_status("Capture is not in progress\nPackets captured: 0"),(False,0))
        self.assertEqual(parse_status("Packet Capture Status: Running. Captured packets: 1,232"),(True,1232))
        self.assertEqual(parse_status("Capture state = stopped\nNumber of packets captured = 5"),(False,5))

    def test_manual_stop_and_no_clear(self):
        sender=Sender()
        c=AlteonCapture(sender)
        self.assertIn('0패킷',action(c,'probe')['capture']['probe'])
        action(c,'start')
        wait(c,'running')
        self.assertRaises(Problem,action,c,'start')
        self.assertRaises(Problem,action,c,'stop','other')
        action(c,'stop')
        r=wait(c,'buffer')
        self.assertEqual(r['deviceCount'],1)
        self.assertEqual(r['transfer'],'manual')
        self.assertRaises(Problem,action,c,'read')
        action(c,'clear')
        self.assertEqual(sender.commands,[CUR,CUR,EXPECTED,CUR,CUR,STOP,CUR])

    def test_stop_on_local_deadline(self):
        sender=Sender()
        c=AlteonCapture(sender)
        with patch("alteon_capture.time.monotonic",side_effect=[1,62,63,64]):
            c.info['id']='fixture'
            c.stop=threading.Event()
            c.run(PLAN)
        self.assertEqual(c.info['phase'],'buffer')
        self.assertEqual(sender.commands.count(STOP),1)
        self.assertIn('시간 종료',c.info['message'])

    def test_auto_finish_and_bad_file(self):
        class Bad:
            def fetch(self,cli,receive,name):receive(FILE[:-2])
        sender=Sender(immediate=True)
        sender.drop=Bad()
        c=AlteonCapture(sender)
        action(c,'start')
        wait(c,'buffer')
        self.assertNotIn(STOP,sender.commands)
        self.assertIsNone(c.raw)
        self.assertRaises(Problem,action,c,'read')

    def test_no_export_if_session_changes(self):
        sender=Sender(stop="Capture status: running\nCaptured packets: 1\nFilter: host 192.0.2.31",immediate=True)
        c=AlteonCapture(sender)
        action(c,'start')
        self.assertIn('불확실',wait(c,'failed')['message'])
        self.assertEqual(sender.commands,[CUR,EXPECTED,CUR])

    def test_cli_rejects_questions(self):
        class Script:
            chunks=iter([b'>> Main# ',b'Change buffer? [y/n]: '])
            def sendall(self,line):self.line=line
            def settimeout(self,t):pass
            def recv(self,n):return next(self.chunks,b'')
        ch=Script()
        self.assertRaises(Problem,Console(ch).call,CUR)
        self.assertEqual(ch.line,CUR.encode()+b'\n')

    def test_ssh_and_drop(self):
        with tempfile.TemporaryDirectory() as tmp,socket.socket() as listener:
            listener.bind(('127.0.0.1',0))
            listener.listen(1)
            port=listener.getsockname()[1]
            key=paramiko.RSAKey.generate(2048)
            hosts=Path(tmp)/'known_hosts'
            hosts.write_text(f'[127.0.0.1]:{port} {key.get_name()} {key.get_base64()}\n')
            pwd=secrets.token_hex(16)
            temp_pwd=secrets.token_hex(16)
            login=Shell(pwd)
            seen=[]
            files={}
            errors=[]
            def serve():
                try:
                    with paramiko.Transport(listener.accept()[0]) as conn:
                        conn.add_server_key(key)
                        conn.start_server(server=login)
                        ch=conn.accept(3)
                        if not ch or not login.ready.wait(3):return
                        ch.settimeout(6)
                        prompt=b'>> Test-ADC - Data Packet Capture# '
                        ch.sendall(b'Login\r\n'+prompt)
                        sender=Sender()
                        while True:
                            data=ch.recv(2048)
                            if not data:break
                            line=data.decode().strip()
                            if line.startswith(ROOT+'putcap '):
                                seq=line.split()
                                if seq[1]!='192.0.2.20' or seq[3:]!=['drop',temp_pwd,'-mgmt','-scp']:
                                    raise AssertionError('invalid transfer')
                                seen.append('putcap')
                                files[seq[2]]=FILE
                                result='Transfer complete'
                            else:
                                seen.append(line)
                                result=sender.call(line)
                            ch.sendall(data+b'\r\n'+result.encode()+b'\r\n'+prompt)
                except (EOFError,ConnectionResetError):pass
                except Exception as e:errors.append(type(e).__name__)
            class SFTP:
                def __enter__(self):return self
                def __exit__(self,*a):pass
                def get_channel(self):return self
                def settimeout(self,t):pass
                def lstat(self,name):
                    if name not in files:raise FileNotFoundError()
                    return SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_size=len(files[name]),st_mtime=1)
                def open(self,name,mode):return io.BytesIO(files[name])
            @contextmanager
            def endpoints(host,*args):
                if host=='192.0.2.20':
                    yield SimpleNamespace(open_sftp=SFTP)
                else:
                    with pinned(host,*args) as ssh:yield ssh
            server=threading.Thread(target=serve,daemon=True)
            server.start()
            cfg=Drop('192.0.2.20','drop',temp_pwd,hosts)
            c=AlteonCapture(AlteonSource('127.0.0.1','lab',pwd,hosts,port,cfg))
            with patch("alteon_capture.pinned",endpoints):
                action(c,'start')
                wait(c,'running')
                action(c,'stop')
                r=wait(c,'done','buffer','failed')
                server.join(3)
            self.assertFalse(errors)
            self.assertEqual(r['phase'],'done',r)
            self.assertEqual(seen,[CUR,EXPECTED,CUR,CUR,STOP,CUR,CUR,'putcap'])
            self.assertEqual(action(c,'read'),FILE)
            self.assertEqual(hashlib.sha256(FILE).hexdigest(),r['sha256'])
            self.assertNotIn(temp_pwd,json.dumps(r))
            self.assertNotIn(pwd,json.dumps(r))
            self.assertEqual(len(files),1)
            self.assertRegex(next(iter(files)),r'^L4U_[0-9a-f]{32}\.pcap$')
            action(c,'clear')
            self.assertEqual(len(files),1)


if __name__=='__main__':unittest.main()
