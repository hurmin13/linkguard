"""Exercise a simulated, loopback-only SSH sender. No external interface or real packet data."""
import hashlib
from pathlib import Path
import secrets
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest

import paramiko
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'connector'))
from capture import BigIPCapture, Capture, Frames, command
from vendors import Problem

PLAN=dict(host="192.0.2.22",port="443",mode="0.0:nnn",direction="both",peer="",vlan="",
          flag="syn-rst",count=100,seconds=60,snap=96,proto="tcp")
START=dict(op="start",actorId="lab",id="fixture1",plan=PLAN)
FILE=struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,96,1)+struct.pack("<IIII",12,5000,14,14)+bytes(14)


def state(c,verb='status',actor="lab"):
    return c.command(dict(op=verb,actorId=actor,id="fixture1"))


def result(c):
    for _ in range(250):
        s=state(c)['capture']
        if s['phase'] in ('done','failed'):return s
        time.sleep(.02)
    raise AssertionError('Timed out')


class Shell(paramiko.ServerInterface):
    def __init__(self,pwd):
        self.pwd=pwd
        self.ready=threading.Event()
        self.requests=[]
    def check_auth_password(self,user,pwd):
        return paramiko.AUTH_SUCCESSFUL if (user,pwd)==('lab',self.pwd) else paramiko.AUTH_FAILED
    def get_allowed_auths(self,user):return 'password'
    def check_channel_request(self,kind,chanid):
        return paramiko.OPEN_SUCCEEDED if kind=='session' else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
    def check_channel_exec_request(self,channel,cmd):
        if cmd!=command(PLAN).encode():return False
        self.requests.append(cmd)
        self.ready.set()
        return True


class TestCapture(unittest.TestCase):
    def test_options(self):
        self.assertEqual(command(PLAN),"timeout -s INT -k 3s 60s tcpdump -U -nn -i 0.0:nnn -s 96 -c 100 -w - 'tcp and host 192.0.2.22 and port 443 and (tcp[13] & 6 != 0)'")
        for invalid in [dict(count=0),dict(host=""),dict(host="0.0.0.0/0"),dict(mode="vlan",vlan="ext V"),dict(mode="vlan",vlan="lo"),
                        dict(proto="udp"),dict(seconds=False),dict(raw="args"),dict(port="65536"),dict(peer="x"),dict(snap=False),
                        dict(host="192.0.2.22\n"),dict(port="443\n"),dict(direction="other")]:
            with self.subTest(invalid=invalid),self.assertRaises(Problem):
                command(dict(PLAN,**invalid))
        self.assertIn(" -i app_lan.2 ",command(dict(PLAN,mode='vlan',vlan='app_lan.2')))
    def test_duration_presets(self):
        self.assertEqual(Capture.durations,(60,300,600,1800,3600))
        for minutes in (1,5,10,30,60):
            self.assertTrue(command(dict(PLAN,seconds=minutes*60)).startswith(f"timeout -s INT -k 3s {minutes*60}s tcpdump"))
        for invalid in (5,15,30,59,61,3601,"3600"):
            self.assertRaises(Problem,command,dict(PLAN,seconds=invalid))
    def test_framing(self):
        for prefix in ['<','>']:
            ng=struct.pack(prefix+'IIIHHqI',0x0a0d0d0a,28,0x1a2b3c4d,1,0,-1,28)
            ng+=struct.pack(prefix+'IIHHII',1,20,1,0,65535,20)
            ng+=struct.pack(prefix+'IIIIIII16sI',6,48,0,0,50,14,14,bytes(16),48)
            for buf in [ng,FILE]:
                frames=Frames()
                for byte in buf+b'\x01\x00':
                    self.assertTrue(frames.feed(bytes([byte])))
                self.assertEqual(frames.count,1)
                self.assertEqual(frames.end,len(buf))
            self.assertRaises(Problem,Frames().feed,ng[:-4]+bytes(4))
        self.assertRaises(Problem,Frames().feed,b'Not binary data from a valid PCAP')
    def test_manual_stop_and_expiry(self):
        ready=threading.Event()
        class UntilStopped:
            def stream(self,plan,stop,connected,receive):
                connected()
                receive(FILE+b'\x01')
                ready.set()
                stop.wait(3)
                return 'stop'
        c=Capture(UntilStopped())
        c.command(START)
        self.assertTrue(ready.wait(3))
        self.assertRaises(Problem,c.command,START)
        self.assertRaises(Problem,state,c,"read")
        self.assertRaises(Problem,state,c,"stop","other")
        state(c,'stop')
        self.assertEqual(result(c)['phase'],"done")
        self.assertEqual(state(c,'read'),FILE)
        self.assertRaises(Problem,c.command,START)
        c.expire("fixture1")
        self.assertEqual(state(c)['capture']['phase'],'idle')
        self.assertRaises(Problem,state,c,'read')
    def test_empty_timeout(self):
        class Empty:
            def stream(self,plan,stop,connected,receive):
                connected()
                receive(FILE[:24])
                return 'time'
        c=Capture(Empty())
        c.command(START)
        self.assertEqual(result(c)['phase'],'failed')
        self.assertRaises(Problem,state,c,'read')
    def test_ssh_binary_pinned(self):
        with tempfile.TemporaryDirectory() as tmp,socket.socket() as listener:
            listener.bind(('127.0.0.1',0))
            listener.listen(1)
            port=listener.getsockname()[1]
            key=paramiko.RSAKey.generate(2048)
            hosts=Path(tmp)/'known_hosts'
            pwd=secrets.token_hex(16)
            for correct in (True,False):
                login=Shell(pwd)
                def serve():
                    try:
                        with paramiko.Transport(listener.accept()[0]) as conn:
                            conn.add_server_key(key)
                            conn.start_server(server=login)
                            ch=conn.accept(3)
                            if not ch or not login.ready.wait(3):return
                            ch.send_stderr(b'local SSH fixture diagnostic\n')
                            ch.sendall(FILE[:7])
                            ch.sendall(FILE[7:])
                            ch.send_exit_status(124)
                            ch.shutdown_write()
                            ch.settimeout(2)
                            ch.recv(1)
                    except (EOFError,OSError):pass
                public=key if correct else paramiko.RSAKey.generate(2048)
                hosts.write_text(f'[127.0.0.1]:{port} {public.get_name()} {public.get_base64()}\n')
                t=threading.Thread(target=serve,daemon=True)
                t.start()
                c=Capture(BigIPCapture('127.0.0.1','lab',pwd,hosts,port))
                self.assertEqual(c.command(START)['capture']['phase'],'starting')
                r=result(c)
                t.join(4)
                self.assertNotIn(pwd,str(r))
                if correct:
                    self.assertEqual(r['phase'],'done',r)
                    self.assertEqual(login.requests,[command(PLAN).encode()])
                    self.assertEqual(r['sha256'],hashlib.sha256(FILE).hexdigest())
                    self.assertEqual(state(c,'read'),FILE)
                    self.assertEqual(state(c,'clear')['capture']['phase'],'idle')
                else:
                    self.assertFalse(login.requests)
                    self.assertEqual(r['phase'],'failed')
                    self.assertIsNone(c.raw)


if __name__=='__main__':unittest.main()
