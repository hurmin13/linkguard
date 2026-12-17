"""Lab-only devices and local relay. Exchanges runtime test parameters on stdin."""
import base64
import contextlib
import ipaddress
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading

sys.path.insert(0,str(Path(__file__).resolve().parents[1] / 'connector'))
from software import scan
from ucs import Vault
from capture import Capture,command
from alteon_capture import AlteonCapture,CUR,STOP
from l4_connect import Handler, Relay, ORIGIN
from vendors import HTTPS

class Appliance(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def api(self):
        g = self.server
        v, enabled = g.vendor, g.enabled
        path = self.path.split('?')[0]
        raw=self.rfile.read(int(self.headers.get('Content-Length',0)))
        if v=='F5' and path=='/mgmt/cm/autodeploy/software-image-uploads/'+image_name:
            assert self.command=='POST' and self.headers['Content-Type']=='application/octet-stream'
            assert self.headers['Authorization']=='Basic '+base64.b64encode(b'fixture:lab-only').decode()
            assert self.headers['Content-Range']==f'{len(g.upload)}-{len(g.upload)+len(raw)-1}/{len(contents)}'
            assert raw and len(raw)<=524288 and raw==contents[len(g.upload):len(g.upload)+len(raw)]
            g.upload+=raw
            return {'totalByteCount':len(g.upload)}
        data=json.loads(raw or '{}')
        if v=='NetScaler' and path=='/nitro/v1/config/nsversion':return {'nsversion':{'version':'NS14.1'}}
        ip = ['192.0.2.11','192.0.2.12']
        names = ['app1','app2']
        if v in ('F5','Alteon'):
            assert self.headers['Authorization'] == 'Basic '+base64.b64encode(b'fixture:lab-only').decode()
        if v == 'F5':
            if path == '/mgmt/tm/sys/software/volume':
                assert self.command=='GET'
                return {'items':[dict(name="HD1.1",version="17.5.1.3",product="BIG-IP",active=True)]}
            if path == '/mgmt/tm/sys/software/image':
                assert self.command=='GET'
                return {'items':[dict(name=image_name,version="17.5.1.8",product="BIG-IP",verified="yes")] if g.upload==contents else []}
            if path == '/mgmt/tm/cm/failover-status':
                return {'entries':{'key':{'nestedStats':{'entries':{'status':{'description':g.ha}}}}}}
            if path == '/mgmt/tm/sys/cpu':
                return {'entries':{str(i):{'nestedStats':{'entries':{'fiveSecAvgIdle':{'value':val}}}} for i,val in enumerate([75,55])}}
            if path == '/mgmt/tm/ltm/pool':
                return {'items':[{'fullPath':'/APP/folder/web','loadBalancingMode':'least-connections-member'}]}
            if path == '/mgmt/tm/ltm/virtual/stats':
                return {'entries':{'vs':{'nestedStats':{'entries':{
                    'tmName':{'description':'/APP/folder/vs0'},
                    'clientside.curConns':{'value':321},
                    'clientside.bitsIn':{'value':123456789012345678},
                    'clientside.bitsOut':{'value':1000000},
                }}}}}
            if path == '/mgmt/tm/ltm/virtual':
                return {'items':[{'fullPath':'/APP/folder/vs'+str(i),'destination':'/APP/192.0.2.100%10:443','ipProtocol':'tcp','pool':'/APP/folder/web'} for i in range(1+(1 if g.shared else 0))]}
            if path == '/mgmt/tm/ltm/pool/~APP~folder~web/members':
                return {'items':[{'name':x+':8443','address':ip[i], 'fullPath':'/APP/'+x+':8443','session':'monitor-enabled' if enabled[i] else 'user-disabled','state':'up'} for i,x in enumerate(names)]}
            assert self.command=='PATCH' and path=='/mgmt/tm/ltm/pool/~APP~folder~web/members/~APP~app1:8443'
            assert set(data)=={'session'}
            value=data['session']=='user-enabled'
        elif v=='Alteon':
            if path=='/config/agSoftwareVersion':return dict(agSoftwareVersion='30.5.18.0')
            t=path.split('/')[-1]
            if self.command=='GET':
                return {t:{
                'SlbNewCfgEnhVirtServerTable':[dict(VirtServerIndex='VS10',VirtServerIpAddress='192.0.2.100')],
                'SlbNewCfgEnhVirtServicesTable':[dict(ServIndex='VS10',Index=7,VirtPort=443,RealPort=8443,UDPBalance=3)],
                'SlbNewCfgEnhVirtServicesSeventhPartTable':[dict(ServSeventhPartIndex='VS10',SeventhPartIndex=7,RealGroup='G10')],
                'SlbOperEnhGroupRealServerTable':[dict(RealServGroupIndex='G10',ServIndex=x,IP=ip[i],Status=1 if enabled[i] else 2,RuntimeStatus=1) for i,x in enumerate(names)],
                'SlbEnhVirtServicesInfoTable':[dict(VirtServIndex='VS10',SvcIndex=7,RealServIndex=x,State=2,Vport=443,Rport=8443) for x in names],
                }[t]}
            assert self.command=='PUT' and path=='/config/SlbOperEnhGroupRealServerTable/G10/app1'
            assert set(data)=={'State'} and data['State'] in (1,2)
            value=data['State']==1
        elif v=='A10':
            if path=='/axapi/v3/version/oper':return {'version':{'oper':{'sw-version':'6.0.2'}}}
            if path=='/axapi/v3/auth':
                assert data['credentials']['username']=='fixture'
                return {'authresponse':{'signature':'lab-signature'}}
            assert self.headers['Authorization']=='A10 lab-signature'
            if path=='/axapi/v3/logoff':
                return {}
            if self.command=='GET':
                return {
                 '/axapi/v3/slb/virtual-server/web/port/443+tcp/stats':{'port':{'stats':dict(curr_conn=86,total_fwd_bytes=500,total_rev_bytes=303)}},
                 '/axapi/v3/slb/virtual-server':{'virtual-server-list':[{'name':'web','ip-address':'192.0.2.100','port-list':[{'protocol':'tcp','port-number':443,'service-group':'web-group'}]}]},
                 '/axapi/v3/slb/server':{'server-list':[dict(name=x,host=ip[i]) for i,x in enumerate(names)]},
                 '/axapi/v3/slb/service-group':{'service-group-list':[{'name':'web-group','member-list':[{'name':x,'port':8443,'member-state':'enable' if enabled[i] else 'disable'} for i,x in enumerate(names)]}]},
                 '/axapi/v3/slb/service-group/web-group/oper':{'service-group':{'member-list':[dict(name=x,port=8443,oper=dict(state='UP')) for x in names]}}
                }[path]
            assert path=='/axapi/v3/slb/service-group/web-group/member/app1+8443' and self.command=='POST'
            assert data['member']['name']=='app1' and data['member']['port']==8443
            value=data['member']['member-state']=='enable'
        else:
            assert self.headers['X-NITRO-USER']=='fixture' and self.headers['X-NITRO-PASS']=='lab-only'
            t=path.split('/')[-1]
            if path=='/nitro/v1/stat/lbvserver':
                return {'lbvserver':[dict(name='web',curclntconnections='123',totalrequestbytes='875000',totalresponsebytes='125000')]}
            if self.command=='GET':
                if 'binding' in t: assert self.path.endswith('?bulkbindings=yes')
                return {'errorcode':0,t:{
                  'lbvserver':[dict(name='web',ipv46='192.0.2.100',port=443,servicetype='SSL')],
                  'lbvserver_servicegroup_binding':[dict(name='web',servicegroupname='web-group')],
                  'servicegroup_servicegroupmember_binding':[dict(servicegroupname='web-group',servername=x,ip=ip[i],port=8443,state='ENABLED' if enabled[i] else 'DISABLED',svrstate='UP') for i,x in enumerate(names)]
                }[t]}
            assert path=='/nitro/v1/config/servicegroup' and self.command=='POST'
            assert data['servicegroup']==dict(servicegroupname='web-group',servername='app1',port=8443)
            value=self.path.endswith('action=enable')
        if not g.discard: g.enabled[0]=value
        g.count+=1
        return {'ok':True}

    def handle_request(self):
        response=json.dumps(self.api()).encode()
        self.send_response(200)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    do_GET=do_PATCH=do_PUT=do_POST=handle_request


def start(srv):
    threading.Thread(target=srv.serve_forever,daemon=True).start()
    return srv.server_port


def println(value):
    print(json.dumps(value),flush=True,file=out)


out=sys.stdout
sys.stdout=sys.stderr
with tempfile.TemporaryDirectory() as tmp:
    key, cert = str(Path(tmp)/'key.pem'), str(Path(tmp)/'ca.pem')
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-sha256','-nodes','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1,IP:127.0.0.2,IP:127.0.0.3,IP:127.0.0.4','-days','1','-keyout',key,'-out',cert],check=True,stderr=subprocess.DEVNULL)
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert,key)
    image_name='BIGIP-17.5.1.8-0.0.1.iso'
    contents=os.urandom(524288*2+417)
    (Path(tmp)/image_name).write_bytes(contents)
    catalog=scan(Path(tmp))
    servers={}
    bridge=ThreadingHTTPServer(('127.0.0.1',0), Handler)
    bridge.relays={}
    for i,v in enumerate(('F5','Alteon','A10','NetScaler')):
        srv=ThreadingHTTPServer(('127.0.0.'+str(i+1),0),Appliance)
        srv.socket=tls.wrap_socket(srv.socket,server_side=True)
        srv.vendor=v
        srv.upload=b''
        srv.enabled=[True,True]
        srv.shared=srv.discard=False
        srv.ha='ACTIVE'
        srv.count=0
        servers[v]=srv
        start(srv)
    println({'bridge':start(bridge),'devices':{v:list(s.server_address) for v,s in servers.items()}})
    for line in sys.stdin:
        cmd=json.loads(line)
        if 'secret' in cmd:
            assert cmd['origin']==ORIGIN
            cmd['caFile']=cert
            if cmd.get('altPacketLab'):
                class FakeDrop:
                    def fetch(self,cli,receive,name):
                        assert cli.state=='Stopped'
                        receive(base64.b64decode(cmd['pcap']))
                class FakeAlteon:
                    drop=FakeDrop()
                    @contextlib.contextmanager
                    def session(self):
                        self.state='Idle'
                        yield self
                    def call(self,line):
                        if line==CUR:
                            n=cmd['count'] if self.state=='Stopped' else 0
                            return f'Capture status: {self.state} / Captured packets: {n}'
                        if line==STOP:
                            self.state='Stopped'
                            return 'Stopped'
                        assert line==cmd['expected']
                        self.state='Running'
                        return 'Started'
                bridge.relays[cmd['deviceId']]=Relay(cmd,None,capture=AlteonCapture(FakeAlteon()))
            elif cmd.get('packetLab'):
                class Sample:
                    def stream(self,plan,stop,connected,receive):
                        assert command(plan)==cmd['expected']
                        connected()
                        receive(base64.b64decode(cmd['pcap']))
                        return 'time'
                bridge.relays[cmd['deviceId']]=Relay(cmd,None,capture=Capture(Sample()))
            elif cmd.get('dumpLab'):
                class Fixture:
                    def collect(self,progress):
                        progress('dump')
                        return b'script start "Alteon" 4\n/c/slb/real 1\n    rip 192.0.2.88\nscript end\n'
                bridge.relays[cmd['deviceId']]=Relay(cmd,None,vault=Vault(Path(tmp),cmd,Fixture()))
            elif cmd.get('ucsLab'):
                class Offline:
                    def channel(self):
                        raise ConnectionError('offline')
                bridge.relays[cmd['deviceId']]=Relay(cmd,HTTPS(cmd,'fixture','lab-only'),vault=Vault(Path(tmp),cmd,Offline()))
            else:
                bridge.relays[cmd['deviceId']]=Relay(cmd,HTTPS(cmd,'fixture','lab-only'),True,catalog=catalog)
        else:
            target=servers[cmd['vendor']]
            for k,v in cmd['set'].items():setattr(target,k,v)
        println({'writes':servers[cmd['vendor']].count})
