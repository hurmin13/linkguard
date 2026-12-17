"""Views over projected samples. Never fill gaps with values from a previous read."""
from collections import Counter, defaultdict
from datetime import datetime,timezone
import json, difflib
import alteon_ro as a

U='미확인'
def code(value,names):
    return names.get(str(value),U if value in ('',None) else 'code '+str(value))

def role(d):
    # No role inferred from physical form factor, priority, peer IP or a single VR.
    s=str(d.get('haSwitchInfoState','')).strip().lower()
    v=str(d.get('vrrpInfoHAState','')).strip().lower()
    states={str(r.get('State')) for r in d.get(a.VRRP,[])}
    if s==v=='active' and states=={'2'}:
        return 'Active'
    if s==v=='standby' and states=={'3'}:
        return 'Standby'
    return U

def index(rows,*keys):
    result={}
    for r in rows:
        if any(r.get(k) in (None,'') for k in keys):
            continue
        key=tuple(str(r[k]) for k in keys)
        result[key]=r if key not in result else {}
    return result

METRIC=dict(zip('123456789','roundRobin leastConnections minMisses hash response bandwidth phash svcLeast hrw'.split()))
HEALTH={'1':'blocked','2':'up','3':'failed','4':'disabled','5':'slowstart','6':'overflow','7':'noinstance'}
RS={'2':'ENA','3':'DIS','4':'fastage','5':'shutdown-connection','6':'shutdown-persistent'}
ADMIN={'1':'ENA','2':'DIS','3':'shutdown-connection','4':'shutdown-persistent'}
PROTO={'2':'UDP','3':'TCP','4':'Stateless','5':'TCP/UDP'}
PERSIST={'2':'clientip','3':'disabled','4':'sslid','5':'cookie'}
VSTATE={'1':'init','2':'master','3':'backup','4':'holdoff'}
LINK={'1':'up','2':'down','3':'disabled','4':'inoperative'}

def topology(d):
    virtual=index(d.get(a.VIRTUAL,[]),'VirtServerIndex')
    parts=index(d.get(a.PART,[]),'ServSeventhPartIndex','SeventhPartIndex')
    groups=index(d.get(a.GROUP,[]),'Index')
    real=index(d.get(a.REAL,[]),'Index')
    live=index(d.get(a.LIVE,[]),'VirtServIndex','SvcIndex','RealServIndex')
    members=defaultdict(list)
    for op in d.get(a.OPER,[]):
        if op.get('RealServGroupIndex') not in ('',None):
            members[str(op['RealServGroupIndex'])].append(op)
    result=[]
    for svc in d.get(a.SERVICE,[]):
        vid,sid=str(svc.get('ServIndex','')),str(svc.get('Index',''))
        vs=virtual.get((vid,),{})
        part=parts.get((vid,sid),{})
        gid=str(svc.get('RealGroup') or part.get('RealGroup') or '')
        g=groups.get((gid,),{})
        for op in members.get(gid) or [{}]:
            rid=str(op.get('ServIndex',''))
            rs=real.get((rid,),{})
            run=live.get((vid,sid,rid),{})
            match=bool(run and svc.get('VirtPort') and str(run.get('Vport'))==str(svc['VirtPort']))
            result.append(dict(service=vid+'/'+sid,vip=vs.get('VirtServerIpAddress') or vs.get('VirtServerIpv6Addr'),
               vport=svc.get('VirtPort'),proto=code(svc.get('UDPBalance'),PROTO),group=gid,groupName=g.get('Name'),
               real=rid,ip=op.get('IP') or rs.get('IpAddr'),rport=run.get('Rport') if match else None,
               configuredPort=svc.get('RealPort'),realAdmin=code(rs.get('State'),RS),
               admin=code(op.get('Status') if op.get('Status') is not None else op.get('State'),ADMIN),
               health=code(run.get('State'),HEALTH) if match else U,
               groupRuntime=code(op.get('RuntimeStatus'),{'1':'running','2':'failed','3':'disabled','4':'overloaded'}),
               metric=code(g.get('Metric'),METRIC),check=g.get('HealthID') or code(g.get('HealthCheckLayer'),{'1':'icmp','2':'tcp','3':'http'}),
               runtimeCheck=run.get('RtRealHealth') if match else None,persistence=code(svc.get('PBind'),PERSIST),
               timeout=part.get('PersistentTimeOut')))
    return result

def memory(d):
    f,t=d.get('mpMemStatsFree'),d.get('mpMemStatsTotal')
    if type(f)==int and type(t)==int and 0<=f<=t and t:
        return round((t-f)*100/t,1)

def summary(rec):
    d=rec['data']
    links=topology(d)
    alarms=[]
    failed=sum(m['health']=='failed' for m in links)
    if failed:
        alarms.append(f'Health failed {failed}/{len(links)}건')
    if any(m['health']==U or m['admin']==U or not m['ip'] or not m['rport'] for m in links):
        alarms.append('서비스 연결 또는 상태 일부 미확인')
    for table,field,desc in [('PortInfoTable','Link','물리 포트'),('IpIntfInfoTable','Status','IP 인터페이스')]:
        rows=d.get(table,[])
        if rows and all(str(r.get(field))=='2' for r in rows):
            alarms.append(f'{desc} {len(rows)}개 모두 down')
    if role(d)==U:
        alarms.append('HA 역할 미확인 · 제어 잠금')
    for value,limit,label in [(memory(d),90,'MP 메모리'),(d.get('mpCpuStatsUtil4Seconds'),85,'MP CPU')]:
        if type(value) in (int,float) and value>=limit:
            alarms.append(f'{label} {limit}% 이상')
    for e in rec['events']:
        if e['result']!='OK':
            alarms.append(e['result']+' · '+e['path'])
    return dict(**rec,links=links,alarms=alarms,role=role(d),memory=memory(d),
                vrrp=[dict(r,role=code(r.get('State'),VSTATE)) for r in d.get(a.VRRP,[])],
                certs=[r for r in d.get(a.CERT,[]) if str(r.get('Type')) in ('3','4','5')])

def diff(one,two):
    # Compare only available stable fields. Operational health is excluded.
    out=[]
    missing=[]
    for key in (a.VIRTUAL,a.SERVICE,a.PART,a.GROUP,a.OPER,a.REAL,'IpIntfInfoTable','VlanInfoTable','IpRouteInfoTable',a.CERT):
        if key not in one or key not in two:
            missing.append(key)
            continue
        def items(data):
            return Counter(json.dumps({k:v for k,v in row.items() if k not in ('RuntimeStatus','Status') or key==a.OPER and k=='Status'},
                       ensure_ascii=False,sort_keys=True) for row in data[key])
        l,r=items(one),items(two)
        if l!=r:
            out.append(dict(table=key,left=list((l-r).elements()),right=list((r-l).elements())))
    return dict(changes=out,missing=missing)

def samples(host,count=2):
    if host not in a.HOSTS:
        raise ValueError()
    for path in sorted((a.HOME/host).glob('[0-9]*-*.json'),reverse=True):
        try:
            rec=json.loads(path.read_text('utf-8'))
            if rec['host']==host and isinstance(rec['data'],dict) and isinstance(rec['events'],list):
                yield rec
                count-=1
                if count<=0:
                    break
        except (OSError,ValueError,TypeError,KeyError):
            continue

