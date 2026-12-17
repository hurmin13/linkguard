"""Views over projected samples. Never fill gaps with values from a previous read."""
from collections import Counter, defaultdict
from datetime import datetime,timezone
import json, difflib
import alteon_ro as a

U='미확인'
def code(value,names):
    return names.get(str(value),U if value in ('',None) else 'code '+str(value))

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

def _ha(d):
    """Use both summaries and the reported router states. Never infer a peer."""
    switch=str(d.get('haSwitchInfoState') or '').strip().lower()
    vrrp=str(d.get('vrrpInfoHAState') or '').strip().lower()
    rows=d.get(a.VRRP,[])
    counts=dict(Counter(VSTATE.get(str(row.get('State')),'unknown') for row in rows))
    ids=[str(r['Index']) for r in rows if r.get('Index') not in (None,'')]
    if a.VRRP not in d:
        reason='VRRP 가상 라우터 표를 수집하지 못했습니다.'
    elif not rows:
        reason='VRRP 가상 라우터 표에 행이 없습니다.'
    elif len(set(ids))!=len(ids):
        reason='VRRP 가상 라우터 ID가 중복되었습니다.'
    elif 'unknown' in counts:
        reason='VRRP 상태가 없거나 해석할 수 없는 행이 있습니다.'
    elif 'master' in counts and 'backup' in counts:
        reason='master와 backup이 섞여 있어 장비 전체 역할을 정할 수 없습니다.'
    elif 'init' in counts or 'holdoff' in counts:
        waiting=', '.join(f'{name} {counts[name]}개' for name in ('init','holdoff') if name in counts)
        reason=f'VRRP 가상 라우터가 역할을 확정하지 못했습니다. {waiting}'
    elif not switch or not vrrp:
        reason='Switch HA 또는 VRRP HA 요약이 누락되었습니다.'
    elif switch not in ('active','standby') or vrrp not in ('active','standby'):
        reason='두 HA 요약에서 Active 또는 Standby를 확인할 수 없습니다.'
    elif switch!=vrrp:
        reason='Switch HA와 VRRP HA의 역할이 다릅니다.'
    elif switch=='active' and set(counts)=={'master'}:
        return 'Active',f'두 HA 요약이 Active이고 가상 라우터 {len(rows)}개가 모두 master입니다.',counts
    elif switch=='standby' and set(counts)=={'backup'}:
        return 'Standby',f'두 HA 요약이 Standby이고 가상 라우터 {len(rows)}개가 모두 backup입니다.',counts
    else:
        reason='HA 요약과 VRRP 가상 라우터 역할이 일치하지 않습니다.'
    return U,reason,counts

def role(d):
    return _ha(d)[0]

def _service_paths(d):
    virtual=index(d.get(a.VIRTUAL,[]),'VirtServerIndex')
    parts=index(d.get(a.PART,[]),'ServSeventhPartIndex','SeventhPartIndex')
    groups=index(d.get(a.GROUP,[]),'Index')
    real=index(d.get(a.REAL,[]),'Index')
    live=index(d.get(a.LIVE,[]),'VirtServIndex','SvcIndex','RealServIndex')
    members=defaultdict(list)
    for op in d.get(a.OPER,[]):
        if op.get('RealServGroupIndex') not in ('',None):
            members[str(op['RealServGroupIndex'])].append(op)
    for svc in d.get(a.SERVICE,[]):
        result=[]
        vid,sid=str(svc.get('ServIndex','')),str(svc.get('Index',''))
        vs=virtual.get((vid,),{})
        part=parts.get((vid,sid),{})
        gid=str(svc.get('RealGroup') or part.get('RealGroup') or '')
        g=groups.get((gid,),{})
        for op in members.get(gid) or [{}]:
            rid=str(op['ServIndex']) if op.get('ServIndex') is not None else ''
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
        # Keep the placeholder for the original topology view, never count it.
        yield result

def topology(d):
    return [row for paths in _service_paths(d) for row in paths]

def _service_row(paths,oper_present,unassigned,missing_ids):
    first=paths[0]
    item={field:first[field] for field in ('service','vip','vport','group')}
    item.update(members=None,up=None,failed=None,unknown=None,enabledFailed=None)
    if not item['group']:
        return dict(item,risk='그룹 매핑 미확인')
    if not oper_present:
        return dict(item,risk='그룹 운영표 미수집')
    if unassigned:
        return dict(item,risk='운영표에 그룹을 식별할 수 없는 행이 있음')
    if item['group'] in missing_ids:
        return dict(item,risk='멤버 ID 누락')
    if len(paths)==1 and not first['real']:
        return dict(item,members=0,up=0,failed=0,unknown=0,enabledFailed=0,risk='운영표에 그룹 멤버 없음')
    ids={row['real'] for row in paths}
    if len(ids)!=len(paths) or '' in ids:
        return dict(item,risk='멤버 ID 중복 또는 누락')
    counts=Counter(row['health'] for row in paths)
    up,failed=counts['up'],counts['failed']
    unknown=sum(n for name,n in counts.items() if name not in HEALTH.values())
    # Count group administration separately from the global Real setting.
    enabled_failed=sum(row['admin']=='ENA' and row['health']=='failed' for row in paths)
    if any(row['health']=='failed' and row['admin'] not in ADMIN.values() for row in paths):
        enabled_failed=None
    if unknown:
        risk='일부 멤버 상태 미확인' if up else '정상 멤버 확인 불가'
    elif failed==len(paths):
        risk='전체 멤버 Health 실패'
    elif not up:
        risk='up 상태 멤버 없음'
    elif failed:
        risk='일부 멤버 Health 실패'
    elif up!=len(paths):
        risk='일부 멤버가 up 이외 상태'
    else:
        risk='전체 멤버 up'
    return dict(item,members=len(paths),up=up,failed=failed,unknown=unknown,
                enabledFailed=enabled_failed,risk=risk)

def _insights(d,groups,ha):
    # An absent mapping is not evidence that a Real is unused.
    oper=d.get(a.OPER,[])
    unassigned=any(row.get('RealServGroupIndex') in (None,'') for row in oper)
    missing_ids={str(row.get('RealServGroupIndex')) for row in oper if row.get('ServIndex') in (None,'')}
    configured=[str(row['Index']) for row in d.get(a.REAL,[]) if row.get('Index') not in (None,'')]
    orphaned=None
    if (a.REAL in d and a.OPER in d and not unassigned and not missing_ids and
        len(set(configured))==len(d[a.REAL])):
        used={str(row['ServIndex']) for row in oper}
        orphaned=[rid for rid in configured if rid not in used]
    return dict(haReason=ha[1],vrrpCounts=ha[2],
                serviceRows=[_service_row(paths,a.OPER in d,unassigned,missing_ids) for paths in groups],
                unreferencedReals=orphaned)

def insights(d):
    return _insights(d,_service_paths(d),_ha(d))

def memory(d):
    f,t=d.get('mpMemStatsFree'),d.get('mpMemStatsTotal')
    if type(f)==int and type(t)==int and 0<=f<=t and t:
        return round((t-f)*100/t,1)

def summary(rec):
    d=rec['data']
    groups=list(_service_paths(d))
    links=[row for paths in groups for row in paths]
    ha=_ha(d)
    facts=_insights(d,groups,ha)
    alarms=[]
    measured=[r for r in facts['serviceRows'] if r['members'] is not None]
    failed=sum(r['failed'] for r in measured)
    members=sum(r['members'] for r in measured)
    if failed:
        alarms.append(f'Health failed {failed}/{members}건')
    if (any(not r['members'] or r['unknown'] for r in facts['serviceRows']) or
        any(m['admin'] not in ADMIN.values() or not m['ip'] or not m['rport'] for m in links)):
        alarms.append('서비스 연결 또는 상태 일부 미확인')
    for table,field,desc in [('PortInfoTable','Link','물리 포트'),('IpIntfInfoTable','Status','IP 인터페이스')]:
        rows=d.get(table,[])
        if rows and all(str(r.get(field))=='2' for r in rows):
            alarms.append(f'{desc} {len(rows)}개 모두 down')
    if ha[0]==U:
        alarms.append('HA 역할 미확인 · 제어 잠금')
    for value,limit,label in [(memory(d),90,'MP 메모리'),(d.get('mpCpuStatsUtil4Seconds'),85,'MP CPU')]:
        if type(value) in (int,float) and value>=limit:
            alarms.append(f'{label} {limit}% 이상')
    for e in rec['events']:
        if e['result']!='OK':
            alarms.append(e['result']+' · '+e['path'])
    return dict(**rec,links=links,alarms=alarms,role=ha[0],insights=facts,memory=memory(d),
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

