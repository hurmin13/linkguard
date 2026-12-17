"""In-memory policy exercises. No network clients, files or hardware adapters."""
from copy import deepcopy
from datetime import datetime,timezone

class Refused(ValueError):
    pass

class Sandbox:
    def __init__(self,device,role,links,grants):
        self.device=device
        self.role=role
        self.links=deepcopy(links)
        self.grants=grants
        self.history=[]

    def read(self):
        return deepcopy(self.links)

    def plan(self,actor,real,target,reason,group=None):
        if not isinstance(reason,str) or not reason.strip() or target not in ('ENA','DIS'):
            raise Refused('변경 사유와 목표 상태 필요')
        if self.role not in ('Active','Standalone'):
            raise Refused('HA 역할 제한')
        before=self.read()
        scope='realAdmin' if group is None else 'admin'
        indices=[i for i,r in enumerate(before) if r['real']==real and (group is None or group==r['group'])]
        if not indices:
            raise Refused('대상 없음')
        services=sorted({before[i]['service'] for i in indices})
        rules=self.grants.get(actor,set())
        if not all((self.device,s,scope) in rules for s in services):
            raise Refused('장비 또는 영향 서비스 권한 부족')
        if any(before[i][scope]!=('DIS' if target=='ENA' else 'ENA') for i in indices):
            raise Refused('기존 상태 불일치')
        after=deepcopy(before)
        for i in indices:
            after[i][scope]=target
        for service in services:
            rows=[r for r in after if r['service']==service]
            if any(not all(r.get(k) for k in ('real','ip','rport','group')) or
                   r.get('admin') not in ('DIS','ENA') or r.get('realAdmin') not in ('DIS','ENA') for r in rows):
                raise Refused('매핑 또는 관리 상태 불명')
            if target=='DIS':
                removed={r['ip'] for r in rows if r['real']==real}
                if not any(r['ip'] not in removed and r['admin']==r['realAdmin']=='ENA' and r.get('health')=='up'
                           and r.get('groupRuntime')=='running' for r in rows):
                    raise Refused('다른 정상 서버 없음')
        return dict(simulation=True,actor=actor,device=self.device,scope=scope,real=real,group=group,
                    services=services,target=target,reason=reason.strip(),before=before,after=after)

    def apply_mock(self,plan,acknowledged):
        fresh=self.plan(plan['actor'],plan['real'],plan['target'],plan['reason'],plan['group'])
        if fresh!=plan or set(acknowledged)!=set(fresh['services']):
            raise Refused('영향 범위 또는 사전 상태 변경')
        self.links=deepcopy(fresh['after'])
        entry=dict(fresh,at=datetime.now(timezone.utc).isoformat(),readback=self.read())
        self.history.append(deepcopy(entry))
        return entry

