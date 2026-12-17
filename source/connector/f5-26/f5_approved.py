"""One signed and locally approved BIG-IP pool member session update."""
import hmac
import json
import secrets
import subprocess
import sys
import time

import bridge_base as base
import f5_policy as policy

KIND='f5-member-v1'
MARK='pool-member-v1'
_DIALOG="""
import tkinter as tk
import sys,time
prompt=sys.stdin.read()
seconds=int(sys.argv[1])
action=sys.argv[2]
if action not in ('ENA','DIS') or not 1 <= seconds <= 44:raise SystemExit(2)
root=tk.Tk()
root.title('L4 Unify 2.6.1 | '+action+' 실장비 최종 확인')
root.configure(background='#f5f8fc')
root.attributes('-topmost',True)
end=time.monotonic()+seconds
approved=False
ready=False
def reject(*_):
    root.destroy()
def arm():
    global ready
    if time.monotonic()>=end:return reject()
    yes.configure(state='normal')
    ready=True
def consent():
    global approved
    approved=ready and time.monotonic()<end
    root.destroy()
root.protocol('WM_DELETE_WINDOW',reject)
root.bind('<Escape>',reject)
root.bind('<Return>',reject)
color='#a62433' if action=='DIS' else '#116148'
tk.Label(root,text='실장비 '+action+' 1회 승인',bg=color,fg='white',pady=12,font=('Malgun Gothic',15,'bold')).pack(fill='x')
tk.Label(root,text=prompt,justify='left',anchor='w',bg='#f5f8fc',fg='#17233b',wraplength=680,font=('Malgun Gothic',11)).pack(padx=22,pady=18,fill='x')
note=tk.Label(root,bg='#f5f8fc',fg=color,font=('Malgun Gothic',11,'bold'))
note.pack(fill='x')
bar=tk.Frame(root,bg='#f5f8fc')
bar.pack(fill='x',padx=22,pady=18)
no=tk.Button(bar,text='아니요 · 취소',command=reject,padx=12,pady=8,font=('Malgun Gothic',11))
no.pack(side='left')
yes=tk.Button(bar,text='예 · '+action+' 1회 승인',command=consent,fg='white',bg=color,padx=12,pady=8,font=('Malgun Gothic',11,'bold'),state='disabled')
yes.pack(side='right')
def tick():
    left=end-time.monotonic()
    if left<=0:return reject()
    note.configure(text=str(int(left+0.999))+'초 후 자동 취소 · 대상과 방향을 확인하세요')
    root.after(200,tick)
tick()
root.update_idletasks()
root.geometry('+%d+%d'%(max(0,(root.winfo_screenwidth()-root.winfo_reqwidth())//2),max(0,(root.winfo_screenheight()-root.winfo_reqheight())//2)))
root.lift()
no.focus_set()
root.after(1000,arm)
root.bell()
root.mainloop()
print('APPROVED' if approved else 'REJECTED',flush=True)
"""


def confirm(prompt,seconds,action):
    if action not in ('ENA','DIS') or type(seconds) is not int or not 5<=seconds<=45:
        return False
    try:
        p=subprocess.run([sys.executable,'-I','-B','-X','utf8','-c',_DIALOG,str(seconds-1),action],
            input=prompt,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            encoding='utf8',timeout=seconds,check=False,
            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        return p.returncode==0 and p.stdout.strip()=='APPROVED'
    except (subprocess.TimeoutExpired,OSError,ValueError):
        return False


class MemberRelay:
    def __init__(self,slot):
        if not slot.manager.approvals or not slot.api.pin or slot.c!=slot.api.c:
            raise ValueError()
        self.slot=slot
        self.config=dict(slot.c)
        self.nonces={}
        self.armed=True
        self.baseline=None

    def active(self):
        s=self.slot
        return (self.armed and s.manager.approvals and s.bridge is self and s.valid() and
                s.c==self.config==s.api.c and s.c['host']==s.host and bool(s.api.pin))

    def challenge(self):
        with self.slot.lock:
            now=time.monotonic()
            self.nonces={k:v for k,v in self.nonces.items()if v>now}
            if not self.active() or len(self.nonces)>=8:raise ValueError()
            nonce=secrets.token_hex(24)
            self.nonces[nonce]=now+60
            return dict(nonce=nonce,writable=self.baseline is not None,control=MARK)

    def execute(self,body):
        c=self.config
        raw=body['payload']
        sign=base.relay.sign
        if not hmac.compare_digest(body['signature'],sign(c['secret'],'request',raw)):
            raise ValueError()
        j=json.loads(raw)
        s=self.slot
        with s.lock:
            if (not self.active() or body['deviceId']!=c['deviceId'] or
                any(j[k]!=c[k] for k in ('deviceId','host','vendor','port')) or
                not isinstance(j['jobId'],str) or not j['jobId'] or
                j['kind'] not in ('sync',KIND) or type(j['exp'])is not int or
                not 0<j['exp']-time.time()<=120 or
                self.nonces.pop(j['nonce'],0)<=time.monotonic()):
                raise ValueError()
            change=j['kind']==KIND
            self.sent=False
            self.status=None
            try:
                self.nonces.clear()
                if change:
                    result=self.change(j)
                else:
                    self.baseline=None
                    result=s.fetch('WEB',armed=True)
                    if not self.active():raise policy.Refused('PC 세션 만료')
                    self.baseline=result['snapshot']
                result['ok']=True
            except Exception as e:
                if self.sent:
                    code=('HTTP '+str(self.status)+' · ') if self.status else ''
                    msg=code+'전송 후 결과 미확인 · 자동 재시도 금지 · 조회 전용 재확인 필요'
                else:
                    msg=str(e)[:240] if isinstance(e,(policy.Refused,base.Problem)) else 'PC 사전 검증 중단 · 전송 없음'
                result=dict(ok=False,error=msg,sent=self.sent,writable=False)
            finally:
                if change:
                    self.armed=False
                    self.baseline=None
                    s.clear('closed','1회 승인 종료 · 웹 변경 이력 확인')
            result['jobId']=j['jobId']
            if change:result['sent']=self.sent
            payload=json.dumps(result,ensure_ascii=False,separators=(',',':'))
            return dict(payload=payload,signature=sign(c['secret'],'result',payload))

    def change(self,j):
        s=self.slot
        if not self.baseline:
            raise policy.Refused('먼저 승인 모드에서 웹 수집을 완료하세요.')
        permitted=policy.plan(self.baseline,j)
        until=min(s.until,time.monotonic()+j['exp']-time.time())
        def check():
            if not self.active() or time.monotonic()>=until or time.time()>=j['exp']:
                raise policy.Refused('유효 시간 만료 · 전송 없음')
        def refresh():
            check()
            snap=s.fetch('WEB')['snapshot']
            check()
            if policy.plan(snap,j)['fingerprint']!=permitted['fingerprint']:
                raise policy.Refused('관리 상태, Health 또는 매핑이 바뀌었습니다. 다시 검토하세요.')
            return snap

        snap=refresh()
        endpoints=[f"{v['vip']}:{v['port']}" for v in snap['services']if v['id'] in j['affected']]
        prompt='\n'.join([permitted['description'],snap['f5']['hostname'],
            '가상 서버 '+', '.join(endpoints[:8])+(' 외 '+str(len(endpoints)-8)+'개' if len(endpoints)>8 else ''),
            '요청자 '+j['actor'],'사유 '+j['reason'],
            '일반 DIS 후 기존 연결과 지속성 세션은 계속될 수 있습니다.',
            '선택한 Pool 멤버만 1회 변경합니다. 승인하시겠습니까?'])
        action='ENA' if j['enabled'] else 'DIS'
        if not confirm(prompt,min(45,int(until-time.monotonic())-10),action):
            raise policy.Refused('PC 승인 취소 또는 시간 만료 · 전송 없음')
        before=refresh()
        check()
        conn=s.api.connection()
        try:
            check()
            encoded=json.dumps(permitted['body'],separators=(',',':')).encode('ascii')
            self.sent=True
            conn.request('PATCH',permitted['path'],body=encoded,
              headers={'Content-Type':'application/json','Accept':'application/json',
                       'Authorization':s.api.auth,'Connection':'close'})
            r=conn.getresponse()
            self.status=r.status
            if r.status not in (200,204):
                if r.status in (401,403):s.api.close()
                raise policy.Refused('장비 응답 미확인')
            if r.status==200:
                raw=r.read(256*1024+1)
                if not raw or len(raw)>256*1024:raise ValueError()
                reply=json.loads(raw)
                if (not isinstance(reply,dict) or reply.get('code',200)!=200 or
                    reply.get('error') or reply.get('errorStack') or
                    reply.get('fullPath',j['fullPath'])!=j['fullPath'] or
                    not policy.matches_target_session(reply.get('session'),j['enabled'])):
                    raise ValueError()
        finally:
            conn.close()
        result=s.fetch('WEB')
        if not policy.verify(before,result['snapshot'],j):
            raise policy.Refused('변경 후 결과 불일치')
        return result
