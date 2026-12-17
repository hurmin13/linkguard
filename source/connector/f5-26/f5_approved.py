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
from tkinter import messagebox
import sys
root=tk.Tk()
root.withdraw()
ok=messagebox.askyesno('L4 Unify · 실장비 Pool 멤버 변경 승인',sys.stdin.read(),parent=root,icon='warning',default='no')
root.destroy()
if ok:print('APPROVED')
"""


def confirm(prompt,seconds):
    if seconds<5:return False
    try:
        p=subprocess.run([sys.executable,'-I','-B','-X','utf8','-c',_DIALOG],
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
        if not confirm(prompt,min(45,int(until-time.monotonic())-10)):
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
                    reply.get('session')!=permitted['body']['session']):
                    raise ValueError()
        finally:
            conn.close()
        result=s.fetch('WEB')
        if not policy.verify(before,result['snapshot'],j):
            raise policy.Refused('변경 후 결과 불일치')
        return result
