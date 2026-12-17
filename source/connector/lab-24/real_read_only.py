"""Local real status reader for the 2.4 signed read-only web bridge."""
import sys
from pathlib import Path
import threading
import queue
import tkinter as tk
from tkinter import ttk, messagebox
sys.path.insert(0,str(Path(__file__).resolve().parent))
import alteon_ro as ro
import unify_lab as lab
import dashboard as ui


def form(account, password):
    return dict(user=account,password=password,web=True,realStatus=True,auto=False,control=False)


def run():
    if len(sys.argv)!=1:
        raise SystemExit('No arguments accepted')
    root=tk.Tk()
    root.title('L4 Unify 2.4.0  |  Real 운영 조회 · 읽기 전용')
    root.resizable(False,False)
    root.option_add('*Font','{Malgun Gothic} 10')
    try:
        server=lab.SoleServer(('127.0.0.1',lab.relay.PORT),ui.handler(lab))
    except OSError:
        messagebox.showerror('L4 Unify','이미 실행 중인 연결 도우미를 먼저 종료하세요.')
        root.destroy()
        return
    with server:
        manager=server.manager=ui.Manager(lab,server)
        manager.approvals=False
        threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            if not lab.check_port(server):
                messagebox.showerror('L4 Unify','로컬 연결 포트를 확인하세요.')
                return
            for slot in manager.slots.values():
                threading.Thread(target=manager.watch,args=(slot,),daemon=True).start()
            registered,_=ro.registry(lab)
            frm=ttk.Frame(root,padding=24)
            frm.grid()
            ttk.Label(frm,text='Alteon  |  Real 운영 조회',font=('Malgun Gothic',16,'bold')).grid(row=0,column=0,columnspan=3,sticky='w')
            ttk.Label(frm,text='HTTPS 443   ·   읽기 전용',foreground='#006554').grid(row=0,column=3,sticky='e')
            ttk.Label(frm,text='웹 연결과 Real 운영 조회가 선택되어 있습니다. 두 장비의 계정을 입력하세요.\n장비마다 조회 1회 후 서명된 웹 수집을 기다립니다. 인증 실패 시 재시도하지 않습니다.\n비밀번호는 관리 PC 메모리에서만 사용하며, 세션은 최대 15분입니다.',padding=(0,12)).grid(row=1,column=0,columnspan=4,sticky='w')
            for i,s in enumerate(('관리 IP','계정','비밀번호','조회 상태')):
                ttk.Label(frm,text=s).grid(row=2,column=i,sticky='w')
            rows={}
            for i,host in enumerate(ro.HOSTS,3):
                ttk.Label(frm,text=host,width=17).grid(row=i,column=0,sticky='w')
                u=ttk.Entry(frm,width=18)
                p=ttk.Entry(frm,show='●',width=24)
                u.grid(row=i,column=1,pady=7,padx=(0,10))
                p.grid(row=i,column=2,padx=(0,10))
                status=ttk.Label(frm,text='입력 대기',width=26)
                status.grid(row=i,column=3,sticky='w')
                if host not in registered or not lab.pin_path(registered[host]).is_file():
                    status.configure(text='등록 또는 지문 확인 필요')
                    u.configure(state='disabled')
                    p.configure(state='disabled')
                else:
                    rows[host]=(u,p,status)
            results=queue.Queue()
            pending=set()
            note=ttk.Label(frm,text='조회 후 웹 저장이 완료될 때까지 창을 열어 두세요.',foreground='#006554')
            note.grid(row=5,columnspan=4,sticky='w',pady=8)
            def collect(host,fields):
                try:
                    answer=manager.handle(dict(op='collect',forms={host:fields}))[host]
                except Exception:
                    answer='입력 또는 조회 오류'
                finally:
                    fields.clear()
                results.put((host,answer))
            def submit():
                if pending:return
                requested={}
                for host,(u,p,status) in rows.items():
                    if not u.get() and not p.get():continue
                    if not u.get() or not p.get():
                        note.configure(text=host+' 계정과 비밀번호를 모두 입력하세요.')
                        return
                    requested[host]=form(u.get(),p.get())
                if not requested:
                    note.configure(text='조회할 장비의 계정과 비밀번호를 입력하세요.')
                    return
                for host,fields in requested.items():
                    u,p,status=rows[host]
                    u.delete(0,'end')
                    p.delete(0,'end')
                    status.configure(text='조회 중')
                    pending.add(host)
                    threading.Thread(target=collect,args=(host,fields),daemon=True).start()
                go.configure(state='disabled')
                note.configure(text='장비별 인증서 지문을 검증하고 관리 API를 조회합니다.')
            def tick():
                if manager.closing.is_set():
                    root.destroy()
                    return
                while not results.empty():
                    host,text=results.get_nowait()
                    pending.discard(host)
                    rows[host][2].configure(text=text)
                    if not pending:
                        go.configure(state='normal')
                        note.configure(text='웹 준비 장비는 지금 수집할 수 있습니다. 실패한 장비는 원인을 먼저 확인하세요.')
                for host,(_,_,status) in rows.items():
                    if host in pending:continue
                    slot=manager.slots[host]
                    if slot.valid() and slot.bridge:
                        status.configure(text='웹 응답 전송 완료' if server.sent.get(host) else '웹 준비 · 조회 전용')
                    elif slot.session=='expired':
                        status.configure(text='세션 만료')
                root.after(500,tick)
            def quit_app():
                if messagebox.askyesno('L4 Unify','웹 수집 연결을 종료할까요?',default='no',parent=root):
                    manager.closing.set()
                    root.destroy()
            ttk.Button(frm,text='연결 종료',command=quit_app).grid(row=6,column=0,pady=(10,0),sticky='w')
            go=ttk.Button(frm,text='입력한 장비 조회',command=submit)
            go.grid(row=6,column=3,pady=(10,0),sticky='e')
            root.protocol('WM_DELETE_WINDOW',quit_app)
            root.bind('<Return>',lambda e:submit())
            if rows:next(iter(rows.values()))[0].focus_set()
            root.lift()
            root.after(500,tick)
            root.mainloop()
        finally:
            manager.closing.set()
            server.shutdown()
            for slot in manager.slots.values():
                with slot.lock:slot.forget()

if __name__=='__main__':
    run()
