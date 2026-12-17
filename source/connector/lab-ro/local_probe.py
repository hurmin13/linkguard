"""One-shot local input. No listener, no persistent passwords, no web publication."""
import sys, os, threading, queue
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import unify_lab as lab
import alteon_ro as ro

def run(host,config,user,pw):
    reader=None
    try:
        client=ro.tls(lab,config)
        reader=ro.Reader(client,user,pw)
        with ro.exclusive(host):
            rec=reader.collect()
    except Exception as exc:
        rec=ro.failure(host,str(exc) if isinstance(exc,ro.Block) else type(exc).__name__)
    finally:
        if reader:
            reader.stop()
    try:
        ro.save(rec)
    except OSError:
        return '결과 저장 실패'
    errors=[e['result'] for e in rec['events'] if e['result']!='OK']
    return ('완료' if not errors else rec['status']+' · '+errors[0])+' · '+str(len(rec['events']))+'단계'

def main():
    import tkinter as tk
    from tkinter import ttk
    files,_=ro.registry(lab)
    root=tk.Tk()
    root.title('L4 Unify 2.3.1 RO  |  Alteon 일회성 조회')
    frame=ttk.Frame(root,padding=22)
    frame.grid()
    ttk.Label(frame,text='Alteon • HTTPS 443   /   읽기 전용',font=('Malgun Gothic',14,'bold')).grid(columnspan=4,sticky='w')
    ttk.Label(frame,text='장비별 계정을 직접 입력하세요. 빈 행은 건너뜁니다.\n저장 지문 검증 후 GET만 전송합니다. 인증 실패 시 중지합니다.\n비밀번호는 저장하지 않으며 결과는 이 PC에만 저장합니다.',padding=(0,12)).grid(columnspan=4,sticky='w')
    entries={}
    for i,label in enumerate(('관리 IP','계정','비밀번호','조회 상태')):
        ttk.Label(frame,text=label).grid(row=2,column=i,sticky='w')
    for i,h in enumerate(ro.HOSTS,3):
        ttk.Label(frame,text=h,width=17).grid(row=i,column=0)
        u=ttk.Entry(frame,width=17)
        p=ttk.Entry(frame,width=21,show='●')
        u.grid(row=i,column=1,padx=3,pady=5)
        p.grid(row=i,column=2,padx=3)
        t=ttk.Label(frame,text='대기' if h in files else '등록 파일 확인',width=29)
        t.grid(row=i,column=3,sticky='w')
        if h in files:
            entries[h]=(u,p,t)
    q=queue.Queue()
    pending=set()
    def worker(h,user,pw):
        q.put((h,run(h,files[h],user,pw)))
    def poll():
        while not q.empty():
            h,result=q.get()
            pending.remove(h)
            entries[h][2].config(text=result)
        if pending:
            root.after(200,poll)
        else:
            close.config(state='normal')
            root.protocol('WM_DELETE_WINDOW',root.destroy)
            root.after(60000,root.destroy)
    def submit():
        targets={h:(u.get(),p.get()) for h,(u,p,t) in entries.items() if u.get() and p.get()}
        if not targets:
            return
        go.config(state='disabled')
        close.config(state='disabled')
        root.protocol('WM_DELETE_WINDOW',lambda:None)
        root.after_cancel(timer)
        for h,(u,p,t) in entries.items():
            u.delete(0,'end')
            p.delete(0,'end')
            u.config(state='disabled')
            p.config(state='disabled')
            if h in targets:
                pending.add(h)
                t.config(text='검증 및 조회 중…')
                threading.Thread(target=worker,args=(h,*targets[h]),daemon=True).start()
            else:
                t.config(text='건너뜀')
        poll()
    go=ttk.Button(frame,text='입력한 장비 한 번 조회',command=submit)
    go.grid(row=6,column=1,columnspan=2,pady=(18,0),sticky='ew')
    close=ttk.Button(frame,text='닫기',command=root.destroy)
    close.grid(row=6,column=3,pady=(18,0))
    timer=root.after(900000,root.destroy)
    root.mainloop()

if __name__=='__main__':
    main()

