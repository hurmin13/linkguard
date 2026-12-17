"""Read-only by default, optional one-shot approval per selected tenant."""
import queue
import re
import threading
import tkinter as tk
from tkinter import messagebox, ttk


def _pin(value):
    value = re.sub(r'^sha-?256\s*(?:fingerprint)?\s*[:=]\s*', '', value.strip(), flags=re.I)
    return re.sub(r'[: -]', '', value)


def _enter(manager, host, user, password, pin, events, control, network):
    failed = False
    try:
        if not manager.closing.is_set():
            manager.slots[host].enter(user, password, pin, control=control, network=network)
    except Exception:
        # Do not display or log a transport exception or request data.
        failed = True
    finally:
        del user, password, pin
        events.put((host, failed))


def _stop(slot):
    try:
        slot.stop()
    except Exception:
        pass


def run(manager):
    root = tk.Tk()
    root.title('L4 Unify 2.6.0 | F5 BIG-IP '+('1회 승인 선택' if manager.approvals else '읽기 전용'))
    root.option_add('*Font', '{Malgun Gothic} 10')
    bold = ('Malgun Gothic', 10, 'bold')
    teal, muted, alert = '#006454', '#445670', '#9A361E'
    frame = ttk.Frame(root, padding=(20, 14))
    frame.pack(fill='both', expand=True)
    frame.columnconfigure(3, weight=1)
    ttk.Label(frame, text='F5 BIG-IP 테넌트 조회', font=('Malgun Gothic', 16, 'bold')).grid(
        row=0, column=0, columnspan=3, sticky='w')
    ttk.Label(frame, text=('장비별 1회 승인 선택' if manager.approvals else '조회 전용')+'   ·   HTTPS 443', foreground=teal, font=bold).grid(
        row=0, column=3, sticky='e')
    ttk.Label(frame, text=(
        'r10600의 BIG-IP 테넌트만 지원합니다. F5OS 관리 주소와 구분해 조회할 장비만 입력하세요.\n'
        '저장 지문이 없을 때 지문 칸을 비우면 CA 검증을 사용합니다. 자체 서명 등으로 CA 검증이 안 되면\n'
        '별도 경로로 확인한 각 장비의 SHA-256 인증서 지문을 직접 입력하세요.\n'
        '인증 실패 시 다시 시도하지 않습니다. 웹 수집이 끝날 때까지 이 창을 열어 두세요.'),
        foreground=muted).grid(row=1, columnspan=4, sticky='w', pady=(7, 12))
    for i, text in enumerate(('관리 주소', '계정', '비밀번호', '조회 상태')):
        ttk.Label(frame, text=text, font=bold).grid(row=2, column=i, sticky='w')

    events = queue.SimpleQueue()
    rows, states, pending, errors = {}, {}, set(), set()
    approval=tk.StringVar(value='')
    network=tk.BooleanVar(value=True)
    for i, host in enumerate(manager.slots):
        n = 3 + i * 4
        ttk.Separator(frame).grid(row=n, columnspan=4, sticky='ew', pady=6)
        ttk.Label(frame, text=host, width=17, font=bold).grid(row=n+1, column=0, sticky='w')
        user = ttk.Entry(frame, width=17, exportselection=False)
        password = ttk.Entry(frame, width=20, show='●', exportselection=False)
        pin = ttk.Entry(frame, exportselection=False)
        for col, entry in enumerate((user, password), 1):
            entry.grid(row=n+1, column=col, padx=(0, 10), sticky='ew')
        pin.grid(row=n+2, column=1, columnspan=2, padx=(0, 10), pady=(4, 0), sticky='ew')
        for entry in (user, password, pin):
            entry.configure(state='disabled')
        cert = ttk.Label(frame, text='등록 확인 중', foreground=muted)
        cert.grid(row=n+2, column=0, sticky='w')
        status = ttk.Label(frame, text='확인 중', width=42, wraplength=340)
        status.grid(row=n+1, column=3, sticky='w')
        summary = ttk.Label(frame, foreground=muted, wraplength=340)
        summary.grid(row=n+2, column=3, sticky='w')
        rows[host] = (user, password, pin, cert, status, summary)
        if manager.approvals:
            ttk.Radiobutton(frame,text='이 장비만 1회 승인 대기',value=host,variable=approval).grid(row=n+3,column=0,columnspan=3,sticky='w')

    foot = 3 + len(rows)*4
    ttk.Checkbutton(frame,text='Self IP · VLAN · 라우팅 · 인증서 만료일 추가 조회',variable=network).grid(row=foot,column=0,columnspan=3,sticky='w')
    if manager.approvals:
        ttk.Radiobutton(frame,text='전체 조회 전용',value='',variable=approval).grid(row=foot,column=3,sticky='w')
    foot+=1
    note = ttk.Label(frame, text='입력한 계정과 비밀번호는 조회를 시작하면 입력란에서 지워집니다.',
                     foreground=teal, wraplength=700)
    note.grid(row=foot, columnspan=4, sticky='w', pady=(10, 6))

    def clear(entry):
        entry.configure(state='normal')
        entry.delete(0, 'end')

    def render():
        for host, (user, password, pin, cert, status, summary) in rows.items():
            state = states.get(host) or {}
            registered, pinned = state.get('registered'), state.get('pinned')
            waiting = host in pending
            enabled = bool(registered) and not pending
            for entry in (user, password, pin):
                if not registered or (entry is pin and pinned):
                    if entry.index('end'):
                        clear(entry)
                entry.configure(state='normal' if enabled and (entry is not pin or not pinned) else 'disabled')
            cert.configure(text=('등록 확인 필요' if not registered else
                                 '저장 지문 사용' if pinned else 'SHA-256 선택'))
            seconds = max(0, int(state.get('seconds') or 0))
            remaining = f'{seconds//60:02d}:{seconds%60:02d}' if seconds else '—'
            total = state.get('total') or 0
            count = f"{state.get('success', 0)}/{total}" if total else '—'
            hostname = state.get('hostname') or '미확인'
            summary.configure(text=f'호스트 {hostname}  ·  API 성공 {count}  ·  남은 시간 {remaining}')
            if waiting:
                text, color = '인증서 확인 및 조회 중…', teal
            elif host in errors:
                text, color = '조회 실패 · 등록 및 인증 정보를 확인하세요.', alert
            elif not state:
                text, color = ('상태 확인 불가' if host in states else '등록 확인 중'), muted
            elif not registered:
                text, color = '일치하는 장비 연결 파일을 확인하세요.', alert
            else:
                text = state.get('message') or state.get('phase') or '입력 대기'
                color = teal if seconds else muted
            status.configure(text=text, foreground=color)
        go.configure(state='disabled' if pending or not any(
            s and s.get('registered') for s in states.values()) else 'normal')

    def submit():
        if pending or manager.closing.is_set():
            return
        selected = []
        for host, (user, password, pin, *_) in rows.items():
            if not (states.get(host) or {}).get('registered'):
                continue
            if not any(entry.index('end') for entry in (user, password, pin)):
                continue
            if not user.get().strip() or not password.index('end'):
                note.configure(text=f'{host} 계정과 비밀번호를 모두 입력하세요.', foreground=alert)
                return
            if pin.get().strip() and not re.fullmatch(r'[a-fA-F0-9]{64}', _pin(pin.get())):
                note.configure(text=f'{host} SHA-256 지문 64자리를 확인하세요.', foreground=alert)
                return
            selected.append(host)
        if not selected:
            note.configure(text='조회할 장비의 계정과 비밀번호를 입력하세요.', foreground=alert)
            return
        chosen=approval.get()
        if chosen and (not manager.approvals or selected!=[chosen]):
            note.configure(text='승인 대기는 선택한 한 장비의 계정만 입력하세요.',foreground=alert)
            return
        if chosen and any(s and s.get('armed') for s in states.values()):
            note.configure(text='기존 승인 대기 세션 종료 후 다시 시도하세요.',foreground=alert)
            return
        approval.set('')
        pending.update(selected)
        errors.difference_update(selected)
        for host in selected:
            user, password, pin = rows[host][:3]
            worker = threading.Thread(target=_enter, daemon=True, args=(
                manager, host, user.get().strip(), password.get(), _pin(pin.get()), events, host==chosen, network.get()))
            for entry in (user, password, pin):
                clear(entry)
            try:
                worker.start()
            except RuntimeError:
                events.put((host, True))
        note.configure(text=f'{len(selected)}대 조회 중입니다. 입력하지 않은 장비는 건너뛰었습니다.', foreground=teal)
        render()

    def poll():
        if manager.closing.is_set():
            root.destroy()
            return
        while True:
            try:
                host, failed = events.get_nowait()
            except queue.Empty:
                break
            pending.discard(host)
            if failed:
                errors.add(host)
            if not pending:
                note.configure(text='장비별 결과를 확인하세요. 웹 연결이 준비된 장비는 웹에서 수집할 수 있습니다.',
                               foreground=teal)
        for host, slot in manager.slots.items():
            try:
                states[host] = slot.state()
            except Exception:
                states[host] = None
        render()
        root.after(250, poll)

    def close():
        if messagebox.askyesno('L4 Unify', '웹 연결과 장비별 조회 세션을 종료할까요?', parent=root, default='no'):
            manager.closing.set()
            root.destroy()

    ttk.Button(frame, text='연결 종료', command=close).grid(row=foot+1, column=0, sticky='w')
    go = ttk.Button(frame, text='입력한 장비 조회', command=submit, state='disabled')
    go.grid(row=foot+1, column=3, sticky='e')
    root.protocol('WM_DELETE_WINDOW', close)
    root.bind('<Return>', lambda event: submit())
    root.after(0, poll)
    try:
        root.mainloop()
    finally:
        manager.closing.set()
        for slot in manager.slots.values():
            _stop(slot)
