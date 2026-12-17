"""Human-readable summaries of the allowlisted events only. No network or secrets."""
import ssl

MESSAGES={
 'NO_REGISTRATION':'허용 장비의 기존 연결 파일을 확인하세요.',
 'REGISTRATION_CHANGED':'기존 등록 파일이나 저장 지문이 변경되어 연결을 닫았습니다.',
 'PIN_FILE':'저장된 지문 파일과 등록 경로를 확인하세요.',
 'PIN_MISMATCH':'저장 지문과 장비 인증서가 일치하지 않아 인증을 중단했습니다.',
 'TLS_CERT':'인증서 유효기간과 신뢰 경로를 확인하세요.',
 'TLS':'인증서와 HTTPS 연결을 확인하세요.',
 'INPUT':'장비 계정의 공백과 입력 형식을 확인하세요.',
 'TIMEOUT':'정해진 시간 안에 응답을 받지 못했습니다.',
 'CONNECT':'관리 주소의 HTTPS 연결 상태를 확인하세요.',
 'HTTP_401':'REST 인증 거부. 이 장비의 자동 인증을 중단했습니다.',
 'HTTP_403':'이 조회 API에 대한 계정 권한을 확인하세요.',
 'HTTP_429':'요청이 제한되어 이 장비의 수집을 중단했습니다.',
 'BUSY':'같은 장비의 다른 조회가 진행 중입니다.',
 'PARTIAL':'요청한 속성 일부가 응답에 없습니다.',
 'SCHEMA':'응답 형식이 예상한 표와 다릅니다.',
 'API_ERROR':'장비가 API 오류를 반환했습니다.',
 'INVALID_JSON':'JSON 응답을 확인할 수 없습니다.',
 'SIZE':'허용한 응답 크기를 초과했습니다.',
}

def local_code(exc,stage):
    if stage=='input':
        return 'INPUT'
    if isinstance(exc,ssl.SSLCertVerificationError):
        return 'TLS_CERT'
    if isinstance(exc,TimeoutError):
        return 'TIMEOUT'
    if isinstance(exc,ssl.SSLError):
        return 'TLS'
    if isinstance(exc,ConnectionError):
        return 'CONNECT'
    if str(exc).startswith('관리 인증서 지문 불일치'):
        return 'PIN_MISMATCH'
    if str(exc).startswith(('저장 지문','SHA-256')) or isinstance(exc,(UnicodeError,FileNotFoundError,PermissionError)):
        return 'PIN_FILE'
    return 'TLS'

def report(rec):
    events=rec.get('events',[])
    requests=[e for e in events if e.get('path','').startswith('/config/')]
    totals=dict(count=len(requests),succeeded=sum(e.get('result')=='OK' for e in requests),
                elapsed=sum(e.get('ms',0) for e in requests))
    # A partial field or unsupported table may precede the actual authentication failure.
    stop=next((e for e in requests if e.get('http') in (401,403,429)),None)
    problem=stop or next((e for e in events if e.get('result')!='OK'),None)
    if not problem:
        return dict(**totals,message='',code=None)
    code=problem.get('result')
    seq=requests.index(problem)+1 if problem in requests else None
    msg=MESSAGES.get(code,'API 진단에서 최초 실패 응답을 확인하세요.')
    if not seq:
        return dict(**totals,code=code,step=None,message='장비 GET 전 · '+msg)
    before=sum(e.get('result')=='OK' for e in requests[:seq-1])
    stage='첫 GET' if seq==1 else f'GET {seq}번째 · 앞선 성공 {before}건'
    return dict(**totals,code=code,step=seq,before=before,message=stage+' · '+msg)
