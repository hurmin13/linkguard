from pathlib import Path
from tempfile import TemporaryDirectory
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1] / 'connector'))
from metrics import write_metrics
with TemporaryDirectory() as folder:
    cfg={'deviceId':'id','name':'a"\n1','vendor':'A10','secret':'PRIVATE'}
    write_metrics(folder,cfg,{'ok':True,'snapshot':{'services':[{'name':'app','id':'1','current':42}],
        'members':[{'serviceId':'1','health':'up','enabled':0}]}})
    path,=Path(folder).glob('*.prom')
    value=path.read_text()
    assert 'PRIVATE' not in value and value.count('\n')==7 and 'l4unify_current_connections' in value
    assert 'l4unify_members_disabled' in value and 'service="app"} 1' in value
    write_metrics(folder,cfg,{'ok':False})
    assert path.read_text().endswith(' 0\n') and 'app' not in path.read_text()
    print('PASS local metrics and failure replacement')
