"""Optional local exporter. Contains no credentials or raw response bodies."""
from collections import defaultdict
import hashlib
import os
from pathlib import Path
import tempfile
import time


def quoted(value):
    return '"' + str(value).replace('\\', '\\\\').replace('"', '\\"').replace('\r','\\n').replace('\n','\\n') + '"'


def write_metrics(folder, cfg, result):
    device = str(cfg['deviceId'])
    suffix = hashlib.sha256(device.encode()).hexdigest()[:20]
    target = Path(folder) / ('l4unify_' + suffix + '.prom')
    tags = 'device_id=' + quoted(device) + ',device=' + quoted(cfg['name']) + ',vendor=' + quoted(cfg['vendor'])
    lines = ['l4unify_collection_timestamp_seconds{' + tags + '} ' + str(int(time.time())),
             'l4unify_collection_success{' + tags + '} ' + str(int(result['ok']))]
    if result['ok']:
        snapshot = result['snapshot']
        if snapshot.get('cpu') is not None:
            lines.append('l4unify_cpu_percent{' + tags + '} ' + str(float(snapshot['cpu'])))
        counts = defaultdict(lambda: dict(up=0, down=0, disabled=0, unknown=0))
        for m in snapshot['members']:
            status = 'disabled' if m['enabled'] == 0 else m['health'] if m['enabled'] == 1 else 'unknown'
            counts[m['serviceId']][status] += 1
        for s in snapshot['services']:
            labels = tags + ',service_id=' + quoted(s['id']) + ',service=' + quoted(s['name'])
            for key, value in counts[s['id']].items():
                lines.append('l4unify_members_' + key + '{' + labels + '} ' + str(value))
            for key, metric in [('current', 'current_connections'), ('inBits','received_bits_total'), ('outBits','sent_bits_total')]:
                if key in s:
                    lines.append('l4unify_' + metric + '{' + labels + '} ' + str(int(s[key])))
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=folder, mode='w', encoding='utf-8', newline='\n', delete=False) as f:
            tmp = Path(f.name)
            f.write('\n'.join(lines)+'\n')
        os.replace(tmp, target)
    finally:
        if tmp:
            tmp.unlink(missing_ok=True)
