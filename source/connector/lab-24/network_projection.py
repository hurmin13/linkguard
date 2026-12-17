"""Small signed subset of already collected Alteon tables. No I/O."""
import ipaddress
import re
from datetime import datetime


def _number(value):
    if type(value) is int or (type(value) is str and re.fullmatch(r'[0-9]{1,10}', value)):
        value = int(value)
        if 0 <= value <= 4294967295:
            return value


def _address(value):
    if type(value) is str and 0 < len(value) <= 45 and '%' not in value:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return None


def _mask(value):
    prefix = _number(value)
    if prefix is not None:
        return prefix if prefix <= 128 else None
    return _address(value)


_MONTHS = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()
_DATE = re.compile(
    r'(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) ([A-Z][a-z]{2}) +([0-9]{1,2}) '
    r'([0-9]{2}):([0-9]{2}):([0-9]{2}) ([0-9]{4})(?: GMT| UTC)?'
)


def _expiry(value):
    # Preserve the original Expirty reading. Never infer a time zone or parse free text.
    if type(value) is not str or len(value) > 32:
        return None
    match = _DATE.fullmatch(value)
    if not match:
        return None
    month, day, hour, minute, second, year = match.groups()
    try:
        datetime(int(year), _MONTHS.index(month) + 1, int(day), int(hour), int(minute), int(second))
    except ValueError:
        return None
    return value


_FIELDS = {
    'ports': ('PortInfoTable', 128, {
        'id': ('Indx', _number), 'link': ('Link', _number), 'mtu': ('PhyIfMtu', _number),
    }),
    'interfaces': ('IpIntfInfoTable', 64, {
        'id': ('Index', _number), 'address': ('Addr', _address),
        'mask': ('NetMask', _mask), 'vlan': ('Vlan', _number), 'status': ('Status', _number),
    }),
    'vlans': ('VlanInfoTable', 128, {
        'id': ('Id', _number), 'status': ('Status', _number),
    }),
    'routes': ('IpRouteInfoTable', 128, {
        'destination': ('DestIp', _address), 'mask': ('Mask', _mask),
        'gateway': ('Gateway', _address), 'interface': ('Interface', _number),
        'metric': ('Metric', _number), 'type': ('Type', _number),
    }),
    'certificates': ('SlbNewSslCfgCertsTable', 64, {
        'type': ('Type', _number), 'expires': ('Expirty', _expiry),
    }),
}


def project(d):
    """Keep absent, empty and truncated tables distinguishable."""
    result = {}
    for name, (key, limit, fields) in _FIELDS.items():
        entries = d.get(key)
        if not isinstance(entries, list) or len(entries) > 50000:
            continue
        rows = []
        total = 0
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            if name == 'certificates' and _number(entry.get('Type')) not in (3, 4, 5):
                continue
            total += 1
            if len(rows) >= limit:
                continue
            row = {field: val for field, (key_in, clean) in fields.items()
                   if (val := clean(entry.get(key_in))) is not None}
            if row:
                rows.append(row)
        result[name] = {'rows': rows, 'total': total}
    return result
