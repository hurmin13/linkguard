"""Validate the same SQLite CAS + audit transaction used by the D1 API."""
import sqlite3
from pathlib import Path
con=sqlite3.connect(':memory:')
con.executescript(Path('drizzle/0000_thin_sumo.sql').read_text())
con.execute("INSERT INTO devices VALUES ('d','test','F5','demo','demo','10.0.0.1','lab','test','Active','healthy',10,0,0,'demo','now')")
con.execute("INSERT INTO services VALUES ('s','d','test','10.0.0.2',443,'TCP','rr','none','none')")
con.execute("INSERT INTO members VALUES ('m','s','test','10.0.0.3',443,1,'up',0,1)")
con.commit()
def change(revision, enabled, audit_id):
    with con:
        result=con.execute('UPDATE members SET enabled = ?, revision = revision + 1 WHERE id = ? AND revision = ? AND enabled != ?', (enabled,'m',revision,enabled)).rowcount
        con.execute('INSERT INTO audits (id,at,actor,actor_id,effective_role,action,target,device_id,service_id,member_id,before,after,reason,result) SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,? WHERE changes() = 1', (audit_id,'now','operator','u','operator','ENA' if enabled else 'DIS','m','d','s','m','before','after','test','success'))
    return result
assert change(1,0,'a1')==1
assert change(1,0,'a2')==0
assert change(1,1,'a3')==0
assert con.execute('SELECT count(*) FROM audits').fetchone()[0]==1
assert con.execute('SELECT enabled,revision FROM members').fetchone()==(0,2)
try:
    change(2,1,'a1')
except sqlite3.IntegrityError:
    pass
else:
    raise AssertionError('Audit failure should roll back state')
assert con.execute('SELECT enabled,revision FROM members').fetchone()==(0,2)
assert change(2,1,'a4')==1
assert con.execute('SELECT count(*) FROM audits').fetchone()[0]==2
print('PASS: duplicate/stale writes blocked; audit atomicity and rollback verified')
