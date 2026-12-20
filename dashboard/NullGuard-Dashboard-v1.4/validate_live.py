"""Read-only deployment smoke check; no event generation or service changes."""
import os
from pathlib import Path
import data as db
import health_metrics as hm

p=Path(os.environ.get('NULLGUARD_DB',str(Path.home()/'nullguard/database/nullguard.db')))
with db.connect(p) as c:
    t,_,_,_=db.overview(c)
    print('Overview:',t['events'],'events')
    n,_,_,_=db.selected(c,severity=12);print('Severity >=12:',n)
    print('Incidents:',len(db.incidents(c)),'rows; scenarios:',len(db.SCENARIOS))
    print('MITRE:',len(db.mitre(c)[1]),'recorded IDs')
    for scope in ('network','fim'):
        n,_,w,a=db.selected(c,scope=scope)
        stats=(db.network_stats if scope=='network' else db.fim_stats)(c,w,a)
        print(scope,n,'records; analytics OK')
    print('Telemetry categories:',len(db.health(c)))
    result=c.execute('PRAGMA quick_check').fetchall()
    if len(result)!=1 or result[0][0]!='ok':raise SystemExit('Database quick_check did not pass')
    print('Database quick_check: ok; SQL smoke: PASS')
h=hm.host_metrics()
print('Physical host metrics:', 'PASS' if h else 'UNAVAILABLE (check WSL interop; dashboard will show unavailable)')
if h:print(f"Physical CPU: {h['cpu_pct']:.1f}%; memory: {h['ram_pct']:.1f}%")
u=hm.unit_metrics(); print('Unit status:',hm.overall(u,h))
for row in u:print(row['service'],row['state'])
print('Dashboard browser and automatic refresh still require runtime validation.')
