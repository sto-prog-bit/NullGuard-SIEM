"""Read-only queries for NullGuard's existing SQLite schema."""
from contextlib import contextmanager
from pathlib import Path
import sqlite3
import json
import ipaddress

def ip_family(value):
    try: return "IPv"+str(ipaddress.ip_address(value).version)
    except (ValueError,TypeError): return "Unknown"

def canonical_ip(value):
    try: return str(ipaddress.ip_address(value))
    except (ValueError,TypeError): return None

EVENT_COLS = ('event_id,timestamp_utc,category,agent_id,hostname,location,event_code,rule_id,severity,description,username,actor_username,target_username,actor_uid,source_ip,destination_ip,process_name,object_path,action,mitre_ids,ingested_at_utc')
SCENARIOS = {
    'NG-CORR-001':'Windows authentication & admin membership',
    'NG-CORR-003':'Account creation & privileged logon',
    'NG-CORR-004':'Admin membership, PowerShell & FIM',
    'NG-CORR-005':'PowerShell & suspicious upload',
    'NG-CORR-006':'SSH authentication & privileged shell',
    'NG-CORR-007':'Sudo authentication & critical FIM',
    'NG-CORR-008':'Privileged shell, FIM & suspicious upload',
}
# Display names only: never assign techniques or change original IDs.
TECHNIQUES = {
 'T1110':'Brute Force','T1110.001':'Password Guessing','T1110.003':'Password Spraying',
 'T1136.001':'Local Account','T1098.007':'Additional Local or Domain Groups',
 'T1059.001':'PowerShell','T1548.003':'Sudo and Sudo Caching','T1048':'Exfiltration Over Alternative Protocol',
 'T1112':'Modify Registry','T1565.001':'Stored Data Manipulation','T1078':'Valid Accounts',
 'T1485':'Data Destruction','T1070.004':'File Deletion','T1059.003':'Windows Command Shell',
 'T1087':'Account Discovery','T1484':'Domain or Tenant Policy Modification','T1098':'Account Manipulation',
 'T1531':'Account Access Removal','T1546.011':'Application Shimming','T1543.003':'Windows Service',
 'T1021.004':'SSH','T1055':'Process Injection','T1055.012':'Process Hollowing','T1055.003':'Thread Execution Hijacking',
 'T1021':'Remote Services','T1562.001':'Impair Defenses: Disable or Modify Tools','T1489':'Service Stop',
 'T1529':'System Shutdown/Reboot','T1136':'Create Account',
}

@contextmanager
def connect(path):
    uri = Path(path).expanduser().resolve().as_uri() + '?mode=ro'
    conn = sqlite3.connect(uri, uri=True, timeout=3)
    conn.row_factory = sqlite3.Row
    conn.create_function('ng_ip_family',1,ip_family,deterministic=True)
    conn.create_function('ng_canonical_ip',1,canonical_ip,deterministic=True)
    try:
        conn.execute('PRAGMA query_only=ON')
        conn.execute('PRAGMA busy_timeout=3000')
        conn.execute('BEGIN')
        yield conn
    finally:
        conn.close()

def rows(conn, sql, params=()):
    return [dict(r) for r in conn.execute(sql, params)]

def filters(hours=None, category=None, agent=None, severity=0, search='', prefix=''):
    p = prefix
    clauses, args = [], []
    if hours is not None:
        clauses.append(f'julianday({p}timestamp_utc)>=julianday(\'now\', ?)')
        args.append(f'-{int(hours)} hours')
    if category:
        clauses.append(f'{p}category=?'); args.append(category)
    if agent:
        clauses.append(f'{p}agent_id=?'); args.append(agent)
    if severity:
        clauses.append(f'COALESCE({p}severity,0)>=?'); args.append(int(severity))
    if search:
        fields = ['description','hostname','username','actor_username','target_username','source_ip','destination_ip','object_path','process_name','event_id','rule_id']
        clauses.append('('+' OR '.join(f'instr(lower(COALESCE(CAST({p}{f} AS TEXT),\'\')), lower(?))>0' for f in fields)+')')
        args.extend([search]*len(fields))
    return (' AND '.join(clauses) or '1=1'), args

def overview(c, hours=None):
    w,a=filters(hours)
    totals=rows(c,f'''SELECT COUNT(*) events, COUNT(CASE WHEN severity>0 AND rule_id IS NOT NULL THEN 1 END) alerts,
      COUNT(CASE WHEN severity>=12 THEN 1 END) high_events, COUNT(DISTINCT agent_id) agents,
      MAX(julianday(ingested_at_utc)) last_ingest FROM events WHERE {w}''',a)[0]
    cats=rows(c,f'SELECT category,COUNT(*) count FROM events WHERE {w} GROUP BY category ORDER BY count DESC',a)
    trend=rows(c,f"SELECT strftime('%Y-%m-%dT%H:00:00Z',timestamp_utc) hour,COUNT(*) count FROM events WHERE {w} AND julianday(timestamp_utc) IS NOT NULL GROUP BY hour ORDER BY hour",a)
    severities=rows(c,f'SELECT severity,COUNT(*) count FROM events WHERE {w} GROUP BY severity ORDER BY severity',a)
    return totals,cats,trend,severities

def events(c, hours=None, category=None, agent=None, severity=0, search='', scope='all', limit=500):
    w,a=filters(hours,category,agent,severity,search)
    if scope=='network': w+=' AND rule_id IN (100279,100280,100281,100283,100284,100290,100291)'
    elif scope=='fim': w+=" AND category='FIM'"
    elif scope!='all': raise ValueError('Unknown scope')
    total=c.execute(f'SELECT COUNT(*) FROM events WHERE {w}',a).fetchone()[0]
    result=rows(c,f'SELECT {EVENT_COLS} FROM events WHERE {w} ORDER BY julianday(timestamp_utc) DESC,event_id DESC LIMIT ?',a+[min(2000,max(1,int(limit)))])
    return total,result

def incidents(c, hours=None, phase=0, scenario=None, limit=500):
    w,a=['i.scenario IN ('+','.join('?' for _ in SCENARIOS)+')'],list(SCENARIOS)
    if hours is not None: w.append("julianday(i.last_seen_utc)>=julianday('now',?)"); a.append(f'-{int(hours)} hours')
    if phase: w.append('s.phase=?'); a.append(int(phase))
    if scenario: w.append('i.scenario=?'); a.append(scenario)
    return rows(c,'''SELECT i.*,s.phase,s.anchor_identity,s.engine_version,s.phase1_event_id,s.phase2_event_id,s.phase3_event_id,
      ROUND((julianday(i.last_seen_utc)-julianday(i.first_seen_utc))*86400,3) AS sequence_seconds
      FROM incidents i JOIN incident_correlation_v2_state s USING(incident_id) WHERE '''+' AND '.join(w)+' ORDER BY julianday(i.last_seen_utc) DESC,i.incident_id LIMIT ?',a+[min(2000,max(1,int(limit)))])

def incident_counts(c,hours=None):
    w,a=('1=1',[]) if hours is None else ("julianday(i.last_seen_utc)>=julianday('now',?)",[f'-{int(hours)} hours'])
    w+=' AND i.scenario IN ('+','.join('?' for _ in SCENARIOS)+')'; a+=list(SCENARIOS)
    return rows(c,f'''SELECT i.scenario,s.phase,COUNT(*) count FROM incidents i JOIN incident_correlation_v2_state s USING(incident_id) WHERE {w} GROUP BY i.scenario,s.phase ORDER BY i.scenario,s.phase''',a)

def evidence(c, incident_id):
    return rows(c,'''SELECT ie.event_id,ie.role,e.timestamp_utc,e.rule_id,e.severity,e.description,e.actor_username,e.target_username,e.process_name,e.object_path,e.source_ip,e.destination_ip,e.mitre_ids,e.event_code
      FROM incident_events ie LEFT JOIN events e ON e.event_id=ie.event_id WHERE ie.incident_id=? ORDER BY julianday(e.timestamp_utc),ie.event_id,ie.role''',(incident_id,))

def event_detail(c,event_id):
    return rows(c,'SELECT * FROM events WHERE event_id=?',(event_id,))

def mitre(c,hours=None,category=None,origin='All'):
    w,a=filters(hours,category,prefix='e.')
    if origin=='Custom': w+=' AND e.rule_id BETWEEN 100000 AND 100999'
    elif origin=='Built-in': w+=' AND e.rule_id IS NOT NULL AND e.rule_id NOT BETWEEN 100000 AND 100999'
    # Malformed JSON is treated as unavailable, not guessed.
    valid="CASE WHEN json_valid(e.mitre_ids) THEN CASE WHEN json_type(e.mitre_ids)='array' THEN e.mitre_ids ELSE '[]' END ELSE '[]' END"
    m=rows(c,f'''SELECT j.value technique,COUNT(DISTINCT e.event_id) events,COUNT(DISTINCT e.rule_id) rules
       FROM events e JOIN json_each({valid}) j WHERE {w} AND j.type='text' GROUP BY j.value ORDER BY events DESC,j.value''',a)
    for r in m: r['name']=TECHNIQUES.get(r['technique'],'See ATT&CK catalog')
    counts=rows(c,f'''SELECT COUNT(*) total,COUNT(CASE WHEN EXISTS(SELECT 1 FROM json_each({valid}) j WHERE j.type='text') THEN 1 END) mapped FROM events e WHERE {w}''',a)[0]
    return counts,m

def ids_from_json(value):
    try: x=json.loads(value or '[]')
    except (ValueError,TypeError): return []
    return sorted(set(v for v in x if isinstance(v,str))) if isinstance(x,list) else []

def health(c):
    return rows(c,'''SELECT category,COUNT(*) events,MAX(julianday(ingested_at_utc)) latest_ingest_jd,
       MAX(julianday(timestamp_utc)) latest_event_jd FROM events GROUP BY category ORDER BY category''')

# All filters are parameterized; no caller-supplied SQL.
NETWORK = {100279:'Diagnostic',100280:'Outbound connection',100281:'Suspected upload',100283:'Denylisted connection',100284:'Denylisted upload',100290:'Suspected upload',100291:'Denylisted upload'}
RAW = "CASE WHEN json_valid(raw_json) THEN raw_json ELSE '{}' END"
ACTION = f"CASE WHEN rule_id=554 THEN 'Created' WHEN rule_id=550 THEN 'Modified' WHEN rule_id=553 THEN 'Deleted' ELSE CASE lower(COALESCE(json_extract({RAW},'$.syscheck.event'),action,'')) WHEN 'added' THEN 'Created' WHEN 'modified' THEN 'Modified' WHEN 'deleted' THEN 'Deleted' ELSE 'Other' END END"
OBJECT = f"CASE WHEN rule_id IN (750,751,752) OR lower(COALESCE(json_extract({RAW},'$.syscheck.path'),object_path,'')) GLOB 'hkey_*' OR lower(COALESCE(json_extract({RAW},'$.syscheck.mode'),''))='registry' THEN 'Registry' WHEN rule_id IN (550,553,554) OR json_type({RAW},'$.syscheck')='object' THEN 'File' ELSE 'Other / unknown' END"
WHODATA = f"(json_extract({RAW},'$.syscheck.audit.user.id') IS NOT NULL OR json_extract({RAW},'$.syscheck.audit.user.name') IS NOT NULL OR json_extract({RAW},'$.syscheck.audit.process.id') IS NOT NULL OR json_extract({RAW},'$.syscheck.audit.process.name') IS NOT NULL)"
FAMILY="ng_ip_family(destination_ip)"
NETKEY=f"CASE WHEN category='WINDOWS' AND json_extract({RAW},'$.nullguard.source_network_event_id') IS NOT NULL AND json_extract({RAW},'$.nullguard.source_network_event_id')<>'' THEN json_array(agent_id,category,json_extract({RAW},'$.nullguard.source_network_event_id')) WHEN category='LINUX' AND json_extract({RAW},'$.source_event_id') IS NOT NULL AND json_extract({RAW},'$.source_event_id')<>'' THEN json_array(agent_id,category,json_extract({RAW},'$.source_event_id')) ELSE NULL END"

def selected(c,hours=None,category=None,agent=None,severity=0,search='',scope='all',limit=500,kind='All',rule=None,source='',destination='',process='',family='All',nettype='All',action='All',object_type='All',path='',who=False,technique=None,origin='All'):
    w,a=filters(hours,category,agent,severity,search)
    if scope=='network': w+=' AND rule_id IN ('+','.join(map(str,NETWORK))+')'
    elif scope=='fim': w+=" AND category='FIM'"
    elif scope!='all': raise ValueError('Unknown scope')
    if kind=='Alerts': w+=' AND rule_id IS NOT NULL AND severity>0'
    elif kind=='Raw telemetry': w+=' AND rule_id IS NULL'
    elif kind=='Other rule records': w+=' AND rule_id IS NOT NULL AND (severity IS NULL OR severity<=0)'
    if rule is not None: w+=' AND rule_id=?'; a.append(int(rule))
    for value,field in [(source,'source_ip'),(destination,'destination_ip'),(process,'process_name'),(path,'object_path')]:
        if value: w+=f" AND instr(lower(COALESCE({field},'')),lower(?))>0"; a.append(value)
    if family!='All': w+=f' AND ({FAMILY})=?'; a.append(family)
    if nettype!='All':
        ids=[k for k,v in NETWORK.items() if v==nettype]
        if not ids: raise ValueError('Unknown detection type')
        w+=' AND rule_id IN ('+','.join('?' for _ in ids)+')'; a+=ids
    if action!='All': w+=f' AND ({ACTION})=?'; a.append(action)
    if object_type!='All': w+=f' AND ({OBJECT})=?'; a.append(object_type)
    if who: w+=' AND '+WHODATA
    if origin=='Custom': w+=' AND rule_id BETWEEN 100000 AND 100999'
    elif origin=='Built-in': w+=' AND rule_id IS NOT NULL AND rule_id NOT BETWEEN 100000 AND 100999'
    if technique is not None:
        w+=" AND EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(mitre_ids) THEN CASE WHEN json_type(mitre_ids)='array' THEN mitre_ids ELSE '[]' END ELSE '[]' END) j WHERE j.type='text' AND j.value=?)"; a.append(technique)
    n=c.execute(f'SELECT COUNT(*) FROM events WHERE {w}',a).fetchone()[0]
    extra=''
    if scope=='fim': extra=f",({ACTION}) AS file_action,({OBJECT}) AS object_type,({WHODATA}) AS whodata,COALESCE(json_extract({RAW},'$.syscheck.audit.user.name'),json_extract({RAW},'$.syscheck.audit.user.id'),actor_username) AS audit_actor,COALESCE(json_extract({RAW},'$.syscheck.audit.process.name'),process_name) AS audit_process,json_extract({RAW},'$.syscheck.audit.process.id') AS audit_pid"
    if scope=='network': extra=f',({FAMILY}) AS address_family'
    ev=rows(c,f'SELECT {EVENT_COLS}{extra} FROM events WHERE {w} ORDER BY julianday(timestamp_utc) DESC,event_id DESC LIMIT ?',a+[min(2000,max(1,int(limit)))])
    return n,ev,w,a

def network_stats(c,w,a):
    counts=rows(c,f'''SELECT COUNT(*) hits,COUNT(CASE WHEN rule_id IN (100283,100284,100291) THEN 1 END) deny,COUNT(CASE WHEN rule_id IN (100281,100284,100290,100291) THEN 1 END) uploads,COUNT(DISTINCT ng_canonical_ip(destination_ip)) destinations,COUNT(DISTINCT {NETKEY}) identified_sources,COUNT(CASE WHEN ({NETKEY}) IS NULL THEN 1 END) unlinked FROM events WHERE {w}''',a)[0]
    groups=rows(c,f'SELECT rule_id,COUNT(*) count FROM events WHERE {w} GROUP BY rule_id',a)
    for r in groups:r['type']=NETWORK.get(r['rule_id'],'Other')
    return counts,groups,top(c,w,a,'destination_ip'),top(c,w,a,'process_name'),timeline(c,w,a),rows(c,f'SELECT {FAMILY} family,COUNT(*) count FROM events WHERE {w} GROUP BY family',a)

def top(c,w,a,field):
    if field not in {'destination_ip','process_name','object_path'}: raise ValueError('Unknown field')
    return rows(c,f"SELECT {field},COUNT(*) count FROM events WHERE {w} AND {field} IS NOT NULL AND {field}<>'' GROUP BY {field} ORDER BY count DESC,{field} LIMIT 10",a)

def timeline(c,w,a):
    return rows(c,f"SELECT strftime('%Y-%m-%dT%H:00:00Z',timestamp_utc) hour,COUNT(*) count FROM events WHERE {w} AND julianday(timestamp_utc) IS NOT NULL GROUP BY hour ORDER BY hour",a)

def fim_stats(c,w,a):
    counts=rows(c,f'SELECT COUNT(*) total,COUNT(CASE WHEN {WHODATA} THEN 1 END) whodata FROM events WHERE {w}',a)[0]
    return counts,rows(c,f'SELECT {ACTION} action,{OBJECT} object_type,COUNT(*) count FROM events WHERE {w} GROUP BY action,object_type',a),top(c,w,a,'object_path'),timeline(c,w,a)

def active_agents(c):
    # Deployment's monitored endpoints only; historical records stay accessible in All.
    return [r['agent_id'] for r in rows(c,"SELECT DISTINCT agent_id FROM events WHERE agent_id IN ('000','001') ORDER BY agent_id")]

def fim_detail(record):
    try: raw=json.loads(record.get('raw_json') or '{}')
    except (ValueError,TypeError):raw={}
    sc=raw.get('syscheck',{}) if isinstance(raw,dict) else {}
    if not isinstance(sc,dict):sc={}
    au=sc.get('audit',{}); au=au if isinstance(au,dict) else {}
    return {'path':sc.get('path') or record.get('object_path'),'audit':au,'hashes':[{'algorithm':k,'before':sc.get(k+'_before'),'after':sc.get(k+'_after')} for k in ('md5','sha1','sha256') if sc.get(k+'_before') or sc.get(k+'_after')]}

# Public display identifiers are aliases, never foreign keys or evidence IDs.
SCENARIO_ALIASES = {s: f'NG-SCENARIO-{n:03d}' for n,s in enumerate(SCENARIOS,1)}
PHASE_LABELS = {1:'Initial indicator',2:'Suspicious sequence',3:'Fully correlated'}
PHASE_STEPS = {
 'NG-CORR-001': ('Repeated Windows logon failures','Matching successful logon','Suspicious administrator membership'),
 'NG-CORR-003': ('Local account creation','Suspicious administrator membership','Matching privileged logon'),
 'NG-CORR-004': ('Suspicious administrator membership','Related suspicious PowerShell','Attributed sensitive FIM change'),
 'NG-CORR-005': ('Suspicious PowerShell','Related denylisted connection','Distinct suspected upload'),
 'NG-CORR-006': ('Repeated SSH authentication failures','Matching SSH login','Related privileged shell'),
 'NG-CORR-007': ('Repeated sudo authentication failures','Related privileged shell','Attributed critical FIM change'),
 'NG-CORR-008': ('Privileged shell','Attributed sensitive file change','Related suspected upload'),
}

def scenario_label(s):
    return SCENARIO_ALIASES.get(s,s)

def incident_label(incident_id,scenario):
    import hashlib
    return 'NG-INC-'+scenario_label(scenario).rsplit('-',1)[-1]+'-'+hashlib.sha256(incident_id.encode()).hexdigest()[:12].upper()

def reached_summary(scenario,phase):
    return ' → '.join(PHASE_STEPS[scenario][:int(phase)])

def phase_status(phase,status):
    return PHASE_LABELS[int(phase)] if status in ('candidate','correlated') else status

def scope_filter(scope):
    if scope=='fim':return "category='FIM'"
    if scope=='network':return 'rule_id IN ('+','.join(map(str,NETWORK))+')'
    if scope=='all':return '1=1'
    raise ValueError('Unknown scope')

def source_choices(c,scope='all',hours=None):
    w,a=filters(hours)
    return [(r['category'],r['agent_id']) for r in rows(c,f"SELECT DISTINCT category,agent_id FROM events WHERE {w} AND {scope_filter(scope)} AND agent_id IN ('000','001') ORDER BY category,agent_id",a)]

def severity_choices(c,scope='all',hours=None,category=None,agent=None,kind='All'):
    w,a=filters(hours,category,agent)
    w+=' AND '+scope_filter(scope)
    if kind=='Alerts':w+=' AND rule_id IS NOT NULL AND severity>0'
    elif kind=='Raw telemetry':w+=' AND rule_id IS NULL'
    return [0]+[r['severity'] for r in rows(c,f'SELECT DISTINCT severity FROM events WHERE {w} AND severity>0 ORDER BY severity',a)]
