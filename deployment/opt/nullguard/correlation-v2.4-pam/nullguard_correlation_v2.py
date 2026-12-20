#!/usr/bin/env python3
"""NullGuard correlation v2 — staging, deterministic, standard library only.

Reads existing events; no network calls. --write is explicit; use a SQLite
backup for staging. The optional nullguard.correlation_context object is an
extension contract, NOT assumed to be available from current collectors.
"""
import argparse
import hashlib
import ipaddress
import json
import ntpath
import posixpath
import re
import shlex
import sqlite3
from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from pathlib import Path

VERSION = '2.4-pam'
ADMIN = {100224, 100225}
FAIL = {60122, 100210, 100211, 100212}
SSH_FAIL = {5710, 5716, 5760}  # individual sshd alerts; not duplicate PAM alerts
FIM = {550, 553, 554, 594, 597, 598, 750, 751, 752}
NAMES = {
    '001': 'Brute force > successful login > suspicious admin membership',
    '003': 'Account creation > suspicious admin membership > privileged login',
    '004': 'Suspicious admin membership > PowerShell > sensitive FIM change',
    '005': 'Suspicious PowerShell > separate denylisted connection > suspected upload',
    '006': 'SSH brute force > successful SSH login > root shell',
    '007': 'Sudo brute force > root shell > critical file modification',
    '008': 'Root shell > sensitive file creation/modification > suspected upload',
}
LEVELS = {'001': (10,12,15), '003': (5,12,14),
          '004': (12,13,14), '005': (12,13,15), '006': (10,12,15),
          '007': (10,12,14), '008': (8,12,15)}


# Internal scenario keys are permanent storage/identity keys.
# External identifiers match Dashboard v1.2.
PUBLIC_SCENARIOS = {k: f'NG-SCENARIO-{n:03d}' for n,k in enumerate(NAMES,1)}
PHASE_LABELS = {1:'initial indicator', 2:'suspicious sequence', 3:'fully correlated'}


def observed_summary(scenario, phase):
    if phase not in PHASE_LABELS:
        raise ValueError('Invalid phase')
    steps = NAMES[scenario].split(' > ')
    return ' > '.join(steps[:phase]) + f' [phase {phase}/3; {PHASE_LABELS[phase]}; suspected activity]'


def mapping(v):
    return v if isinstance(v, dict) else {}


def val(v):
    if not isinstance(v, (str, int)) or isinstance(v, bool):
        return ''
    s = str(v).strip()
    return '' if s.casefold() in ('', '-', 'none', 'null', '(null)') else s


def lower(v):
    return val(v).casefold()


def same(a,b):
    return bool(a and b and a == b)


def ts(v):
    try:
        d = datetime.fromisoformat(str(v).replace('Z','+00:00'))
        return d.astimezone(timezone.utc) if d.tzinfo else None
    except (ValueError,TypeError,OverflowError):
        return None


def fmt(t):
    return t.isoformat(timespec='milliseconds')


def ip(v):
    try:
        a = ipaddress.ip_address(val(v))
        if a.is_unspecified:
            return ''
        if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
            return str(a.ipv4_mapped)
        return str(a)
    except ValueError:
        return ''


def sid(v):
    s = val(v).upper()
    return s if re.fullmatch(r'S-1-(?:\d+-)+\d+', s) and s not in ('S-1-0-0','S-1-5-18','S-1-5-19','S-1-5-20') else ''


def guid(v):
    s = lower(v).strip('{}')
    return s if re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',s) and s.replace('-','').strip('0') else ''


def logid(v):
    try:
        s=val(v); n=int(s,16) if s.lower().startswith('0x') else int(s,10)
        return str(n) if n > 0 else ''
    except ValueError:
        return ''


def account(domain,user):
    u=lower(user); d=lower(domain)
    if '\\' in u:
        # Wazuh/Sysmon may preserve escaped domain separators after JSON decoding.
        # Normalize a single separator run, not arbitrary nested account names.
        parts = re.split(r'\\+', u)
        if len(parts) != 2 or not all(parts) or (d and d != parts[0]):
            return ''
        d,u = parts
    if not d or not u or u.endswith('$') or u in ('system','local service','network service','anonymous logon'):
        return ''
    return d+'\\'+u


def linux_user(v):
    return val(v)  # Linux usernames are case-sensitive.


def tty(v):
    return val(v).removeprefix('/dev/')


def pathnorm(v,platform):
    p=val(v)
    if not p:
        return ''
    if platform=='WINDOWS':
        return ntpath.normpath(p).casefold()
    return posixpath.normpath(p) if p.startswith('/') else ''


@dataclass
class Event:
    id: str
    time: datetime
    cat: str
    agent: str
    host: str
    rid: int | None
    code: str
    raw: dict
    w: dict
    d: dict
    ctx: dict
    source: str
    dest: str
    path: str
    actor: str
    target: str
    uid: str
    key: str

    @classmethod
    def from_row(cls,r):
        time=ts(r['timestamp_utc']); eid=val(r['event_id']); agent=val(r['agent_id'])
        host=val(r['hostname']); cat=val(r['category'])
        if not (time and eid and agent and host):
            return None
        try:
            raw=json.loads(r['raw_json'])
        except (ValueError,TypeError):
            return None
        if not isinstance(raw,dict):
            return None
        d=mapping(raw.get('data')); win=mapping(d.get('win')); system=mapping(win.get('system'))
        w={str(k).casefold():v for k,v in mapping(win.get('eventdata')).items()}
        if isinstance(w.get('data'),list):
            for i in w['data']:
                if isinstance(i,dict) and i.get('name'):
                    w.setdefault(str(i['name']).casefold(),i.get('value',i.get('#text')))
        ng=mapping(raw.get('nullguard')); ctx=mapping(ng.get('correlation_context'))
        syscheck=mapping(raw.get('syscheck')); source_event=mapping(raw.get('source_event'))
        code=val(r['event_code']) or val(system.get('eventID'))
        # Same underlying Sysmon connection for both network and upload rules.
        original=val(ng.get('source_network_event_id')) if cat=='WINDOWS' and code=='3' else ''
        original=original or (val(raw.get('source_event_id')) if cat=='LINUX' else '') or val(raw.get('id')) or eid
        # Security log record identity is useful when the same Windows record is re-ingested.
        if cat=='WINDOWS' and code in ('4624','4625','4672','4720','4732'):
            syslower={str(k).casefold():v for k,v in system.items()}
            fields=[val(syslower.get(k)) for k in ('computer','channel','eventrecordid','systemtime')]
            if all(fields):
                original='security:'+ '|'.join(fields)
        key=f'{agent}|{cat}|{original}'
        return cls(eid,time,cat,agent,host,r['rule_id'],code,raw,w,d,ctx,
                   ip(w.get('ipaddress') or w.get('sourceip') or d.get('srcip') or r['source_ip']),
                   ip(w.get('destinationip') or source_event.get('destination_ip') or r['destination_ip']),
                   val(r['object_path']) or val(syscheck.get('path')),
                   val(r['actor_username']),val(r['target_username']),val(r['actor_uid']),key)

    @property
    def user(self):
        if self.cat=='WINDOWS':
            return account(self.w.get('targetdomainname'),self.w.get('targetusername'))
        return linux_user(self.d.get('srcuser') or self.actor or self.d.get('dstuser') or self.target)

    @property
    def process_user(self):
        return account('',self.w.get('user') or self.actor)

    @property
    def target_sid(self):
        return sid(self.w.get('targetusersid'))

    @property
    def member(self):
        return sid(self.w.get('membersid'))

    @property
    def pg(self):
        return guid(self.w.get('processguid') or self.ctx.get('process_guid'))

    @property
    def session(self):
        # Only from an independently verified enricher. No inferred session from UID/TTY.
        return val(self.ctx.get('session_id'))

    @property
    def login_uid(self):
        return val(self.ctx.get('login_uid'))

    @property
    def term(self):
        return tty(self.d.get('tty'))

    @property
    def is_fim(self):
        return self.cat=='FIM' and self.rid in FIM and bool(self.path)

    @property
    def is_admin(self):
        return self.cat=='WINDOWS' and self.code=='4732' and self.rid in ADMIN and self.w.get('targetsid')=='S-1-5-32-544' and bool(self.member)

    @property
    def is_ps(self):
        return self.cat=='WINDOWS' and self.rid==100230 and self.code=='1' and bool(self.pg)

    @property
    def is_login(self):
        return self.cat=='WINDOWS' and self.code=='4624' and self.w.get('logontype') in ('2','3','10','11',2,3,10,11) and bool(self.user and self.target_sid)

    @property
    def is_root(self):
        if self.cat!='LINUX' or self.rid!=100251 or self.d.get('dstuser')!='root' or not self.user or self.user=='root':
            return False
        try:
            argv=shlex.split(val(self.d.get('command')))
        except ValueError:
            return False
        # Conservative interactive shell subset; exclude bash -n, -c and scripts.
        return bool(argv and argv[0] in {f'{p}/{s}' for p in ('/bin','/usr/bin') for s in ('bash','sh','dash','zsh')} and all(x in ('-i','-l','--login','-il','-li') for x in argv[1:]) and self.term)


def later(a,b,window):
    return a.key!=b.key and a.agent==b.agent and a.host.casefold()==b.host.casefold() and 0 < (b.time-a.time).total_seconds() <= window


def login_match(f,s):
    if not (s.is_login and same(f.user,s.user) and str(f.w.get('logontype'))==str(s.w.get('logontype'))):
        return False
    if f.source or s.source:
        return same(f.source,s.source)
    # No IP: allow only a matching local authentication initiator context.
    return (str(s.w.get('logontype')) in ('2','11')
            and same(sid(f.w.get('subjectusersid')),sid(s.w.get('subjectusersid')))
            and same(logid(f.w.get('subjectlogonid')),logid(s.w.get('subjectlogonid')))
            and same(logid(f.w.get('processid')),logid(s.w.get('processid'))))


def login_process(s,p):
    if not (s.is_login and p.is_ps and same(s.user,p.process_user)):
        return False
    if same(guid(s.w.get('logonguid')),guid(p.w.get('logonguid'))):
        return True
    return same(logid(s.w.get('targetlogonid')),logid(p.w.get('logonid')))


def privileged(s, events):
    if not s.is_login:
        return None
    return next((e for e in events if e.cat=='WINDOWS' and e.code=='4672'
                 and abs((e.time-s.time).total_seconds())<=5
                 and same(s.target_sid,sid(e.w.get('subjectusersid')))
                 and same(logid(s.w.get('targetlogonid')),logid(e.w.get('subjectlogonid')))),None)


def same_linux_session(a,b):
    return same(a.session,b.session) and same(a.login_uid,b.login_uid)


def critical(e,platform,lab_paths):
    if not e.is_fim or mapping(e.raw.get('syscheck')).get('mode') not in ('realtime','whodata'):
        return False
    p=pathnorm(e.path,platform)
    if not p:
        return False
    for lp in lab_paths:
        lp=pathnorm(lp,platform)
        if lp and (p==lp or p.startswith(lp.rstrip('/\\')+ ('\\' if platform=='WINDOWS' else '/'))):
            return True
    if platform=='LINUX':
        exact={'/etc/passwd','/etc/shadow','/etc/group','/etc/gshadow','/etc/sudoers','/etc/ssh/sshd_config'}
        return p in exact or p.startswith(('/etc/sudoers.d/','/etc/ssh/sshd_config.d/','/etc/systemd/system/','/usr/local/bin/'))
    if p.startswith(('hkey_local_machine\\system\\currentcontrolset\\services\\tcpip\\', 'hkey_local_machine\\system\\currentcontrolset\\services\\tcpip6\\')):
        return False
    return (p.startswith('hkey_local_machine\\system\\currentcontrolset\\services\\')
            or bool(re.search(r'\\software\\microsoft\\windows\\currentversion\\run(?:once)?(?:\\|$)',p))
            or p.startswith('c:\\windows\\system32\\tasks\\'))


def same_win_process(p,e,processes):
    if same(p.pg,e.pg):
        return True
    child=processes.get(e.pg)
    return bool(child and same(p.pg,guid(child.w.get('parentprocessguid'))) and same(p.process_user,child.process_user))


def recent(events,e,seconds=120):
    return [x for x in events if 0 <= (e.time-x.time).total_seconds() <= seconds]


def distinct(events):
    return list({e.key:e for e in events}.values())


@dataclass
class Chain:
    scenario: str
    a: Event
    evidence: list
    phase: int=1
    last: Event|None=None
    second: Event|None=None
    third: Event|None=None

    @property
    def id(self):
        digest=hashlib.sha256(f'v2|{self.scenario}|{self.a.key}'.encode()).hexdigest()[:24]
        return 'NG-INC-V2-'+digest

    def extend(self,phase,event,extra=()):
        self.phase=phase; self.last=event
        if phase==2: self.second=event
        if phase==3: self.third=event
        self.evidence=list(dict.fromkeys(self.evidence+[event.id]+[x.id for x in extra]))


def choose(events,a,window,predicate):
    return next((x for x in events if later(a,x,window) and predicate(x)),None)


def choose_pair(events,a,window1,pred1,window2,pred2):
    first=None
    for b in events:
        if not (later(a,b,window1) and pred1(b)):
            continue
        if first is None:
            first=b
        d=choose(events,b,window2,lambda x:pred2(b,x) and x.key!=a.key)
        if d is not None:
            return b,d
    return first,None


def group_correlate(events,lab_paths,pam_cutover=None):
    from pam_telemetry import KIND, valid as valid_pam
    def native_pam(e):
        return (pam_cutover is not None and e.time>=pam_cutover and e.cat=='LINUX' and e.code==KIND and e.id==e.raw.get('id') and valid_pam(e.raw))
    def pam_group(e):
        return tuple(e.raw[k] for k in ('boot_id','pid_namespace','capture_id','uid','tty'))
    def root_matches(a,x):
        if not (x.is_root and same(x.user,a.user) and same(x.term,a.term)): return False
        if native_pam(a):
            prefix=f"{a.raw['boot_id']}:{a.raw['pid_namespace']}:"
            return x.login_uid==str(a.raw['uid']) and x.session.startswith(prefix)
        return pam_cutover is None or x.time<pam_cutover
    events=sorted(events,key=lambda e:(e.time,e.id))
    # Discard contradictory historical decisions rather than treating them as facts.
    rules=defaultdict(set)
    for e in events:
        if e.rid in (100280,100281,100283,100284): rules[e.key].add(e.rid)
    conflicts={k for k,v in rules.items() if {100280,100283}<=v or {100281,100284}<=v}
    events=[e for e in events if e.key not in conflicts]
    processes={e.pg:e for e in events if e.cat=='WINDOWS' and e.code=='1' and e.pg}
    seen=set(); cooldown={}; chains=[]
    for a in events:
        candidates=[]
        if a.cat=='WINDOWS' and a.code=='4625' and a.rid in (100210,100211) and a.user:
            failures=distinct([x for x in recent(events,a) if x.cat=='WINDOWS' and x.code=='4625' and x.rid in FAIL and same(x.user,a.user) and (a.rid==100210 or same(x.source,a.source))])
            if a.rid==100210 or (a.source and len(failures)>=5):
                candidates.append(('001',(a.user,a.source),failures))
        if a.cat=='WINDOWS' and a.code=='4720' and a.rid==100221 and sid(a.w.get('targetsid')):
            candidates.append(('003',None,[]))
        if a.is_admin: candidates.append(('004',None,[]))
        if a.is_ps: candidates.append(('005',None,[]))
        if a.cat=='LINUX' and a.rid in SSH_FAIL and a.user and a.source:
            failures=distinct([x for x in recent(events,a) if x.cat=='LINUX' and x.rid in SSH_FAIL and same(x.user,a.user) and same(x.source,a.source)])
            if len(failures)>=5: candidates.append(('006',(a.user,a.source),failures))
        if native_pam(a) and a.raw['pam_result']==7:
            # Count unique return observations in the same capture and terminal.
            # Journal summaries cannot contribute after the explicit cutover.
            failures=distinct([x for x in events if native_pam(x) and x.raw['pam_result']==7 and pam_group(x)==pam_group(a)
                and same(x.user,a.user) and 0<=a.raw['return_ns']-x.raw['return_ns']<=120_000_000_000])
            if len(failures)>=5: candidates.append(('007',('pam',)+pam_group(a),failures))
        if a.cat=='LINUX' and a.rid in (100249,100250) and a.user and a.term and (pam_cutover is None or a.time<pam_cutover):
            failures=distinct([x for x in recent(events,a) if x.cat=='LINUX' and x.rid in (100249,100250) and same(x.user,a.user) and same(x.term,a.term)])
            if a.rid==100250 or len(failures)>=5: candidates.append(('007',(a.user,a.term),failures))
        if a.is_root: candidates.append(('008',None,[]))
        for sc,burst,extra in candidates:
            if (sc,a.key) in seen: continue
            seen.add((sc,a.key))
            if burst is not None:
                k=(sc,burst)
                if k in cooldown and (a.time-cooldown[k]).total_seconds()<=120: continue
                cooldown[k]=a.time
            c=Chain(sc,a,list(dict.fromkeys([a.id]+[x.id for x in extra])),last=a)
            b=None; d=None; additional=[]
            if sc=='001':
                b,d=choose_pair(events,a,300,lambda x:login_match(a,x),600,
                                lambda mid,x:x.is_admin and same(x.member,mid.target_sid))
            elif sc=='003':
                b,d=choose_pair(events,a,600,lambda x:x.is_admin and same(x.member,sid(a.w.get('targetsid'))),600,
                                lambda mid,x:x.is_login and same(x.target_sid,mid.member) and privileged(x,events) is not None)
                if d: additional=[privileged(d,events)]
            elif sc=='004':
                def ps_after_admin(p):
                    return p.is_ps and any(l.is_login and same(l.target_sid,a.member) and later(a,l,600) and later(l,p,600) and login_process(l,p) for l in events)
                b,d=choose_pair(events,a,600,ps_after_admin,300,
                                lambda mid,x:critical(x,'WINDOWS',lab_paths) and same(mid.pg,guid(x.ctx.get('process_guid'))) and same(a.member,val(x.ctx.get('audit_sid'))))
                if b:
                    login=next(l for l in events if l.is_login and same(l.target_sid,a.member) and later(a,l,600) and later(l,b,600) and login_process(l,b))
                    c.evidence.append(login.id)
            elif sc=='005':
                b,d=choose_pair(events,a,300,lambda x:x.cat=='WINDOWS' and x.rid==100283 and x.code=='3' and bool(x.dest) and same_win_process(a,x,processes),300,
                                lambda mid,x:x.cat=='WINDOWS' and x.rid==100284 and x.code=='3' and same(x.dest,mid.dest) and same(x.pg,mid.pg))
            elif sc=='006':
                b,d=choose_pair(events,a,300,lambda x:x.cat=='LINUX' and x.rid==5715 and same(x.user,a.user) and same(x.source,a.source),600,
                                lambda mid,x:x.is_root and same(x.user,mid.user) and same_linux_session(mid,x))
            elif sc=='007':
                b,d=choose_pair(events,a,300,lambda x:root_matches(a,x),300,
                                lambda mid,x:critical(x,'LINUX',lab_paths) and same_linux_session(mid,x) and val(x.ctx.get('effective_uid'))=='0')
            elif sc=='008':
                b,d=choose_pair(events,a,300,lambda x:critical(x,'LINUX',lab_paths) and x.rid in (550,554) and same_linux_session(a,x) and val(x.ctx.get('effective_uid'))=='0',300,
                                lambda mid,x:x.cat=='LINUX' and x.rid==100291 and same_linux_session(a,x) and same(pathnorm(mid.path,'LINUX'),pathnorm(x.ctx.get('upload_path'),'LINUX')))
            if b: c.extend(2,b)
            if d: c.extend(3,d,additional)
            for ev in (a,b,d):
                if ev: c.evidence.extend(ev.ctx.get('evidence_ids',[]))
            c.evidence=list(dict.fromkeys(c.evidence))
            chains.append(c)
    return chains,len(conflicts)


DDL='''
CREATE TABLE IF NOT EXISTS incidents (
 incident_id TEXT PRIMARY KEY, scenario TEXT NOT NULL, category TEXT NOT NULL,
 agent_id TEXT NOT NULL, hostname TEXT, first_seen_utc TEXT NOT NULL,
 last_seen_utc TEXT NOT NULL, severity INTEGER NOT NULL,
 status TEXT NOT NULL DEFAULT 'candidate', summary TEXT NOT NULL,
 created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));
CREATE TABLE IF NOT EXISTS incident_events (
 incident_id TEXT NOT NULL, event_id TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('trigger','followup')),
 PRIMARY KEY(incident_id,event_id,role), FOREIGN KEY(incident_id) REFERENCES incidents(incident_id));
CREATE TABLE IF NOT EXISTS incident_correlation_v2_state (
 incident_id TEXT PRIMARY KEY, phase INTEGER NOT NULL CHECK(phase BETWEEN 1 AND 3),
 anchor_identity TEXT NOT NULL, engine_version TEXT NOT NULL,
 phase1_event_id TEXT NOT NULL, phase2_event_id TEXT, phase3_event_id TEXT,
 FOREIGN KEY(incident_id) REFERENCES incidents(incident_id));
'''


def read_events(conn,since):
    conn.row_factory=sqlite3.Row
    groups=defaultdict(list); skipped=0
    rows=conn.execute('''SELECT event_id,timestamp_utc,category,agent_id,hostname,rule_id,event_code,
      raw_json,source_ip,destination_ip,object_path,actor_username,target_username,actor_uid
      FROM events WHERE category IN ('WINDOWS','LINUX','FIM') AND
      (rule_id IN (60122,100210,100211,100212,100221,100224,100225,100230,100231,100232,
       100280,100281,100283,100284,5710,5716,5760,5715,100249,100250,100251,100291,
       550,553,554,594,597,598,750,751,752) OR event_code IN ('1','4624','4625','4672','4720','4732','linux_process_execution','linux_upload_connection_candidate','linux_process_fork','linux_pam_authentication'))''')
    for row in rows:
        e=Event.from_row(row)
        if not e: skipped+=1; continue
        if since and e.time<since: continue
        groups[(e.agent,e.host.casefold())].append(e)
    return groups,skipped


def persist(conn,chains):
    conn.executescript(DDL)
    new=updated=0
    with conn:
        conn.execute('BEGIN IMMEDIATE')
        for c in chains:
            old=conn.execute('SELECT phase FROM incident_correlation_v2_state WHERE incident_id=?',(c.id,)).fetchone()
            if old and old[0]>=c.phase: continue
            summary=observed_summary(c.scenario,c.phase)
            level=LEVELS[c.scenario][c.phase-1]
            if old:
                conn.execute('UPDATE incidents SET last_seen_utc=?,severity=?,summary=?,status=CASE WHEN status IN (\'candidate\',\'correlated\') THEN ? ELSE status END WHERE incident_id=?',
                             (fmt(c.last.time),level,summary,'correlated' if c.phase==3 else 'candidate',c.id))
                conn.execute('UPDATE incident_correlation_v2_state SET phase=?,phase2_event_id=?,phase3_event_id=? WHERE incident_id=?',(c.phase,c.second.id if c.second else None,c.third.id if c.third else None,c.id)); updated+=1
            else:
                conn.execute('INSERT INTO incidents(incident_id,scenario,category,agent_id,hostname,first_seen_utc,last_seen_utc,severity,status,summary) VALUES (?,?,?,?,?,?,?,?,?,?)',
                             (c.id,'NG-CORR-'+c.scenario,c.a.cat,c.a.agent,c.a.host,fmt(c.a.time),fmt(c.last.time),level,'correlated' if c.phase==3 else 'candidate',summary))
                conn.execute('INSERT INTO incident_correlation_v2_state VALUES (?,?,?,?,?,?,?)',(c.id,c.phase,c.a.key,VERSION,c.a.id,c.second.id if c.second else None,c.third.id if c.third else None)); new+=1
            for eid in dict.fromkeys(c.evidence):
                conn.execute('INSERT OR IGNORE INTO incident_events VALUES (?,?,?)',(c.id,eid,'trigger' if eid==c.a.id else 'followup'))
    return new,updated


def run(conn,since=None,lab_paths=(),write=False):
    groups,skipped=read_events(conn,since); chains=[]; conflicts=0
    for evs in groups.values():
        cs,n=group_correlate(evs,lab_paths); chains.extend(cs); conflicts+=n
    if write:
        print('New / upgraded:',*persist(conn,chains))
    print('Malformed/missing host or time:',skipped,'; contradictory legacy source identities:',conflicts)
    for sc in NAMES:
        print(f'{PUBLIC_SCENARIOS[sc]}: '+ ' '.join(f'phase{p}={sum(c.scenario==sc and c.phase==p for c in chains)}' for p in (1,2,3)))
    for c in chains:
        if c.phase==3: print('FULLY CORRELATED',c.id,PUBLIC_SCENARIOS[c.scenario],'evidence=',','.join(c.evidence))
    return chains


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--db',type=Path,required=True)
    p.add_argument('--since',required=True,help='ISO8601 UTC cutover; no replay before boundary')
    p.add_argument('--lab-path',action='append',default=[],help='Explicit monitored synthetic lab directory; optional')
    p.add_argument('--write',action='store_true',help='Persist in specified DB; only use staging copy for now')
    args=p.parse_args(); cutoff=ts(args.since)
    if not cutoff or not args.db.is_file(): p.error('Existing DB and timezone-aware --since required')
    uri=args.db.resolve().as_uri()+'?mode='+('rw' if args.write else 'ro')
    with closing(sqlite3.connect(uri,uri=True,timeout=30)) as conn:
        conn.execute('PRAGMA foreign_keys=ON')
        if not args.write: conn.execute('PRAGMA query_only=ON')
        print('NullGuard correlation',VERSION,'mode=', 'WRITE' if args.write else 'READ ONLY')
        raise SystemExit('Use native_preflight.py for actual telemetry; this module is a library.')
        print('Database quick_check:',conn.execute('PRAGMA quick_check').fetchone()[0])

if __name__=='__main__': main()
