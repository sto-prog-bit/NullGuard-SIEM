#!/usr/bin/env python3
"""PAM return telemetry; no passwords, PAM handles, or input buffers."""
import argparse, hashlib, json, os, pwd, re, socket, sqlite3, sys
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

KIND='linux_pam_authentication'
SOURCE='linux_ebpf_pam'

def canonical_tty(s):
    m=re.fullmatch(r'(?:/dev/)?pts/?([0-9]+)',s)
    if m: return 'pts/'+str(int(m[1]))
    return s if re.fullmatch(r'tty[0-9]+',s) else ''

def stable_id(r):
    key=[r[k] for k in ('boot_id','pid_namespace','local_pid','process_start_ns','return_ns')]
    return 'NG-PAM-'+hashlib.sha256(json.dumps(key,separators=(',',':')).encode()).hexdigest()

def parse(line, boot, namespace, capture, lookup=pwd.getpwuid, now=None):
    parts=line.strip().split('|')
    if len(parts)!=10 or parts[0]!='PAM_AUTH': raise ValueError('invalid record')
    k,l,u,e,n,s,t=map(int,parts[1:8]); tty=canonical_tty(parts[8]); rc=int(parts[9])
    if min(k,l,n,s,t,u)<=0 or e!=0 or n!=namespace or not tty or not 0<=rc<=255:
        raise ValueError('invalid process or authentication context')
    boot=str(UUID(boot)); capture=str(UUID(capture)); name=lookup(u).pw_name
    if not name or name=='root': raise ValueError('missing nonroot account')
    stamp=now or datetime.now(timezone.utc)
    if stamp.tzinfo is None: raise ValueError('missing timezone')
    r=dict(source=SOURCE,event_type=KIND,observation='pam_authenticate_return',boot_id=boot,pid_namespace=n,
           kernel_pid=k,local_pid=l,uid=u,euid=e,process_start_ns=s,return_ns=t,tty=tty,
           capture_id=capture,pam_result=rc,process_identity=f'{boot}:{n}:{l}:{s}',
           timestamp_utc=stamp.astimezone(timezone.utc).isoformat(timespec='milliseconds'),
           data=dict(srcuser=name,uid=str(u),tty=tty))
    r['id']=stable_id(r)
    return r

def valid(r):
    try:
        if r['source']!=SOURCE or r['event_type']!=KIND or r['observation']!='pam_authenticate_return': return False
        nums=('kernel_pid','local_pid','uid','euid','pid_namespace','process_start_ns','return_ns','pam_result')
        if any(type(r[k]) is not int for k in nums): return False
        if min(r[k] for k in nums if k not in ('pam_result','euid'))<=0 or r['euid']!=0 or not 0<=r['pam_result']<=255: return False
        if str(UUID(r['boot_id']))!=r['boot_id'] or str(UUID(r['capture_id']))!=r['capture_id']: return False
        if r['process_identity']!=f"{r['boot_id']}:{r['pid_namespace']}:{r['local_pid']}:{r['process_start_ns']}": return False
        return (r['id']==stable_id(r) and bool(r['tty']) and canonical_tty(r['tty'])==r['tty']
            and r['data']['tty']==r['tty'] and r['data']['uid']==str(r['uid'])
            and isinstance(r['data']['srcuser'],str) and r['data']['srcuser'] not in ('','root')
            and datetime.fromisoformat(r['timestamp_utc']).tzinfo is not None)
    except (ValueError,TypeError,KeyError,AttributeError): return False

def capture_rows(source, out, boot, ns, capture):
    for line in source:
        try:
            if line.lstrip().startswith('{'):
                rec=json.loads(line)
                if rec.get('type')!='printf': continue
                line=rec['data']
            if line.strip()=='NG-PAM-CONTEXT READY':
                print('PROBE ATTACHED: READY',flush=True); continue
            if not line.startswith('PAM_AUTH|'): continue
            r=parse(line,boot,ns,capture)
            out.write(json.dumps(r,separators=(',',':'))+'\n'); out.flush()
            print('PAM',r['data']['srcuser'],r['tty'],'pid='+str(r['local_pid']),'result='+str(r['pam_result']),flush=True)
        except (ValueError,KeyError,TypeError,AttributeError) as e:
            print('PAM RECORD REJECTED:',e,file=sys.stderr,flush=True)

def ingest(c, rows, host=None):
    host=host or socket.gethostname()
    count=0
    for r in rows:
        if not valid(r): raise ValueError('invalid PAM observation')
        # Same immutable identity on replay: reject contradictory evidence.
        previous=c.execute('SELECT raw_json FROM events WHERE event_id=?',(r['id'],)).fetchone()
        if previous:
            old=json.loads(previous[0]); keys=('boot_id','pid_namespace','local_pid','process_start_ns','return_ns','kernel_pid','uid','euid','tty','pam_result','data')
            if any(old.get(k)!=r.get(k) for k in keys): raise ValueError('conflicting PAM identity')
            continue
        c.execute('''INSERT INTO events(event_id,timestamp_utc,category,agent_id,hostname,location,event_code,rule_id,severity,description,username,actor_username,actor_uid,process_name,action,mitre_ids,raw_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
            (r['id'],r['timestamp_utc'],'LINUX','000',host,SOURCE,KIND,None,None,'Linux PAM authentication return',r['data']['srcuser'],r['data']['srcuser'],str(r['uid']),'sudo','pam_authenticate_return','[]',json.dumps(r)))
        count+=1
    return count

def main():
    p=argparse.ArgumentParser(); p.add_argument('--capture',type=Path,required=True); a=p.parse_args()
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(); ns=Path('/proc/self/ns/pid').stat().st_ino
    with a.capture.open('x',encoding='utf-8') as out:
        print('CAPTURE READY:',a.capture,flush=True)
        try: capture_rows(sys.stdin,out,boot,ns,str(uuid4()))
        except KeyboardInterrupt: pass
if __name__=='__main__': main()
