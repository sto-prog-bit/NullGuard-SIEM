"""Read-only evidence adapter for NullGuard's actual collector v4 and Wazuh shapes.
No external account lookup or implicit user/TTY fallback. Unknown stays unknown.
"""
from collections import defaultdict, Counter
import re, ntpath, posixpath
from uuid import UUID


def obj(v): return v if isinstance(v, dict) else {}
def text(v): return str(v) if isinstance(v,(str,int)) and not isinstance(v,bool) else ''
def num(v):
    try:
        s=text(v); return int(s,16) if s.lower().startswith('0x') else int(s)
    except (ValueError,TypeError): return None

def basename(v): return ntpath.basename(text(v)).casefold()
def guid(v):
    try:
        u=UUID(text(v).strip('{}')); return str(u) if u.int else ''
    except (ValueError,AttributeError): return ''

def unique(rows, key):
    d=defaultdict(list)
    for r in rows:
        k=key(r)
        if k: d[k].append(r)
    return next(iter(d.values()))[-1] if len(d)==1 else None

def delta(a,b): return (b.time-a.time).total_seconds()
def identity(raw):
    try:
        boot=str(UUID(text(raw.get('boot_id')))); ns=num(raw.get('pid_namespace')); pid=num(raw.get('local_pid')); start=num(raw.get('process_start_ns'))
        if not all(x is not None and x>0 for x in (ns,pid,start)): return ''
        expected=f'{boot}:{ns}:{pid}:{start}'
        return expected if raw.get('process_identity')==expected else ''
    except ValueError: return ''

def parent(raw):
    if not identity(raw): return ''
    p=num(raw.get('local_ppid')); s=num(raw.get('parent_start_ns'))
    if p is None or s is None or min(p,s)<=0: return ''
    expected=f"{raw['boot_id']}:{raw['pid_namespace']}:{p}:{s}"
    return expected if raw.get('parent_process_identity')==expected else ''

def origin(raw):
    n=num(raw.get('original_uid')); s=text(raw.get('original_process_identity'))
    if n is None or n<=0 or not identity(raw): return ''
    if raw.get('original_uid_source') not in ('self_real_uid','nearest_nonroot_ancestor'): return ''
    parts=s.split(':')
    if len(parts)!=4 or ':'.join(parts[:2])!=':'.join(identity(raw).split(':')[:2]): return ''
    if any(num(v) is None or num(v)<=0 for v in parts[2:]): return ''
    return str(n)

def is_exec(e):
    return (e.cat=='LINUX' and e.code=='linux_process_execution' and e.raw.get('source')=='linux_ebpf'
            and e.raw.get('event_type')==e.code and e.raw.get('context_version')==3 and bool(identity(e.raw)))

def is_fork(e):
    r=e.raw
    return (e.cat=='LINUX' and e.code=='linux_process_fork' and r.get('source')=='linux_ebpf' and r.get('event_type')==e.code and r.get('context_version')==3 and r.get('observation')=='sched_process_fork' and bool(identity(r) and parent(r)) and identity(r)!=parent(r) and (num(r.get('parent_start_ns')) or 0)<= (num(r.get('process_start_ns')) or 0) and all((num(r.get(k)) or 0)>0 for k in ('kernel_pid','kernel_ppid')) and num(r.get('kernel_pid'))!=num(r.get('kernel_ppid')))

def sysmon(e):
    system=obj(obj(e.d.get('win')).get('system'))
    return e.cat=='WINDOWS' and e.code=='1' and bool(e.pg) and any(str(k).casefold()=='providername' and text(v).casefold()=='microsoft-windows-sysmon' for k,v in system.items())

def log_pid(e, service):
    # Accept only an explicit service PID in the syslog header, not free-form message digits.
    raw=text(e.raw.get('full_log'))
    match=re.match(r'^(?:\S+\s+){0,5}'+service+r'\[(\d+)\]:\s',raw)
    return num(match.group(1)) if match else None

def link_context(events):
    """Per-host/agent input. Context is derived anew; never trust prefilled raw context."""
    stats=Counter(); events=sorted(events,key=lambda e:(e.time,e.id))
    for e in events: e.ctx={}
    lex=[e for e in events if is_exec(e)]
    wex=[e for e in events if sysmon(e)]
    by_id={e.id:e for e in events}
    by_identity=defaultdict(list)
    for e in lex: by_identity[identity(e.raw)].append(e)
    forks=defaultdict(list)
    for e in events:
        if is_fork(e): forks[identity(e.raw)].append(e)
    stats['fork_edges_observed']=sum(map(len,forks.values()))
    def chain(raw, when, proof=None):
        result=[]; visited=set(); current=identity(raw); record=raw; obs_time=when
        for _ in range(16):
            if not current or current in visited: break
            visited.add(current)
            # Use process-instance-scoped observations at or before the child exec.
            # Allow a small receipt-time skew for the fork record (same BPF stream).
            ff=[x for x in forks.get(current,[]) if (x.time-obs_time).total_seconds()<=1]
            ee=[x for x in by_identity.get(current,[]) if x.time<=obs_time]
            direct=parent(record) if record is not None else (parent(ee[-1].raw) if ee else '')
            edge_set={(parent(x.raw),num(x.raw.get('kernel_pid')),num(x.raw.get('kernel_ppid'))) for x in ff}
            if len(edge_set)>1: break
            if ff:
                edge=ff[-1]; target=parent(edge.raw)
                known=record if record is not None else (ee[-1].raw if ee else None)
                if known is not None and (direct!=target or num(known.get('kernel_pid'))!=num(edge.raw.get('kernel_pid')) or num(known.get('kernel_ppid'))!=num(edge.raw.get('kernel_ppid'))): break
                if proof is not None: proof.append(edge.id)
                obs_time=min(obs_time,edge.time)
            else:
                target=direct
                if not target: break
                if record is None and proof is not None: proof.append(ee[-1].id)
            if not target or target in visited: break
            result.append(target); current=target; record=None
        return result
    roots=[]
    for e in events:
        if not e.is_root: continue
        stats['root_alerts']+=1
        pid=log_pid(e,'sudo')
        if pid is None:
            stats['root_missing_sudo_pid']+=1; continue
        shell=basename(text(e.d.get('command')).split(' ')[0])
        # The log header's PID can be local or kernel in WSL; require an observed sudo
        # exec and a matching stable parent/ancestor edge, not a guessed PID offset.
        sudos=[s for s in lex if basename(s.raw.get('process_name'))=='sudo' and pid in (num(s.raw.get('local_pid')),num(s.raw.get('kernel_pid'))) and -120<=delta(e,s)<=2]
        if len({identity(s.raw) for s in sudos})!=1:
            stats['root_sudo_identity_unresolved']+=1; continue
        s=sudos[-1]; si=identity(s.raw)
        candidates=[x for x in lex if -2<=delta(e,x)<=5 and basename(x.raw.get('process_name'))==shell and num(x.raw.get('euid'))==0 and origin(x.raw) and si in chain(x.raw,x.time)]
        x=unique(candidates,lambda x:identity(x.raw))
        if x is None:
            stats['root_lineage_unresolved']+=1; continue
        # Do not equate inferred origin with authenticated audit loginuid.
        # The sudo executable's real UID must agree with the shell's inferred origin.
        if str(num(s.raw.get('uid')))!=origin(x.raw):
            stats['root_uid_mismatch']+=1; continue
        ri=identity(x.raw)
        proof=[]; chain(x.raw,x.time,proof)
        e.ctx=dict(session_id=ri,login_uid=origin(x.raw),effective_uid='0',process_identity=ri,
                   context_basis='sudo_pid_observed_lineage_inferred_origin',evidence_ids=list(dict.fromkeys([s.id,x.id]+proof)))
        roots.append((e,x)); stats['root_linked']+=1
    def root_for(raw,when):
        ident=identity(raw); ancestry=chain(raw,when); o=origin(raw)
        if not ident or not o: return None
        matches=[(r,x) for r,x in roots if 0<=(when-r.time).total_seconds()<=600 and o==r.ctx['login_uid'] and identity(x.raw) in [ident]+ancestry]
        # If nested root shells exist, use only an unambiguous root association.
        return matches[0] if len(matches)==1 else None
    for e in events:
        if e.cat=='FIM':
            sc=obj(e.raw.get('syscheck')); a=obj(sc.get('audit')); p=obj(a.get('process'))
            if sc.get('mode')!='whodata': continue
            pid=num(p.get('id')); name=basename(p.get('name'))
            if pid is None or pid<=0 or not name: continue
            if e.agent=='000':
                stats['linux_fim_whodata']+=1
                uid=num(obj(a.get('user')).get('id')); eu=num(obj(a.get('effective_user')).get('id')); pp=num(p.get('ppid'))
                candidates=[x for x in lex if 0<=delta(x,e)<=300 and num(x.raw.get('kernel_pid'))==pid]
                x=unique(candidates,lambda x:identity(x.raw))
                if x is None or uid is None or eu is None or pp is None or uid!=num(x.raw.get('uid')) or eu!=num(x.raw.get('euid')) or pp!=num(x.raw.get('kernel_ppid')) or name!=basename(x.raw.get('process_name')): continue
                stats['linux_fim_process_linked']+=1
                e.ctx=dict(process_identity=identity(x.raw),effective_uid=str(eu),context_basis='kernel_pid_ppid_uid_image_time',evidence_ids=[x.id])
                found=root_for(x.raw,x.time)
                if found:
                    r,_=found; proof=[]; chain(x.raw,x.time,proof); e.ctx.update(session_id=r.ctx['session_id'],login_uid=r.ctx['login_uid']); e.ctx['evidence_ids'].extend(proof); stats['linux_fim_root_linked']+=1
            elif e.agent=='001':
                stats['windows_fim_whodata']+=1
                u=obj(a.get('user')); audit_sid=text(u.get('id')).upper(); uname=text(u.get('name')).casefold()
                candidates=[x for x in wex if 0<=delta(x,e)<=300 and num(x.w.get('processid'))==pid]
                x=unique(candidates,lambda x:x.pg)
                if x is None or name!=basename(x.w.get('image')) or not uname or not x.process_user or uname not in (x.process_user,x.process_user.split('\\')[-1]) or not re.fullmatch(r'S-1-(?:\d+-)+\d+',audit_sid): continue
                # Link SID through an eligible login with identical logon context.
                from nullguard_correlation_v2 import login_process
                logins=[l for l in events if l.is_login and l.target_sid==audit_sid and 0<=delta(l,x)<=600 and login_process(l,x)]
                if not logins: continue
                e.ctx=dict(process_guid=x.pg,audit_sid=audit_sid,context_basis='pid_image_user_sid_logon_time',evidence_ids=[x.id,logins[-1].id]); stats['windows_fim_process_linked']+=1
        elif e.cat=='LINUX' and e.rid==100291:
            stats['linux_deny_upload_alerts']+=1
            raw=obj(e.raw.get('source_event')); s=by_id.get(text(e.raw.get('source_event_id')))
            if not (e.raw.get('source')=='nullguard_linux_detection' and e.raw.get('transfer_confirmed') is False and s and s.code=='linux_upload_connection_candidate' and s.raw==raw and raw.get('source')=='linux_ebpf' and raw.get('event_type')==s.code and raw.get('context_version')==3 and raw.get('transfer_confirmed') is False and identity(raw) and 0<=delta(s,e)<=1): continue
            path=raw.get('upload_file_path')
            if not (isinstance(path,str) and 1<len(path)<=93 and re.fullmatch(r'/[A-Za-z0-9._/-]+',path) and all(v not in ('','.','..') for v in path[1:].split('/')) and raw.get('upload_file_path_source')=='execve_upload_argument' and raw.get('upload_file_path_verified') is False): continue
            stats['linux_upload_path_linked']+=1
            e.ctx=dict(upload_path=path,process_identity=identity(raw),effective_uid=text(raw.get('euid')),context_basis='source_candidate_exact_match',evidence_ids=[s.id])
            found=root_for(raw,s.time)
            if found:
                r,_=found; proof=[]; chain(raw,s.time,proof); e.ctx.update(session_id=r.ctx['session_id'],login_uid=r.ctx['login_uid']); e.ctx['evidence_ids'].extend(proof); stats['linux_upload_root_linked']+=1
        elif e.cat=='LINUX' and e.rid==5715:
            stats['ssh_success']+=1
            pid=log_pid(e,r'(?:sshd|sshd-session)')
            if pid is None:
                stats['ssh_missing_pid']+=1; continue
            candidates=[x for x in lex if basename(x.raw.get('process_name')) in ('sshd','sshd-session') and pid in (num(x.raw.get('kernel_pid')),num(x.raw.get('local_pid'))) and 0<=delta(x,e)<=120]
            ssh=unique(candidates,lambda x:identity(x.raw))
            if ssh is None: continue
            matches=[r for r,x in roots if r.user==e.user and 0<delta(e,r)<=600 and identity(ssh.raw) in chain(x.raw,x.time)]
            if len(matches)!=1: continue
            r=matches[0]; e.ctx=dict(session_id=r.ctx['session_id'],login_uid=r.ctx['login_uid'],context_basis='ssh_pid_observed_lineage',evidence_ids=[ssh.id]); stats['ssh_root_linked']+=1
    return stats
