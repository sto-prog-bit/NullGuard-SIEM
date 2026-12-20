#!/usr/bin/env python3
"""Durable PAM metadata sink; runs as the normal NullGuard user."""
import argparse, json, os, re, select, sqlite3, sys, time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from pam_telemetry import parse, ingest

READY='NG-PAM-CONTEXT READY'; HEART='NG-PAM-HEARTBEAT'
def now(): return datetime.now(timezone.utc).isoformat()
def health(path, **data):
    p=path.with_suffix('.tmp'); p.write_text(json.dumps(dict(updated_utc=now(),**data))+'\n'); os.replace(p,path)
def save_and_ingest(conn, out, record):
    out.write(json.dumps(record,separators=(',',':'))+'\n'); out.flush(); os.fsync(out.fileno())
    with conn: return ingest(conn,[record])
def replay(conn, spool):
    added=0
    for p in sorted(spool.glob('capture-*.jsonl')):
        with p.open() as f:
            for line in f:
                if not line.endswith('\n'): raise ValueError(f'Incomplete spool record: {p}')
                with conn: added+=ingest(conn,[json.loads(line)])
    return added

def run(db,spool,fd=0):
    if os.geteuid()==0: raise RuntimeError('PAM sink must not run as root')
    spool.mkdir(mode=0o700,parents=True,exist_ok=True)
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(); ns=Path('/proc/self/ns/pid').stat().st_ino
    cap=str(uuid4()); hp=spool/'health.json'; state=dict(capture_id=cap,boot_id=boot,pid_namespace=ns,observed=0,inserted=0,heartbeat_utc=None)
    health(hp,state='starting',**state)
    try:
        with closing(sqlite3.connect(db.resolve().as_uri()+'?mode=rw',uri=True,timeout=10)) as conn:
            conn.execute('PRAGMA busy_timeout=10000')
            count=replay(conn,spool); print('PAM SPOOL REPLAY:',count,flush=True)
            with (spool/f'capture-{cap}.jsonl').open('x') as out:
                deadline=time.monotonic()+35; buf=b''; ready=False
                while True:
                    remaining=deadline-time.monotonic()
                    if remaining<=0 or not select.select([fd],[],[],max(0,remaining))[0]: raise RuntimeError('PAM heartbeat timeout')
                    chunk=os.read(fd,65536)
                    if not chunk: raise RuntimeError('PAM probe stream closed')
                    buf+=chunk
                    if len(buf)>262144: raise RuntimeError('Oversized PAM stream buffer')
                    while b'\n' in buf:
                        raw,buf=buf.split(b'\n',1); line=raw.decode('utf-8',errors='strict').strip()
                        if not line: continue
                        if line==READY or line==HEART:
                            if line==READY: ready=True
                            if ready:
                                deadline=time.monotonic()+35; state['heartbeat_utc']=now(); health(hp,state='ready',**state)
                            if line==READY: print('PAM PROBE READY:',cap,flush=True)
                        elif line.startswith('PAM_AUTH|'):
                            if not ready: raise RuntimeError('PAM observation before ready')
                            record=parse(line,boot,ns,cap)
                            state['inserted']+=save_and_ingest(conn,out,record); state['observed']+=1
                            health(hp,state='ready',**state)
                            print('PAM',record['id'],record['tty'],'result='+str(record['pam_result']),flush=True)
                        elif re.search(r'\b(lost|dropped|discarded|error|failed|fatal)\b',line,re.I):
                            raise RuntimeError('Probe diagnostic: '+line[:500])
                        else: print('PAM PROBE DIAGNOSTIC:',line[:500],flush=True)
    except BaseException as e:
        health(hp,state='failed',reason=str(e),**state); raise

def main():
    p=argparse.ArgumentParser(); p.add_argument('--db',type=Path,required=True); p.add_argument('--spool',type=Path,required=True); a=p.parse_args(); os.umask(0o077); run(a.db,a.spool)
if __name__=='__main__': main()
