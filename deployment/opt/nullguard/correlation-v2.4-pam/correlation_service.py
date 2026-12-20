#!/usr/bin/env python3
"""Periodic rule-based correlation using native evidence. No telemetry changes."""
import argparse
import sqlite3
import time
from collections import Counter
from contextlib import closing
from pathlib import Path
from nullguard_correlation_v2 import read_events, group_correlate, persist, ts, NAMES, PUBLIC_SCENARIOS
from native_context import link_context


def evaluate(db, since, lab_paths, write=False, max_events=50000, pam_cutover=None):
    start=time.monotonic()
    uri=Path(db).resolve().as_uri()
    with closing(sqlite3.connect(uri+'?mode=ro', uri=True, timeout=30)) as conn:
        conn.execute('PRAGMA query_only=ON')
        conn.execute('BEGIN')
        groups, skipped=read_events(conn,since)
        n=sum(map(len,groups.values()))
        if n>max_events:
            raise RuntimeError(f'Course evaluation limit exceeded: {n} > {max_events}; no incidents written')
        chains=[]; conflicts=0; coverage=Counter()
        for events in groups.values():
            coverage.update(link_context(events))
            cs, c=group_correlate(events,lab_paths,pam_cutover)
            chains.extend(cs); conflicts+=c
    new=updated=0
    if write:
        with closing(sqlite3.connect(uri+'?mode=rw',uri=True,timeout=30)) as conn:
            conn.execute('PRAGMA foreign_keys=ON')
            conn.execute('PRAGMA busy_timeout=30000')
            new,updated=persist(conn,chains)
    print(f'CORRELATION CYCLE: PASS | mode={"WRITE" if write else "READ ONLY"} | events={n} | malformed={skipped} | conflicts={conflicts} | new={new} | upgraded={updated} | seconds={time.monotonic()-start:.3f}',flush=True)
    print('NATIVE COVERAGE:',dict(coverage),flush=True)
    for sc in NAMES:
        print(PUBLIC_SCENARIOS[sc], ' '.join(f'phase{i}={sum(c.scenario==sc and c.phase==i for c in chains)}' for i in (1,2,3)),flush=True)
    return chains,new,updated


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--db',type=Path,required=True); p.add_argument('--since',required=True)
    p.add_argument('--lab-path',action='append',default=[]); p.add_argument('--write',action='store_true')
    p.add_argument('--pam-cutover',help='Explicit PAM-only sudo correlation cutover (UTC)')
    p.add_argument('--max-events',type=int,default=50000)
    a=p.parse_args(); cutoff=ts(a.since)
    if not cutoff or not a.db.is_file() or a.max_events<1: p.error('Existing DB, aware cutoff and positive limit required')
    pam_cutover=ts(a.pam_cutover) if a.pam_cutover else None
    if a.pam_cutover and (not pam_cutover or pam_cutover<cutoff): p.error('Invalid PAM cutover')
    evaluate(a.db,cutoff,a.lab_path,a.write,a.max_events,pam_cutover)

if __name__=='__main__': main()
