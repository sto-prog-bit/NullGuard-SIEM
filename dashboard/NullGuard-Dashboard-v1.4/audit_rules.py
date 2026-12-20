"""Read-only evidence use and source overlap audit. Counts, not deletion decisions."""
from collections import defaultdict, Counter
from datetime import datetime
from pathlib import Path
import json, os
import data as db


def mapping(x):return x if isinstance(x,dict) else {}

def native_identity(row):
    try:r=json.loads(row['raw_json'])
    except (ValueError,TypeError):return None
    if not isinstance(r,dict):return None
    agent=row['agent_id'];cat=row['category']
    if not agent:return None
    if cat=='WINDOWS':
        sys=mapping(mapping(mapping(r.get('data')).get('win')).get('system'))
        sys={str(k).lower():str(v) if v is not None else '' for k,v in sys.items()}
        key=tuple(sys.get(k,'') for k in ('computer','channel','eventrecordid','systemtime'))
        if all(key):return agent,cat,'windows-record',*key
        source=mapping(r.get('nullguard')).get('source_network_event_id')
        if isinstance(source,str) and source:return agent,cat,'network-source',source
    if cat=='LINUX':
        source=r.get('source_event_id')
        if isinstance(source,str) and source:return agent,cat,'linux-source',source
    # No time/description-based guesses; unlinked records are not duplicates.
    return None


def audit(c):
    print('=== READ-ONLY CORRELATION EVIDENCE AUDIT ===')
    print('Scenario | Phase | Role | Rule | Distinct evidence records')
    for r in c.execute('''SELECT i.scenario,s.phase,ie.role,e.rule_id,COUNT(DISTINCT e.event_id) n
        FROM incidents i JOIN incident_correlation_v2_state s USING(incident_id)
        JOIN incident_events ie USING(incident_id) LEFT JOIN events e ON e.event_id=ie.event_id
        GROUP BY i.scenario,s.phase,ie.role,e.rule_id ORDER BY i.scenario,s.phase,ie.role,e.rule_id'''):
        print(' | '.join(str(v) for v in r))
    print('\n=== PHASE ANCHOR RULES ===')
    for n in (1,2,3):
        for r in c.execute(f'''SELECT i.scenario,e.rule_id,e.event_code,COUNT(*) n FROM incidents i JOIN incident_correlation_v2_state s USING(incident_id) LEFT JOIN events e ON e.event_id=s.phase{n}_event_id WHERE s.phase>=? GROUP BY i.scenario,e.rule_id,e.event_code ORDER BY i.scenario,e.rule_id''',(n,)):
            print('Phase',n,'|',' | '.join(str(v) for v in r))
    groups=defaultdict(set);unlinked=0
    for r in c.execute('SELECT agent_id,category,rule_id,raw_json FROM events WHERE rule_id IS NOT NULL'):
        key=native_identity(r)
        if key is None:unlinked+=1;continue
        groups[key].add(r['rule_id'])
    pairs=Counter()
    for rules in groups.values():
        for a in rules:
            for b in rules:
                if a<100000 and 100000<=b<=100999:pairs[a,b]+=1
    print('\n=== SAME-SOURCE BUILT-IN / CUSTOM RULE OVERLAPS ===')
    for (a,b),n in sorted(pairs.items()):print(f'{a} / {b}: {n} shared source identities')
    if not pairs:print('None established by available explicit source identities.')
    print('Unlinked rule-bearing records:',unlinked)
    print('Shared source identity is not proof of redundant semantics. No records modified.')

if __name__=='__main__':
    with db.connect(Path(os.environ.get('NULLGUARD_DB',str(Path.home()/'nullguard/database/nullguard.db')))) as c:audit(c)
