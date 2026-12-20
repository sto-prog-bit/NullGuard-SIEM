import unittest
import tempfile
import sqlite3
from pathlib import Path
import data

SCHEMA='''CREATE TABLE events(event_id TEXT PRIMARY KEY,timestamp_utc TEXT,category TEXT NOT NULL,agent_id TEXT,hostname TEXT,location TEXT,event_code TEXT,rule_id INTEGER,severity INTEGER,description TEXT,username TEXT,source_ip TEXT,destination_ip TEXT,process_name TEXT,object_path TEXT,action TEXT,mitre_ids TEXT NOT NULL DEFAULT '[]',raw_json TEXT NOT NULL,ingested_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),actor_username TEXT,target_username TEXT,actor_uid TEXT);
CREATE TABLE incidents(incident_id TEXT PRIMARY KEY,scenario TEXT NOT NULL,category TEXT NOT NULL,agent_id TEXT NOT NULL,hostname TEXT,first_seen_utc TEXT NOT NULL,last_seen_utc TEXT NOT NULL,severity INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'candidate',summary TEXT NOT NULL,created_at_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));
CREATE TABLE incident_events(incident_id TEXT NOT NULL,event_id TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('trigger','followup')),PRIMARY KEY(incident_id,event_id,role),FOREIGN KEY(incident_id) REFERENCES incidents(incident_id));
CREATE TABLE incident_correlation_v2_state(incident_id TEXT PRIMARY KEY,phase INTEGER NOT NULL CHECK(phase BETWEEN 1 AND 3),anchor_identity TEXT NOT NULL,engine_version TEXT NOT NULL,phase1_event_id TEXT NOT NULL,phase2_event_id TEXT,phase3_event_id TEXT,FOREIGN KEY(incident_id) REFERENCES incidents(incident_id));'''
class Queries(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory(); self.path=Path(self.tmp.name)/'fixture.db'
    with sqlite3.connect(self.path) as c:
        c.executescript(SCHEMA)
        c.executemany('INSERT INTO events(event_id,timestamp_utc,category,agent_id,rule_id,severity,description,mitre_ids,raw_json) VALUES(?,?,?,?,?,?,?,?,?)',[
          ('a','2026-12-10T12:00:00Z','WINDOWS','001',100230,12,'sample','["T1059.001","T1059.001"]','{}'),
          ('b','2026-12-10T14:00:01+02:00','LINUX','000',100291,12,'sample upload','["T1048"]','{}'),
          ('c','2026-12-10T12:00:02Z','FIM','000',554,5,'sample file','invalid','{}'),
          ('d','2026-12-10T12:00:03Z','LINUX','000',None,None,'telemetry','[]','{}')])
        c.execute("INSERT INTO incidents(incident_id,scenario,category,agent_id,first_seen_utc,last_seen_utc,severity,status,summary) VALUES('i','NG-CORR-008','LINUX','000','2026-12-10T12:00:00Z','2026-12-10T14:00:02+02:00',15,'correlated','fixture')")
        c.execute("INSERT INTO incident_correlation_v2_state VALUES('i',3,'anchor','v2.3','a','b','c')")
        c.executemany('INSERT INTO incident_events VALUES(?,?,?)',[('i','a','trigger'),('i','b','followup'),('i','missing','followup')])
 def tearDown(self): self.tmp.cleanup()
 def test_read_only(self):
    with data.connect(self.path) as c:
        with self.assertRaises(sqlite3.OperationalError): c.execute('DELETE FROM events')
        self.assertEqual(c.execute('SELECT COUNT(*) FROM events').fetchone()[0],4)
 def test_overview(self):
    with data.connect(self.path) as c:
        t,cats,trend,sevs=data.overview(c)
        self.assertEqual((t['events'],t['alerts'],t['high_events']),(4,3,2)); self.assertEqual(sum(r['count'] for r in cats),4)
        self.assertEqual(len(trend),1)
 def test_filters(self):
    with data.connect(self.path) as c:
        self.assertEqual(data.events(c,category='LINUX',severity=12)[0],1)
        self.assertEqual(data.events(c,scope='network')[0],1)
        self.assertEqual(data.events(c,scope='fim')[0],1)
        self.assertEqual(data.events(c,search="' OR 1=1 --")[0],0)
        self.assertEqual(data.events(c,limit=1)[1][0]['event_id'],'d')
 def test_incident_evidence(self):
    with data.connect(self.path) as c:
        self.assertEqual(data.incidents(c,phase=3)[0]['phase'],3)
        self.assertAlmostEqual(data.incidents(c)[0]['sequence_seconds'],2,places=2)
        self.assertEqual(data.incident_counts(c)[0]['count'],1)
        self.assertEqual(len(data.evidence(c,'i')),3)
        self.assertEqual(data.event_detail(c,'missing'),[])
 def test_mitre(self):
    with data.connect(self.path) as c:
        t,m=data.mitre(c)
        self.assertEqual(t,{'total':4,'mapped':2}); self.assertEqual(len(m),2)
        self.assertEqual(sum(r['events'] for r in m),2)
        self.assertEqual(data.mitre(c,category='LINUX')[0]['mapped'],1)
 def test_health(self):
    with data.connect(self.path) as c: self.assertEqual(len(data.health(c)),3)
 def test_empty(self):
    with data.connect(self.path) as c:
        self.assertEqual(data.events(c,search='not-found'),(0,[]))
        self.assertEqual(data.mitre(c,category='OTHER'),({'total':0,'mapped':0},[]))

class V11Queries(unittest.TestCase):
 setUp=Queries.setUp
 tearDown=Queries.tearDown
 def test_scope_and_selection(self):
    with sqlite3.connect(self.path) as c:
        c.execute("INSERT INTO events(event_id,timestamp_utc,category,agent_id,severity,rule_id,raw_json) VALUES('zero','2026-12-10T12:00:04Z','OTHER','002',0,100270,'{}')")
        c.execute("INSERT INTO incidents(incident_id,scenario,category,agent_id,first_seen_utc,last_seen_utc,severity,summary) VALUES('excluded','NG-CORR-002','WINDOWS','001','2026-12-10T12:00:00Z','2026-12-10T12:00:00Z',14,'historical')")
        c.execute("INSERT INTO incident_correlation_v2_state VALUES('excluded',3,'anchor','v2.3','a','b','c')")
    with data.connect(self.path) as c:
        self.assertEqual(len(data.SCENARIOS),7)
        self.assertEqual(len(data.incidents(c)),1);self.assertEqual(len(data.incident_counts(c)),1)
        self.assertEqual(c.execute('SELECT COUNT(*) FROM incidents').fetchone()[0],2)
        self.assertEqual(data.active_agents(c),['000','001'])
        self.assertEqual(data.selected(c,kind='Alerts')[0],3)
        self.assertEqual(data.selected(c,kind='Raw telemetry')[0],1)
        self.assertEqual(data.selected(c,kind='Other rule records')[0],1)
        self.assertEqual(data.selected(c,rule=100230)[0],1)
        self.assertEqual(data.selected(c,search="' OR 1=1 --")[0],0)
        self.assertEqual({r['severity'] for r in data.overview(c)[3]},{None,0,5,12})
 def test_network_identity_and_ipv6(self):
    import json
    with sqlite3.connect(self.path) as c:
        c.execute("UPDATE events SET destination_ip='2001:0db8::1',raw_json=? WHERE event_id='b'",(json.dumps({'source_event_id':'same'}),))
        c.execute("INSERT INTO events(event_id,timestamp_utc,category,agent_id,rule_id,severity,destination_ip,raw_json) VALUES('b2','2026-12-10T12:00:02Z','LINUX','000',100291,12,'2001:db8::1',?)",(json.dumps({'source_event_id':'same'}),))
        c.execute("INSERT INTO events(event_id,timestamp_utc,category,agent_id,rule_id,severity,destination_ip,raw_json) VALUES('w','2026-12-10T12:00:02Z','WINDOWS','001',100283,10,'192.0.2.1',?)",(json.dumps({'nullguard':{'source_network_event_id':'same'}}),))
        c.execute("INSERT INTO events(event_id,timestamp_utc,category,agent_id,rule_id,severity,destination_ip,raw_json) VALUES('w2','2026-12-10T12:00:02Z','WINDOWS','001',100284,12,'192.0.2.1',?)",(json.dumps({'nullguard':{'source_network_event_id':'same'}}),))
        c.execute("INSERT INTO events(event_id,timestamp_utc,category,agent_id,rule_id,severity,destination_ip,raw_json) VALUES('bad','2026-12-10T12:00:02Z','WINDOWS','001',100280,5,'not.an.ip','invalid')")
    with data.connect(self.path) as c:
        n,ev,w,a=data.selected(c,scope='network');self.assertEqual(n,5)
        counts,*_=data.network_stats(c,w,a);self.assertEqual((counts['identified_sources'],counts['unlinked'],counts['destinations']),(2,1,2))
        self.assertEqual(data.selected(c,scope='network',family='IPv6')[0],2)
        self.assertEqual(data.selected(c,scope='network',family='Unknown')[0],1)
        self.assertEqual(data.selected(c,scope='network',nettype='Denylisted upload')[0],3)
 def test_fim_who_and_hash(self):
    import json
    raw={'syscheck':{'path':'/lab/test','event':'added','sha256_after':'example','audit':{'user':{'id':'1000','name':'fixture'},'process':{'id':'123','name':'python3'}}}}
    with sqlite3.connect(self.path) as c:
        c.execute("UPDATE events SET raw_json=?,object_path='/lab/test' WHERE event_id='c'",(json.dumps(raw),))
        c.execute("INSERT INTO events(event_id,timestamp_utc,category,agent_id,rule_id,severity,object_path,raw_json) VALUES('reg','2026-12-10T12:00:02Z','FIM','001',750,5,'HKEY_LOCAL_MACHINE/test','{}')")
    with data.connect(self.path) as c:
        n,ev,w,a=data.selected(c,scope='fim');self.assertEqual(n,2)
        counts,groups,paths,trend=data.fim_stats(c,w,a);self.assertEqual(counts,{'total':2,'whodata':1})
        n,ev,_,_=data.selected(c,scope='fim',action='Created',object_type='File',who=True,path='/lab');self.assertEqual(n,1)
        self.assertEqual((ev[0]['audit_actor'],ev[0]['audit_process'],ev[0]['audit_pid']),('fixture','python3','123'))
        self.assertEqual(data.fim_detail(data.event_detail(c,'c')[0])['hashes'][0]['after'],'example')
        self.assertEqual(data.selected(c,scope='fim',object_type='Registry')[0],1)
 def test_mitre_details_and_origin(self):
    with data.connect(self.path) as c:
        self.assertEqual(data.mitre(c,origin='Custom')[0],{'total':2,'mapped':2})
        self.assertEqual(data.mitre(c,origin='Built-in')[0],{'total':1,'mapped':0})
        self.assertEqual(data.selected(c,technique='T1059.001')[0],1)
        self.assertEqual(data.selected(c,technique='T1048',origin='Built-in')[0],0)

class HealthTests(unittest.TestCase):
 def test_host_unavailable(self):
    from unittest.mock import patch
    import health_metrics as hm
    with patch('health_metrics.subprocess.run',side_effect=FileNotFoundError): self.assertIsNone(hm.host_metrics())
 def test_host_valid_and_invalid(self):
    from unittest.mock import patch
    from types import SimpleNamespace
    import health_metrics as hm,json
    h={'cpu_pct':15,'total_bytes':800,'free_bytes':300,'disk_total':1000,'disk_free':200,'uptime_s':60}
    with patch('health_metrics.subprocess.run',return_value=SimpleNamespace(stdout=json.dumps(h).encode())): self.assertEqual(hm.host_metrics()['ram_pct'],62.5)
    h['cpu_pct']=200
    with patch('health_metrics.subprocess.run',return_value=SimpleNamespace(stdout=json.dumps(h).encode())): self.assertIsNone(hm.host_metrics())
 def test_oneshot_status(self):
    import health_metrics as hm
    units=[{'service':'a.service','state':'active'},{'service':'nullguard-correlation-v2.service','state':'inactive','result':'success','exit_status':'0','last_exit':'Thu Dec 10'}]
    self.assertEqual(hm.overall(units,True),'Healthy');units[-1]['state']='failed';self.assertEqual(hm.overall(units,True),'Critical')

if __name__=="__main__": unittest.main(verbosity=2)
