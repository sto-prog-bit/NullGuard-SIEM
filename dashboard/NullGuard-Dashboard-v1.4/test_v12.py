import sqlite3, unittest, json
import test_data
import data as db
import health_metrics as hm
from audit_rules import native_identity

class V12Tests(unittest.TestCase):
    setUp=test_data.Queries.setUp
    tearDown=test_data.Queries.tearDown
    def test_scoped_options(self):
        with db.connect(self.path) as c:
            self.assertEqual(db.source_choices(c,'network'),[('LINUX','000')])
            self.assertEqual(db.source_choices(c,'fim'),[('FIM','000')])
            self.assertEqual(db.severity_choices(c,'fim'),[0,5])
            self.assertEqual(db.severity_choices(c,'all',category='LINUX',agent='000'),[0,12])
            self.assertEqual(db.severity_choices(c,'all',kind='Raw telemetry'),[0])
    def test_scenario_names(self):
        self.assertEqual(list(db.SCENARIO_ALIASES.values()),[f'NG-SCENARIO-{n:03d}' for n in range(1,8)])
        self.assertEqual(db.scenario_label('NG-CORR-008'),'NG-SCENARIO-007')
        self.assertNotEqual(db.incident_label('id1','NG-CORR-008'),db.incident_label('id2','NG-CORR-008'))
        self.assertEqual(db.incident_label('id1','NG-CORR-008'),db.incident_label('id1','NG-CORR-008'))
    def test_phase_summary(self):
        for s in db.SCENARIOS:
            self.assertEqual(db.reached_summary(s,1),db.PHASE_STEPS[s][0])
            self.assertEqual(db.reached_summary(s,2).split(' → '),list(db.PHASE_STEPS[s][:2]))
            self.assertEqual(db.reached_summary(s,3).split(' → '),list(db.PHASE_STEPS[s]))
        self.assertEqual(db.phase_status(2,'candidate'),'Suspicious sequence')
        self.assertEqual(db.phase_status(1,'closed'),'closed')
    def test_scheduled_status(self):
        u={'state':'inactive','result':'success','exit_status':'0','last_exit':'yesterday'}
        self.assertEqual(hm.correlation_state(u),'Waiting for timer (last run OK)')
        self.assertEqual(hm.correlation_state(dict(u,result='exit-code')),'Failed / check logs')
        self.assertEqual(hm.correlation_state(dict(u,last_exit='n/a')),'Unavailable / not yet run')
    def test_source_identity(self):
        raw={'data':{'win':{'system':{'computer':'test','channel':'Security','eventRecordID':'123','systemTime':'now'}}}}
        row={'agent_id':'001','category':'WINDOWS','raw_json':json.dumps(raw)}
        self.assertIsNotNone(native_identity(row))
        self.assertNotEqual(native_identity(row),native_identity(dict(row,agent_id='000')))
        self.assertIsNone(native_identity(dict(row,raw_json='{}')))
