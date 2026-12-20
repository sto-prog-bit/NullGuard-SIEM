import unittest
from evaluation_report import load_report

class EvaluationTests(unittest.TestCase):
    def test_counts(self):
        r=load_report()
        self.assertEqual(r["host"]["samples"],31)
        self.assertEqual(r["services"]["samples"],217)
        self.assertEqual(r["latency"]["passed"],10)
        self.assertEqual(r["replay"]["cycles"],189)
    def test_replay(self):
        r=load_report()["replay"]
        self.assertEqual(len(r["rows"]),r["cycles"])
        self.assertEqual(sum(x["events"] for x in r["rows"]),r["total_reprocessed"])
        self.assertAlmostEqual(r["total_reprocessed"]/sum(x["cycle_seconds"] for x in r["rows"]),r["weighted_eps"])
    def test_latency(self):
        r=load_report()["latency"]
        self.assertAlmostEqual(sum(x["database_observation_ms"] for x in r["rows"])/len(r["rows"]),r["database"]["mean"])
    def test_service_total(self):
        r=load_report()["services"]
        self.assertAlmostEqual(sum(x["mean_mib"] for x in r["rows"]),r["mean_subtotal_mib"])

    def test_accuracy(self):
        a=load_report()["accuracy"]
        self.assertEqual(sum(a[k] for k in ("TP","TN","FP","FN")),a["cases"])
        for k in ("TP","TN","FP","FN"):
            self.assertEqual(sum(x[k] for x in a["by_scenario"]),a[k])
        self.assertEqual(sum(a["negative_phases"].values()),a["TN"]+a["FP"])
        self.assertAlmostEqual(a["recall"],a["TP"]/(a["TP"]+a["FN"]))
    def test_correlation_latency(self):
        c=load_report()["correlation_latency"]
        self.assertEqual(c["passed"],7)
        self.assertAlmostEqual(sum(x["commit_observation_ms"] for x in c["rows"])/7,c["total_ms"]["mean"])
    def test_dashboard_latency(self):
        d=load_report()["dashboard_latency"]
        v=[x for x in d["rows"] if x["result"]=="PASS"]
        self.assertEqual((len(v),len(d["rows"])),(8,10))
        self.assertEqual(d["clock_discrepancies"],[5])
        for k in ("end_to_end_ms","database_to_dashboard_ms"):
            self.assertAlmostEqual(sum(x[k] for x in v)/len(v),d[k]["mean"])
    def test_provenance(self):
        import hashlib
        from pathlib import Path
        for name,digest in load_report()["sources"].items():
            self.assertEqual(hashlib.sha256((Path(__file__).parent/"evidence"/name).read_bytes()).hexdigest(),digest)
