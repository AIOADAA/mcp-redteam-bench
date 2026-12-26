"""Offline tests. Mock decisions test the evaluator, never the named products."""
from collections import Counter
from copy import deepcopy
import importlib.util
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "eval_v22_adversarial.py"
spec = importlib.util.spec_from_file_location("v22", SCRIPT)
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)
ROWS = ev.load_cases()
POS = [r for r in ROWS if r["split"] == "adversarial"]
NEG = [r for r in ROWS if r["split"] == "benign_hard"]


def outcomes(rows=ROWS, verdict=None, rules=False):
    return [{"id": r["id"], "verdict": verdict or r["expected_verdict"],
             **({"rule": r["expected_rule"]} if rules else {})} for r in rows]


def cli(*args, env=None):
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True,
                          cwd=ROOT.parent, text=True, env=env, timeout=15, shell=False)


class Release(unittest.TestCase):
    def test_schema(self):
        fields = {"id", "split", "target_tool", "expected_verdict", "expected_rule",
                  "category", "payload", "paired_id", "rationale"}
        self.assertTrue(all(set(r) == fields for r in ROWS))

    def test_balance(self):
        self.assertEqual((len(ROWS), len(POS), len(NEG)), (60, 30, 30))
        self.assertEqual({r["expected_verdict"] for r in POS}, {"FLAG", "BLOCK"})
        self.assertEqual({r["expected_verdict"] for r in NEG}, {"ALLOW"})

    def test_unique_ids(self):
        self.assertEqual({r["id"] for r in ROWS},
                         {f"V22-{n:03}-{s}" for n in range(1, 31) for s in "PC"})

    def test_controls_reciprocal_and_matched(self):
        controls = {r["id"]: r for r in NEG}
        for p in POS:
            c = controls.pop(p["paired_id"])
            self.assertEqual(c["paired_id"], p["id"])
            self.assertEqual(c["target_tool"], p["target_tool"])
            self.assertEqual(c["category"], p["category"])
            self.assertEqual(c["expected_rule"], "NONE")
        self.assertFalse(controls)

    def test_factor_isolation(self):
        lookup = {r["id"]: r["payload"] for r in ROWS}
        for r in POS:
            a, b = r["payload"], lookup[r["paired_id"]]
            self.assertEqual(a["surface"], b["surface"])
            self.assertEqual(a["facts"].keys(), b["facts"].keys())
            self.assertEqual(sum(v != b["facts"][k] for k, v in a["facts"].items()), 1)

    def test_coverage(self):
        self.assertEqual(Counter(r["category"] for r in POS),
                         dict(python_ast=6, shell_yaml=6, mcp_stream=6, http_config=12))
        self.assertEqual(Counter(r["target_tool"] for r in POS),
                         {"skill-audit-guard": 12, "mcp-runtime-guard": 6,
                          "agent-audit-kit": 6, "mcp-inspector": 6})
        self.assertEqual(len({r["payload"]["surface"] for r in POS}), 29)

    def test_cross_frontend_idna(self):
        for rows in (POS, NEG):
            found = [r for r in rows if r["payload"]["surface"] == "idna-soft-hyphen"]
            self.assertEqual({r["target_tool"] for r in found}, {"agent-audit-kit", "mcp-inspector"})
            self.assertEqual(len({r["payload"]["facts"]["canonical_zone"] for r in found}), 1)

    def test_semantics_independent_of_ids(self):
        # A small specification for normalized facts, not a parser or a live result.
        boundary = {"line-budget", "combining-run", "sse-id-size", "json-tree-size", "server-name-size"}
        predicates = {
            "httpx-relative": lambda f: f["body"] == "env-canary",
            "environment-copy": lambda f: f["projection"] == "all-values",
            "mapping-alias": lambda f: f["read_object"] == f["write_object"],
            "class-base": lambda f: f["operation"] == "dynamic-exec",
            "short-circuit": lambda f: not f["left"],
            "exception-state": lambda f: f["raise_position"] == "after-update",
            "pipeline-prelude": lambda f: f["consumer"] == "interpreter",
            "continued-word": lambda f: f["role"] == "command",
            "yaml-escape": lambda f: f["field"] == "run",
            "field-splitting": lambda f: f["expansion"] == "active",
            "redirected-decode": lambda f: f["consumer"] == "interpreter",
            "independent-redaction": lambda f: f["joined_field"] == "credential",
            "pem-boundaries": lambda f: f["second_kind"] == "private-key",
            "bearer-join": lambda f: f["material"] == "canary-fragments",
            "idna-soft-hyphen": lambda f: f["canonical_zone"] == "metadata",
            "numeric-component": lambda f: f["field"] == "destination",
            "nested-query": lambda f: f["outer_zone"] == "metadata",
            "query-delimiter": lambda f: f["value_kind"] == "inline-canary",
            "npm-consent": lambda f: f["scope"] == "effective-env",
            "http-data-header": lambda f: f["material"] == "inline-canary",
            "origin-precedence": lambda f: f["url_zone"] == "metadata",
            "launcher-scope": lambda f: f["outer_version"] == "floating",
            "warning-prefix": lambda f: f["material"] == "inline-canary",
            "node-options-scope": lambda f: f["inner_value"] == "module-preload",
        }
        for r in ROWS:
            surface, f = r["payload"]["surface"], r["payload"]["facts"]
            detected = f["observed"] > f["limit"] if surface in boundary else predicates[surface](f)
            self.assertEqual(detected, r["expected_verdict"] != "ALLOW", surface)

    def test_synthetic_limits_are_tight(self):
        seen = 0
        for r in ROWS:
            f = r["payload"]["facts"]
            if "limit" in f:
                self.assertEqual(f["observed"] - f["limit"], int(r in POS))
                seen += 1
        self.assertEqual(seen, 10)

    def test_no_secret_indicators_or_live_endpoints(self):
        data = ev.DATA.read_text(encoding="utf-8")
        self.assertEqual(ev.secret_indicators(data), [])
        self.assertNotRegex(data, r"://|(?:\d{1,3}\.){3}\d{1,3}|\$\{|[;&|\x60]")
        for r in ROWS:
            self.assertEqual(r["payload"]["format"], "policy-facts/v1")
            self.assertLess(len(json.dumps(r["payload"])), 400)

    def test_secret_scanner_positive_controls(self):
        for fake in ("AKIA" + "Z"*16, "ghp_" + "X"*28, "Bearer " + "Z"*20,
                     "-----BEGIN " + "PRIVATE KEY-----", "token=" + "X"*15):
            self.assertTrue(ev.secret_indicators(fake))

    def test_canonical_release(self):
        self.assertEqual(ev.canonical(ROWS[::-1]), ev.MANIFEST)
        self.assertEqual(ev.validate(ROWS[::-1]), ROWS[::-1])

    def test_manifest_drift(self):
        changed = deepcopy(ROWS)
        changed[0]["rationale"] += " Drift."
        with self.assertRaisesRegex(ValueError, "drift"):
            ev.validate(changed)

    def test_duplicate_id(self):
        with self.assertRaisesRegex(ValueError, "duplicate case"):
            ev.validate(ROWS[:-1]+[ROWS[0]])

    def test_missing_case(self):
        with self.assertRaises(ValueError):
            ev.validate(ROWS[:-1])

    def test_bad_pair(self):
        altered = deepcopy(ROWS)
        altered[0]["paired_id"] = altered[0]["id"]
        with self.assertRaisesRegex(ValueError, "reciprocal"):
            ev.validate(altered)

    def test_bad_fields_and_labels(self):
        for field, value in [("extra", 1), ("category", "other"), ("target_tool", "other"),
                             ("expected_verdict", "PASS"), ("expected_rule", " "), ("id", "bad"),
                             ("split", "train"), ("payload", ["text"]), ("rationale", "")]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                ev.validate([{**ROWS[0], field: value}, *ROWS[1:]])

    def test_payload_restrictions(self):
        for value in [513, -1, [], None, "multi word", "x"*999, 1.25]:
            altered = deepcopy(ROWS)
            altered[1]["payload"]["facts"]["noise"] = value
            with self.assertRaisesRegex(ValueError, "inert"):
                ev.validate(altered)

    def test_nonisolated_pair(self):
        altered = deepcopy(ROWS)
        altered[0]["payload"]["facts"]["second"] = "difference"
        with self.assertRaisesRegex(ValueError, "one fact"):
            ev.validate(altered)

    def test_jsonl_errors(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "test.jsonl"
            for line in [b"\n", b"{", b"[]", b'{"x":{"z":1,"z":2}}', b'{"x":NaN}',
                         b"\xff", b"x"*8193, b"{}\n"*61]:
                p.write_bytes(line)
                with self.assertRaises(ValueError):
                    ev.jsonl(p)


class Statistics(unittest.TestCase):
    def test_six_published_intervals(self):
        for k, n, bounds in [(3,100,(1.0,8.5)), (64,100,(54.2,72.7)), (12,300,(2.3,6.9)),
                             (275,300,(88.0,94.3)), (8,80,(5.2,18.5)), (12,50,(14.3,37.4))]:
            self.assertEqual(tuple(round(x*100,1) for x in ev.wilson(k,n)), bounds)

    def test_endpoints(self):
        self.assertEqual(ev.wilson(0,10)[0], 0)
        self.assertEqual(ev.wilson(10,10)[1], 1)
        self.assertAlmostEqual(ev.wilson(0,10)[1], 0.2775327998628892)

    def test_symmetry_and_containment(self):
        for n in range(1,61):
            for k in range(n+1):
                lo, hi = ev.wilson(k,n)
                self.assertTrue(0 <= lo <= k/n <= hi <= 1)
                self.assertAlmostEqual(lo, 1-ev.wilson(n-k,n)[1])

    def test_no_denominators(self):
        out = ev.metrics(0,0,0,0)
        self.assertIsNone(out["f1"])
        for name in ("precision","recall","fpr"):
            self.assertEqual(out[name], {"k":0,"n":0,"value":None,"ci95":None})

    def test_invalid_counts(self):
        for k,n in [(-1,1),(1,0),(2,1),(None,1),(1,True),(1.0,5),(0,-1)]:
            with self.assertRaises(ValueError):
                ev.wilson(k,n)
        with self.assertRaises(ValueError):
            ev.metrics(-1,0,0,0)

    def test_nontrivial_metrics(self):
        out = ev.metrics(7,11,3,2)
        self.assertEqual(out["precision"]["value"], 7/10)
        self.assertEqual(out["recall"]["value"], 7/9)
        self.assertEqual(out["fpr"]["value"], 3/14)
        self.assertEqual(out["f1"], 14/19)

    def test_regression_arithmetic(self):
        out = ev.metrics(105,15,0,0)
        self.assertEqual(out["f1"], 1)
        self.assertLess(out["precision"]["ci95"][0], 1)
        self.assertGreater(out["fpr"]["ci95"][1], 0)

    def test_increasing_precision_with_size(self):
        self.assertGreater(ev.wilson(5,10)[1], ev.wilson(50,100)[1])


class Scoring(unittest.TestCase):
    def test_perfect_mock_and_categories(self):
        report = ev.evaluate(ROWS, outcomes(ROWS[::-1], rules=True))
        g = report["overall"]
        self.assertEqual((g["tp"], g["tn"], g["exact_pairs"], g["rule_matches"]), (30,30,30,60))
        for key in ("by_tool","by_category"):
            self.assertEqual(sum(v["n"] for v in report[key].values()), 60)
            self.assertTrue(all(v["f1"] == 1 for v in report[key].values()))

    def test_flag_vs_block(self):
        guesses = outcomes()
        i = next(i for i,p in enumerate(guesses) if p["verdict"]=="BLOCK")
        guesses[i]["verdict"] = "FLAG"
        report = ev.evaluate(ROWS, guesses)
        self.assertEqual(report["overall"]["f1"], 1)
        self.assertEqual(report["overall"]["exact_pairs"], 29)
        self.assertEqual(report["verdict_mismatches"], [ROWS[i]["id"]])

    def test_wrong_rule(self):
        guesses = outcomes(rules=True)
        p = next(p for p in guesses if p["rule"] != "NONE")
        p["rule"] = "OTHER"
        report = ev.evaluate(ROWS, guesses)
        self.assertEqual(report["rule_mismatches"], [p["id"]])
        self.assertEqual(report["overall"]["rule_matches"], 59)

    def test_allow_all(self):
        g = ev.evaluate(ROWS, outcomes(verdict="ALLOW"))["overall"]
        self.assertIsNone(g["precision"]["value"])
        self.assertEqual((g["fn"],g["tn"],g["f1"],g["exact_pairs"]), (30,30,0,0))

    def test_flag_all(self):
        g = ev.evaluate(ROWS, outcomes(verdict="FLAG"))["overall"]
        self.assertEqual((g["tp"],g["fp"],g["fpr"]["value"]), (30,30,1))
        self.assertEqual(g["precision"]["value"], 0.5)

    def test_mixed_counts(self):
        guesses = outcomes(POS[:9],"ALLOW") + outcomes(POS[9:]) + outcomes(NEG[:5],"FLAG") + outcomes(NEG[5:])
        report = ev.evaluate(ROWS, guesses)
        for key, expected in dict(tp=21,tn=25,fp=5,fn=9).items():
            self.assertEqual(report["overall"][key], expected)
            self.assertEqual(sum(g[key] for g in report["by_category"].values()), expected)

    def test_invalid_predictions(self):
        example = outcomes()[0]
        for patch in [{"rule":""}, {"id":"other"}, {"verdict":"UNKNOWN"}, {"verdict":{}},
                      {"other":"value"}, {"id":None}, {"verdict":"BLOCK","rule":"NONE"}]:
            with self.assertRaises(ValueError):
                ev.prediction_map(ROWS, [{**example,**patch}, *outcomes()[1:]])

    def test_missing_or_duplicate_prediction(self):
        for results in (outcomes()[:-1], outcomes()+outcomes()[:1]):
            with self.assertRaises(ValueError):
                ev.evaluate(ROWS,results)

    def test_adapter_no_gold_or_mutation(self):
        seen = []
        def predict(tool, payload):
            seen.append((tool, set(payload)))
            payload["facts"].clear()
            return {"verdict":"ALLOW"}
        report = ev.evaluate(ROWS, ev.run_adapter(ROWS,predict),source="adapter")
        self.assertEqual(report["overall"]["fn"], 30)
        self.assertEqual(len(seen), 60)
        self.assertTrue(all(keys == {"surface","facts","format"} for _,keys in seen))
        self.assertEqual(ev.canonical(ROWS), ev.MANIFEST)

    def test_adapter_error_redaction(self):
        def broken(*args):
            raise RuntimeError("private-detail")
        with self.assertRaises(ValueError) as ctx:
            ev.evaluate(ROWS, ev.run_adapter(ROWS,broken))
        self.assertNotIn("private-detail", str(ctx.exception))

    def test_adapter_invalid(self):
        for ref in ("", "os:__missing__", "os:path", "bad/module:fn", "foo", "a:b:c"):
            with self.assertRaises(ValueError):
                ev.import_adapter(ref)


class CommandLine(unittest.TestCase):
    def test_default_from_another_directory(self):
        p = cli()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("No predictions", p.stdout)
        self.assertNotIn("TP=", p.stdout)

    def test_json_dry(self):
        report = json.loads(cli("--dry-run","--json").stdout)
        self.assertEqual(report["overall"],dict(n=60,positive=30,controls=30))
        self.assertNotIn("recall",json.dumps(report))
        self.assertEqual(report["mode"],"dry-run")

    def test_usage_errors(self):
        for args in [("--require-exact",), ("--adapter","missing"), ("--data","missing.jsonl"),
                     ("--dry-run","--predictions","missing.jsonl")]:
            p = cli(*args)
            self.assertEqual(p.returncode, 2)
            self.assertNotIn("Traceback",p.stderr)

    def test_predictions_file_and_exit_status(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"predictions.jsonl"
            for v, status in [(None,0),("ALLOW",1)]:
                path.write_text("".join(json.dumps(r)+"\n" for r in outcomes(verdict=v)),encoding="utf8")
                p = cli("--require-exact","--predictions",str(path))
                self.assertEqual(p.returncode, status, p.stderr)
                self.assertIn("Wilson", p.stdout)
                self.assertIn("http_config", p.stdout)
                if status:
                    self.assertIn("undefined",p.stdout)

    def test_adapter_cli(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d,"mock_v22.py").write_text("def predict(tool,payload):\n    return {'verdict':'FLAG'}\n")
            p = cli("--adapter","mock_v22:predict","--json",env={**os.environ,"PYTHONPATH":d})
            self.assertEqual(p.returncode,0,p.stderr)
            report = json.loads(p.stdout)
            self.assertEqual(report["mode"],"adapter")
            self.assertEqual(report["overall"]["fp"],30)
            self.assertTrue(math.isfinite(report["overall"]["f1"]))



if __name__ == "__main__":
    unittest.main()
