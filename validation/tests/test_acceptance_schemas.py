"""Contract checks for portable example schemas, without live observations."""
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]


def schema(kind):
    return json.loads((ROOT / "schemas" / f"prace-acceptance-{kind}-v1.schema.json").read_text())


class AcceptanceExamples(unittest.TestCase):
    def test_contracts_are_closed_and_local(self):
        for kind in ("suite", "run", "comparison"):
            doc = schema(kind)
            self.assertEqual(doc["properties"]["schema"]["const"], f"prace.acceptance-{kind}.v1")
            self.assertFalse(doc["additionalProperties"])
            self.assertIn("source_revision", doc["required"])
            pattern = doc["properties"]["source_revision"]["pattern"]
            self.assertTrue(re.fullmatch(pattern, "5" * 40))
            self.assertFalse(re.fullmatch(pattern, "5" * 39))
            self.assertFalse(re.fullmatch(pattern, "g" * 40))
            pending = [doc]
            while pending:
                value = pending.pop()
                if isinstance(value, list):
                    pending.extend(value)
                if isinstance(value, dict):
                    pending.extend(value.values())
                    if "$ref" in value:
                        self.assertTrue(value["$ref"].startswith("#/$defs/"))
                        self.assertIn(value["$ref"].split("/")[-1], doc["$defs"])
                    if "required" in value and isinstance(value["required"], list):
                        self.assertLessEqual(set(value["required"]), set(value["properties"]))

    def test_topology_and_status_round_trip(self):
        outcomes = schema("run")["properties"]["overall"]["enum"]
        self.assertEqual(set(outcomes), {"PASS", "FAIL", "NOT QUALIFIED"})
        for key in ("before_overall", "after_overall", "verdict"):
            self.assertEqual(schema("comparison")["properties"][key]["enum"], outcomes)
        for kind in ("run", "comparison"):
            self.assertEqual(schema(kind)["properties"]["topology"],
                             schema("suite")["properties"]["topology"])

    def test_suite_uses_only_public_fixture_names(self):
        hosts = schema("suite")["properties"]["hosts"]["properties"]
        expected = [hosts["login"]["const"], *hosts["cpu_workers"]["const"],
                    *hosts["gpu_workers"]["const"]]
        inventory = ROOT / "infra/inventories/fleet/hosts.yml"
        actual = re.findall(r"^ +([a-z0-9-]+): *$", inventory.read_text(), re.MULTILINE)
        self.assertEqual(len(set(expected)), 5)
        self.assertEqual(set(expected), {h for h in actual if h.startswith("lab-")})
