#!/usr/bin/env python3
"""Render synthetic Slinky inventories with one, two and eight native CPU workers.

Ansible checks both routing modes. The Helm maintenance test uses agent-free
routing to exercise repeated closure and reopening with saved partition states.
Use tools/fetch-charts.py to verify the local chart files before running.
"""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml

INFRA = Path(__file__).resolve().parent.parent
SLINKY = INFRA / "fixtures/multi-worker"
CHART = Path(os.environ.get("PRACE_SLURM_CHART", "slurm-1.2.2.tgz"))
CHART_NAMES = ("slurm", "slurm-operator", "slurm-operator-crds")
CHARTS_READY = all((CHART.parent / f"{name}-1.2.2.tgz").is_file() for name in CHART_NAMES)
HELM = os.environ.get("PRACE_HELM") or shutil.which("helm")
if os.environ.get("CI") and (not CHARTS_READY or not HELM or not Path(HELM).is_file() or not os.access(HELM, os.X_OK)):
    raise RuntimeError("CI requires the Slurm chart and Helm for Renderlab render checks")

_MAINT_SPEC = importlib.util.spec_from_file_location("slinky_maint", SLINKY / "files/prace-slinky-maintenance-string.py")
MAINT = importlib.util.module_from_spec(_MAINT_SPEC)
_MAINT_SPEC.loader.exec_module(MAINT)

_WIN_SPEC = importlib.util.spec_from_file_location("slurm_win", SLINKY / "overlay.py")
WIN = importlib.util.module_from_spec(_WIN_SPEC)
_WIN_SPEC.loader.exec_module(WIN)

_BASE = None


def _trust(obj):
    try:
        from ansible.template import trust_as_template
    except ImportError:
        return obj
    if isinstance(obj, str):
        return trust_as_template(obj)
    if isinstance(obj, list):
        return [_trust(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _trust(v) for k, v in obj.items()}
    return obj


def _load_renderlab_base():
    global _BASE
    if _BASE is not None:
        return _BASE
    from ansible.inventory.manager import InventoryManager
    from ansible.parsing.dataloader import DataLoader
    from ansible.plugins.loader import init_plugin_loader
    from ansible.vars.manager import VariableManager

    init_plugin_loader()
    loader = DataLoader()
    loader.set_basedir(str(INFRA))
    # Generate an isolated example. No deployed inventory or SSH input is read.
    def host(n, role, **kw):
        return dict(admin_ip=f"10.10.80.{n}", fleet_role=role, **kw)

    hosts = {f"renderlab-cpu0{i}": host(20 + i, "cpu", slurm_node=
             "CPUs=4 Boards=1 SocketsPerBoard=1 CoresPerSocket=4 ThreadsPerCore=1 RealMemory=8192")
             for i in range(1, 9)}
    settings = dict(
        cluster_users=[], cluster_groups=[], admin_network="10.10.80.0/24", slinky_cluster_name="renderlab",
        fleet_controller_host="renderlab-ctl01", fleet_controller_node_role="controller",
        fleet_login_node_role="login", fleet_nfs_host="renderlab-svc01",
        fleet_repo_host="renderlab-svc01", fleet_db_host="renderlab-ctl01",
        slinky_nodesets=["cpu"], storage_server="10.10.80.12", storage_enable=True,
        slinky_nodeset_resources={"cpu": {"cpu": "4", "memory": "8Gi"}},
        storage_lvs=[dict(name=x, size_g=10, path="/"+x, export="ro" if x=="apps" else "rw")
                     for x in ["home", "projects", "apps"]])
    groups = {"login": {"hosts": {"renderlab-ctl01": host(10, "login"),
                                   "renderlab-login01": host(11, "login_client")}},
              "service": {"hosts": {"renderlab-svc01": host(12, "service")}},
              "compute": {"children": {"cpu": {"hosts": hosts}}}}
    with tempfile.TemporaryDirectory() as tmp:
        fixture = Path(tmp) / "example.yml"
        fixture.write_text(yaml.safe_dump({"all": {"vars": settings, "children": groups}}))
        inv = InventoryManager(loader=loader, sources=[str(fixture)])
    vm = VariableManager(loader=loader, inventory=inv)
    hostvars = {h.name: _trust(vm.get_vars(host=h, include_hostvars=False)) for h in inv.get_hosts()}
    base_vars = _trust(vm.get_vars(host=inv.get_host("renderlab-ctl01"), include_hostvars=False))
    defaults = _trust(loader.load_from_file(str(SLINKY / "defaults/main.yml")))
    _BASE = (loader, base_vars, hostvars, defaults)
    return _BASE


def render_renderlab(workers, routing="k3s-agent", intent=None):
    loader, base_vars, hostvars, defaults = _load_renderlab_base()
    extra = {
        "example_charts": {name: base64.b64encode((CHART.parent / f"{name}-1.2.2.tgz").read_bytes()).decode()
                           for name in CHART_NAMES},
        "slurm_native_workers": list(workers),
        "slinky_chart_native_workers": list(workers),
        "slinky_overlay_native_workers": list(workers),
        "slinky_native_routing": routing,
        "slinky_controller_conf_mode": "string",
        "slinky_charts_ondisk": {"skipped": True},
        "slinky_pw": {"content": base64.b64encode(b"renderlab-test-pw\n").decode()},
        "k3s_cluster_cidr": "10.42.0.0/16",
    }
    if intent is not None:
        extra["slurm_window_intent"] = intent
    extra_t = _trust(extra)
    v = dict(defaults)
    v.update(base_vars)
    v.update(extra_t)
    v["role_path"] = str(SLINKY)
    groups = dict(v["groups"])
    groups["cpu"] = list(workers)
    groups["compute"] = list(workers)
    v["groups"] = groups
    v["hostvars"] = {hn: {**hd, **extra_t} for hn, hd in hostvars.items()}

    from ansible.template import Templar

    loader.set_basedir(str(SLINKY))
    try:
        t = Templar(loader=loader, variables=v)
        charts_raw = t.template(_trust((SLINKY / "templates/prace-slinky-charts.yaml.j2").read_text()))
        maint_raw = t.template(_trust((SLINKY / "templates/prace-slinky-maintenance.json.j2").read_text()))
        shares_raw = t.template(_trust((SLINKY / "templates/prace-slinky-shares.yaml.j2").read_text()))
    finally:
        loader.set_basedir(str(INFRA))

    charts = {d["metadata"]["name"]: d for d in yaml.safe_load_all(charts_raw)}
    slurm_vals = yaml.safe_load(charts["slurm"]["spec"]["valuesContent"])
    maint = json.loads(maint_raw)
    overlay_vals = maint["overlay"] and json.loads(maint["overlay"]["spec"]["valuesContent"])
    return slurm_vals, overlay_vals, maint, list(yaml.safe_load_all(shares_raw))


def helm_render(*values_list):
    with tempfile.TemporaryDirectory() as d:
        args = [HELM, "template", "slurm", str(CHART), "--namespace", "slurm"]
        for i, val in enumerate(values_list):
            p = Path(d) / f"v{i}.yaml"
            p.write_text(yaml.safe_dump(val, sort_keys=False))
            args += ["-f", str(p)]
        r = subprocess.run(args, capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise AssertionError(f"helm template failed: {r.stderr}")
        objs = [o for o in yaml.safe_load_all(r.stdout) if o]
    # Filter ephemeral generated auth secrets for deterministic comparisons.
    return [o for o in objs if not (o.get("kind") == "Secret" and o.get("metadata", {}).get("name") in ("slurm-auth-jwt", "slurm-auth-slurm"))]


def closed_intent(saved_cpu="UP"):
    return {
        "schema": 2,
        "lease_id": "c" * 16,
        "phase": "closed",
        "fence_active": True,
        "original": {
            "partitions": {"cpu": saved_cpu, "debug": "DOWN", "payg": "INACTIVE"},
            "loginsets": {"slurm-login-prace": {"uid": "u-renderlab", "replicas": 2}},
        },
        "declared_partitions": {},
    }


def opening_intent(saved_cpu="UP"):
    i = closed_intent(saved_cpu=saved_cpu)
    i["phase"] = "opening"
    i["fence_active"] = False
    return i


@unittest.skipUnless(CHARTS_READY, "Fetch the chart lock and set PRACE_SLURM_CHART")
class MultiWorkerRenderTests(unittest.TestCase):
    def test_one_two_and_eight_workers_render_distinct_entries_both_routings(self):
        all_workers = [f"renderlab-cpu0{i}" for i in range(1, 9)]
        for count in (1, 2, 8):
            workers = all_workers[:count]
            for routing in ("k3s-agent", "agent-free"):
                with self.subTest(workers=count, routing=routing):
                    vals, _, _, shares = render_renderlab(workers, routing=routing)
                    ctrl = vals["controller"]
                    self.assertIn("extraConf", ctrl)
                    self.assertNotIn("extraConfMap", ctrl)
                    node_lines = [l for l in ctrl["extraConf"].splitlines() if l.startswith("NodeName=")]
                    self.assertEqual(len(node_lines), count)
                    names = [l.split()[0].split("=", 1)[1] for l in node_lines]
                    addrs = [next(w.split("=", 1)[1] for w in l.split() if w.startswith("NodeAddr=")) for l in node_lines]
                    self.assertEqual(names, workers)
                    self.assertEqual(len(set(addrs)), count)
                    if routing == "agent-free":
                        self.assertEqual(ctrl["service"]["spec"]["externalIPs"], ["10.10.80.10"])
                    else:
                        self.assertNotIn("service", ctrl)
                    # Storage endpoint uses separated renderlab-svc01 (10.10.80.12), not controller IP.
                    nfs_servers = {o["spec"]["nfs"]["server"] for o in shares if o.get("kind") == "PersistentVolume"}
                    self.assertEqual(nfs_servers, {"10.10.80.12"})

    @unittest.skipUnless(HELM and CHART.is_file(), "Set PRACE_SLURM_CHART and install Helm")
    def test_helm_open_closed_reclosed_and_reopened_lifecycle(self):
        all_workers = [f"renderlab-cpu0{i}" for i in range(1, 9)]
        for count in (1, 2, 8):
            workers = all_workers[:count]
            with self.subTest(workers=count):
                base_open, _, _, _ = render_renderlab(workers, routing="agent-free")
                base_closed, over_closed, maint_closed, _ = render_renderlab(workers, routing="agent-free", intent=closed_intent("DRAIN"))
                _, over_open, maint_open, _ = render_renderlab(workers, routing="agent-free", intent=opening_intent("DRAIN"))

                # Closed overlay passes both maintenance verifier and slurm-window overlay_states.
                MAINT.verify_overlay(closed_intent("DRAIN"), maint_closed["overlay"])
                _, phase, states, _ = WIN.overlay_states(maint_closed["overlay"])
                self.assertEqual(phase, "closed")
                self.assertEqual(states["cpu"], "INACTIVE")

                # Reclosing an already-closed overlay is byte-identical.
                refenced = json.loads(json.dumps(over_closed))
                closed_parts = MAINT.closed_values(refenced)
                self.assertEqual(sorted(closed_parts), ["cpu", "debug", "payg"])
                self.assertEqual(refenced, over_closed)
                objs_closed = helm_render(base_open, over_closed)
                objs_reclosed = helm_render(base_closed, refenced)
                h1 = hashlib.sha256(yaml.safe_dump_all(objs_closed, sort_keys=True).encode()).hexdigest()
                h2 = hashlib.sha256(yaml.safe_dump_all(objs_reclosed, sort_keys=True).encode()).hexdigest()
                self.assertEqual(h1, h2)

                # Rendered Controller CR carries all workers and State=INACTIVE when closed, State=DRAIN when reopened.
                ctrl_closed = next(o for o in objs_closed if o.get("kind") == "Controller")
                conf_closed = ctrl_closed["spec"]["extraConf"]
                self.assertEqual(len([l for l in conf_closed.splitlines() if l.startswith("NodeName=")]), count)
                self.assertIn("PartitionName=cpu", conf_closed)
                self.assertIn("State=INACTIVE", [l for l in conf_closed.splitlines() if l.startswith("PartitionName=cpu")][0])

                objs_reopened = helm_render(base_open, over_open)
                ctrl_open = next(o for o in objs_reopened if o.get("kind") == "Controller")
                part_open = [l for l in ctrl_open["spec"]["extraConf"].splitlines() if l.startswith("PartitionName=cpu")][0]
                self.assertIn("State=DRAIN", part_open)
                # NodeName lines keep State=UNKNOWN (never rewritten to INACTIVE).
                for nl in [l for l in conf_closed.splitlines() if l.startswith("NodeName=")]:
                    self.assertIn("State=UNKNOWN", nl)

    def test_mixed_representation_and_duplicate_worker_refused(self):
        _, over_closed, maint_closed, _ = render_renderlab(["renderlab-cpu01", "renderlab-cpu02"], intent=closed_intent())
        mixed = json.loads(json.dumps(maint_closed["overlay"]))
        mixed_vals = json.loads(mixed["spec"]["valuesContent"])
        mixed_vals["controller"]["extraConfMap"] = {"PartitionName": "cpu State=UP"}
        mixed["spec"]["valuesContent"] = json.dumps(mixed_vals)
        with self.assertRaises(ValueError):
            WIN.overlay_states(mixed)

        dup = json.loads(json.dumps(maint_closed["overlay"]))
        dup_vals = json.loads(dup["spec"]["valuesContent"])
        dup_vals["controller"]["extraConf"] += "\nNodeName=renderlab-cpu01 NodeAddr=10.10.80.21 CPUs=4 State=UNKNOWN"
        dup["spec"]["valuesContent"] = json.dumps(dup_vals)
        with self.assertRaises(ValueError):
            WIN.overlay_states(dup)


if __name__ == "__main__":
    unittest.main()
