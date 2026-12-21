#!/usr/bin/env python3
"""Run independent offline test commands concurrently using only Python stdlib.

Usage:
  python3 tools/run-tests-parallel.py [--workers N] [--env KEY=VAL ...] -- <cmd1> [<cmd2> ...]
  python3 tools/run-tests-parallel.py [--workers N] [--env KEY=VAL ...] --split-unittest -- <python ... test.py> <Class1> [<Class2> ...]

In default mode, each positional item after `--` is parsed with shlex.split and executed as a
subprocess. Leading KEY=VAL tokens on an item set per-command environment overrides (for example
`PRACE_TEST_PORTABLE_METADATA=1 python3 tools/test-prace-metadata-archive.py`). Setting the special
inline token `PRACE_SPLIT_CLASSES=1` discovers all top-level unittest.TestCase classes in the
target script and expands it into per-class commands; `PRACE_SPLIT_SHARDS=N` deals discovered
`Class.method` tests round-robin across N balanced shards when no class/module fixtures exist
(falling back safely to class splitting or unsplit execution otherwise).

In `--split-unittest` mode, the positional tokens after `--` form a single unittest command whose
arguments after the `.py` test file are class (or Class.method) targets; each target is executed
as its own concurrent subprocess.

All commands are run to completion so CI reports every failure in a single pass, prints slowest
timings, and exits non-zero if any command fails.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
import re
import shlex
import subprocess
import sys
import time

ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")

DISCOVER_CODE = r"""
import importlib.util, json, sys, unittest
from pathlib import Path
p = Path(sys.argv[1]).resolve()
only = set(sys.argv[2:])
sys.path.insert(0, str(p.parent))
spec = importlib.util.spec_from_file_location("_prace_unittest_discover", p)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
suite = unittest.TestLoader().loadTestsFromModule(mod)
counts = {}
methods = []
hooked_classes = set()
unmapped = 0
module_hooks = hasattr(mod, "setUpModule") or hasattr(mod, "tearDownModule")
seen_cls = set()
def walk(s):
    global unmapped
    for t in s:
        if isinstance(t, unittest.TestSuite):
            walk(t)
        else:
            cls = type(t)
            name = cls.__name__
            if only and name not in only:
                continue
            mname = getattr(t, "_testMethodName", "")
            if getattr(mod, name, None) is cls and mname and hasattr(cls, mname):
                counts[name] = counts.get(name, 0) + 1
                if cls not in seen_cls:
                    seen_cls.add(cls)
                    if (cls.setUpClass.__func__ is not unittest.TestCase.setUpClass.__func__
                            or cls.tearDownClass.__func__ is not unittest.TestCase.tearDownClass.__func__):
                        hooked_classes.add(name)
                if name not in hooked_classes:
                    methods.append(f"{name}.{mname}")
            else:
                unmapped += 1
walk(suite)
print(json.dumps({
    "classes": counts,
    "methods": methods,
    "hooked_classes": sorted(hooked_classes),
    "module_hooks": module_hooks,
    "unmapped": unmapped,
}))
"""


def parse_command(spec):
    tokens = shlex.split(spec)
    env_overrides = {}
    idx = 0
    while idx < len(tokens) and ENV_ASSIGN.match(tokens[idx]):
        k, v = tokens[idx].split("=", 1)
        env_overrides[k] = v
        idx += 1
    argv = tokens[idx:]
    if not argv:
        raise ValueError(f"empty command specification: {spec!r}")
    return argv, env_overrides


def find_python_script_index(argv):
    for i, tok in enumerate(argv):
        if i > 0 and tok.endswith(".py"):
            return i
    return None


def discover_unittest_info(argv, env, cwd, only_classes=()):
    """Discover unittest classes/methods in argv[-1], or return None if unsafe to split."""
    py_idx = find_python_script_index(argv)
    if py_idx is None or py_idx != len(argv) - 1:
        return None
    script = argv[py_idx]
    proc = subprocess.run(
        [argv[0], "-c", DISCOVER_CODE, script, *only_classes],
        cwd=cwd, env=env, capture_output=True, text=True,
    )
    if proc.returncode != 0:
        return None
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    if not lines:
        return None
    try:
        info = json.loads(lines[-1])
    except json.JSONDecodeError:
        return None
    if info.get("unmapped", 1) != 0:
        return None
    return info


def discover_unittest_classes(argv, env, cwd):
    """Return list of (class_name, test_count) or None if the script cannot be safely split."""
    info = discover_unittest_info(argv, env, cwd)
    if not info:
        return None
    classes = info.get("classes") or {}
    if len(classes) < 2:
        return None
    return sorted(classes.items(), key=lambda kv: (-kv[1], kv[0]))


def shard_methods(methods, shards):
    """Deal Class.method targets round-robin across min(shards, len(methods)) balanced buckets."""
    n = min(shards, len(methods))
    buckets = [[] for _ in range(n)]
    for idx, target in enumerate(methods):
        buckets[idx % n].append(target)
    return [b for b in buckets if b]


def expand_split_unittest(tokens, base_env=None, cwd=None, shards=0):
    """Expand `--split-unittest [--shards N] -- [KEY=VAL ...] python ... test.py Class1 Class2 ...`."""
    env_overrides = {}
    idx = 0
    while idx < len(tokens) and ENV_ASSIGN.match(tokens[idx]):
        k, v = tokens[idx].split("=", 1)
        env_overrides[k] = v
        idx += 1
    argv = tokens[idx:]
    py_idx = find_python_script_index(argv)
    if py_idx is None:
        raise ValueError(f"--split-unittest requires a .py script in command: {tokens!r}")
    targets = argv[py_idx + 1:]
    if not targets:
        raise ValueError(f"--split-unittest requires at least one test class after {argv[py_idx]!r}")
    prefix = argv[:py_idx + 1]
    env_prefix = "".join(f"{k}={shlex.quote(v)} " for k, v in env_overrides.items())
    base_label = env_prefix + " ".join(shlex.quote(t) for t in prefix)

    if shards >= 2 and base_env is not None and cwd is not None and all("." not in t for t in targets):
        env = dict(base_env)
        env.update(env_overrides)
        info = discover_unittest_info(prefix, env, cwd, only_classes=targets)
        found_classes = set((info or {}).get("classes") or {})
        if info and not info.get("module_hooks") and set(targets).issubset(found_classes):
            hooked = [c for c in (info.get("hooked_classes") or []) if c in targets]
            methods = info.get("methods") or []
            classes = info.get("classes") or {}
            buckets = shard_methods(methods, shards) if methods else []
            if len(buckets) + len(hooked) >= 2:
                expanded = []
                total = len(buckets)
                for i, bucket in enumerate(buckets, 1):
                    label = f"{base_label} [shard {i}/{total}, {len(bucket)} tests]"
                    expanded.append((label, prefix + bucket, dict(env_overrides), len(bucket)))
                for cls_name in hooked:
                    expanded.append((f"{base_label} {cls_name}", prefix + [cls_name],
                                     dict(env_overrides), classes.get(cls_name, 1)))
                return expanded

    expanded = []
    for target in targets:
        cmd_argv = prefix + [target]
        label = env_prefix + " ".join(shlex.quote(t) for t in cmd_argv)
        expanded.append((label, cmd_argv, dict(env_overrides), 1))
    return expanded


def expand_commands(specs, base_env, cwd):
    """Expand specs into (label, argv, extra_env) tuples, scheduling split work first."""
    split_items = []
    regular_items = []
    for suite_idx, spec in enumerate(specs):
        argv, extra_env = parse_command(spec)
        want_classes = extra_env.pop("PRACE_SPLIT_CLASSES", "").strip().lower() in ("1", "true", "yes", "auto")
        raw_shards = extra_env.pop("PRACE_SPLIT_SHARDS", "").strip()
        shards = 0
        if raw_shards:
            try:
                shards = int(raw_shards)
            except ValueError as exc:
                raise ValueError(f"invalid PRACE_SPLIT_SHARDS={raw_shards!r} in {spec!r}") from exc
            if shards < 2:
                raise ValueError(f"PRACE_SPLIT_SHARDS must be >= 2 in {spec!r}")
        if shards or want_classes:
            env = dict(base_env)
            env.update(extra_env)
            info = discover_unittest_info(argv, env, cwd)
            env_prefix = "".join(f"{k}={shlex.quote(v)} " for k, v in extra_env.items())
            base_label = env_prefix + " ".join(shlex.quote(t) for t in argv)
            if info and shards and not info.get("module_hooks"):
                hooked = info.get("hooked_classes") or []
                methods = info.get("methods") or []
                classes = info.get("classes") or {}
                buckets = shard_methods(methods, shards) if methods else []
                if len(buckets) + len(hooked) >= 2:
                    total = len(buckets)
                    for i, bucket in enumerate(buckets, 1):
                        label = f"{base_label} [shard {i}/{total}, {len(bucket)} tests]"
                        split_items.append((suite_idx, -len(bucket), label, argv + bucket, dict(extra_env)))
                    for cls_name in hooked:
                        count = classes.get(cls_name, 1)
                        split_items.append((suite_idx, -count, f"{base_label} {cls_name}", argv + [cls_name], dict(extra_env)))
                    continue
            if info and len(info.get("classes") or ()) >= 2:
                classes = sorted(info["classes"].items(), key=lambda kv: (-kv[1], kv[0]))
                for cls_name, count in classes:
                    split_items.append((suite_idx, -count, f"{base_label} {cls_name}", argv + [cls_name], dict(extra_env)))
                continue
            print(f"[INFO] running unsplit (discovery fallback): {spec}", flush=True)
        regular_items.append((spec, argv, extra_env))
    split_items.sort(key=lambda item: (item[0], item[1], item[2]))
    return [(label, argv, env) for _, _, label, argv, env in split_items] + regular_items


def run_one(label, argv, extra_env, base_env, cwd):
    env = dict(base_env)
    env.update(extra_env)
    t0 = time.monotonic()
    proc = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True)
    elapsed = time.monotonic() - t0
    return {
        "spec": label,
        "rc": proc.returncode,
        "elapsed": elapsed,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def default_workers():
    raw = os.environ.get("PRACE_TEST_WORKERS", "").strip()
    if raw:
        try:
            n = int(raw)
            if n >= 1:
                return n
        except ValueError:
            pass
    return max(1, min(4, os.cpu_count() or 2))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run independent test commands in parallel.")
    ap.add_argument("--workers", type=int, default=default_workers(),
                    help="Max concurrent commands (default: PRACE_TEST_WORKERS or min(4, cpu_count)).")
    ap.add_argument("--env", action="append", default=[], metavar="KEY=VAL",
                    help="Environment override applied to every command.")
    ap.add_argument("--split-unittest", action="store_true",
                    help="Treat positional args as one unittest command and run each trailing class target concurrently.")
    ap.add_argument("--shards", type=int, default=0,
                    help="With --split-unittest, shard methods of hook-free named classes round-robin across N buckets.")
    ap.add_argument("commands", nargs="+", help="Command strings (or one unittest argv with --split-unittest).")
    args = ap.parse_args(argv)
    if args.workers < 1:
        ap.error("--workers must be >= 1")
    if args.shards < 0 or args.shards == 1:
        ap.error("--shards must be 0 (disabled) or >= 2")

    base_env = dict(os.environ)
    for item in args.env:
        if "=" not in item:
            ap.error(f"invalid --env entry (expected KEY=VAL): {item!r}")
        k, v = item.split("=", 1)
        base_env[k] = v

    cwd = os.getcwd()
    if args.split_unittest:
        work = [(label, cmd_argv, env)
                for label, cmd_argv, env, _ in expand_split_unittest(args.commands, base_env, cwd, shards=args.shards)]
    else:
        for spec in args.commands:
            parse_command(spec)
        work = expand_commands(args.commands, base_env, cwd)

    t_start = time.monotonic()
    results = []
    max_workers = min(args.workers, len(work))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = [pool.submit(run_one, label, cmd_argv, extra_env, base_env, cwd)
                for label, cmd_argv, extra_env in work]
        for fut in as_completed(futs):
            res = fut.result()
            results.append(res)
            status = "PASS" if res["rc"] == 0 else f"FAIL(rc={res['rc']})"
            print(f"[{status}] {res['elapsed']:6.2f}s  {res['spec']}", flush=True)

    total_wall = time.monotonic() - t_start
    total_cpu = sum(r["elapsed"] for r in results)
    failures = [r for r in results if r["rc"] != 0]

    slowest = sorted(results, key=lambda r: r["elapsed"], reverse=True)[:5]
    print(f"\nCompleted {len(results)} commands in {total_wall:.2f}s wall ({total_cpu:.2f}s sum, workers={max_workers}); "
          f"failures={len(failures)}", flush=True)
    if slowest:
        print("Slowest commands:", flush=True)
        for r in slowest:
            print(f"  {r['elapsed']:6.2f}s  {r['spec']}", flush=True)

    for fail in failures:
        print(f"\n=== FAILURE ({fail['rc']}): {fail['spec']} ===", file=sys.stderr)
        if fail["stdout"]:
            print("--- stdout ---\n" + fail["stdout"].rstrip(), file=sys.stderr)
        if fail["stderr"]:
            print("--- stderr ---\n" + fail["stderr"].rstrip(), file=sys.stderr)

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
