# Offline multi-worker example

Complete the [public setup](../../../README.md#validation-and-results) and run
the following commands from the repository root. The fetch script checks the
pinned hashes and downloads missing files. With the cache populated, the
render runs offline.

```sh
charts="${XDG_CACHE_HOME:-$HOME/.cache}/hpcc-prace-hpc-public/charts"
python3 tools/fetch-charts.py "$charts"
CI=true PRACE_SLURM_CHART="$charts/slurm-1.2.2.tgz" python3 -B infra/tools/test-multi-worker-render.py
```

Expect three tests to pass. Setting `CI=true` makes missing Helm or chart files an error.

The test generates example hosts in a temporary inventory. It checks the
worker list in both controller routing modes. The maintenance case uses
agent-free routing and runs Helm locally. It checks closure, repeated closure
and reopening, including a saved DRAIN state. It also rejects a duplicate
worker and a mixed configuration.

The helpers read and transform in-memory values. This directory has no
deployment tasks. A pass cannot establish live registration, scheduling,
network reachability or recovery. The CPU demo remains a separate check.
