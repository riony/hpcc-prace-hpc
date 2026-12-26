"""Parse chart intent in memory for the offline fixture."""
import json


def _load_json_unique(text):
    def pairs_hook(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate key in overlay JSON: {k}")
            out[k] = v
        return out
    return json.loads(text, object_pairs_hook=pairs_hook)


def overlay_states(obj):
    """(window id, phase, partition states, LoginSet replicas) of one overlay object"""
    meta = obj["metadata"]
    if obj["kind"] != "HelmChartConfig" or obj["apiVersion"] != "helm.cattle.io/v1" or meta["name"] != "slurm" or meta["namespace"] != "kube-system":
        raise ValueError("wrong chart identity")
    values = _load_json_unique(obj["spec"]["valuesContent"])
    actual = {}
    for name, item in values.get("nodesets", {}).items():
        if "partition" in item:
            actual[name] = item["partition"]["configMap"]["State"]
    for name, item in values.get("partitions", {}).items():
        if name in actual:
            raise ValueError("duplicate chart partition")
        actual[name] = item["configMap"]["State"]
    ctrl = values.get("controller")
    if ctrl is not None:
        if not isinstance(ctrl, dict):
            raise ValueError("invalid controller overlay")
        has_str = ctrl.get("extraConf") is not None
        has_map = ctrl.get("extraConfMap") is not None
        if has_str and has_map:
            raise ValueError("mixed controller extraConf and extraConfMap")
        if not has_str and not has_map:
            raise ValueError("empty controller overlay")
        if has_str:
            if not isinstance(ctrl["extraConf"], str) or not ctrl["extraConf"].strip():
                raise ValueError("invalid controller extraConf")
            seen_parts, seen_nodes, seen_addrs = set(), set(), set()
            for raw in ctrl["extraConf"].splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("PartitionName="):
                    fields = line[len("PartitionName="):].split()
                    states = [f.split("=", 1)[1] for f in fields[1:] if f.startswith("State=")]
                    if not fields or fields[0] in seen_parts or len(states) != 1 or fields[0] not in actual or actual[fields[0]] != states[0]:
                        raise ValueError("native partition state differs from chart partition")
                    seen_parts.add(fields[0])
                elif line.startswith("NodeName="):
                    fields = line[len("NodeName="):].split()
                    if not fields or fields[0] in seen_nodes:
                        raise ValueError("duplicate or malformed native worker")
                    seen_nodes.add(fields[0])
                    addrs = [f.split("=", 1)[1] for f in fields[1:] if f.startswith("NodeAddr=")]
                    if len(addrs) != 1 or addrs[0] in seen_addrs:
                        raise ValueError("duplicate or missing native worker address")
                    seen_addrs.add(addrs[0])
            if not seen_parts:
                raise ValueError("native partition missing in controller extraConf")
        else:
            native = ctrl.get("extraConfMap", {}).get("PartitionName")
            if native is None:
                raise ValueError("native partition missing in controller extraConfMap")
            # Helm serializes PartitionName as `cpu Nodes=cpu ... State=UP`.
            for line in native.splitlines():
                fields = line.split()
                states = [f.split("=", 1)[1] for f in fields[1:] if f.startswith("State=")]
                if len(states) != 1 or fields[0] not in actual or actual[fields[0]] != states[0]:
                    raise ValueError("native partition state differs from chart partition")
    replicas = {n: v["replicas"] for n, v in values["loginsets"].items()}
    return meta["annotations"].get("prace.fleet/window-id"), meta["annotations"].get("prace.fleet/window-phase"), actual, replicas
