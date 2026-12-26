"""Verify and close an in-memory overlay. No host or cluster calls."""
import json
import re


STATES = {'UP', 'DOWN', 'DRAIN', 'INACTIVE'}


POLICY = 'abort'


LEGACY_POLICY = 'reinstall'


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def _unique_pairs(pairs):
    out = {}
    for k, v in pairs:
        need(k not in out, f'duplicate key: {k}')
        out[k] = v
    return out


def load_json_unique(text):
    return json.loads(text, object_pairs_hook=_unique_pairs)


def _controller_mode(values):
    """Return None, 'map' (extraConfMap only), or 'string' (extraConf only). Refuses mixed forms."""
    if not isinstance(values, dict):
        return None
    ctrl = values.get('controller')
    if ctrl is None:
        return None
    need(isinstance(ctrl, dict), 'controller configuration')
    has_str = ctrl.get('extraConf') is not None
    has_map = ctrl.get('extraConfMap') is not None
    need(not (has_str and has_map), 'mixed controller extraConf and extraConfMap')
    if has_str:
        need(isinstance(ctrl['extraConf'], str) and bool(ctrl['extraConf'].strip()), 'controller extraConf')
        return 'string'
    if has_map:
        need(isinstance(ctrl['extraConfMap'], dict), 'controller extraConfMap')
        return 'map'
    return None


def _parse_partition_line(body):
    need(isinstance(body, str), 'native partition')
    words = body.split()
    need(bool(words), 'native partition')
    pairs = [p.split('=', 1) for p in words[1:]]
    need(all(len(p) == 2 and p[0] for p in pairs), 'native partition configuration')
    states = [v for k, v in pairs if k == 'State']
    need(len(states) <= 1, 'duplicate native partition state')
    return words[0], (states[0] if states else None)


def _parse_extraconf(text):
    parts, order, nodes = {}, [], []
    seen_nodes, seen_addrs = set(), set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        need('=' in line, 'controller extraConf syntax')
        key, val = line.split('=', 1)
        if key == 'PartitionName':
            name, state = _parse_partition_line(val)
            need(name not in parts, f'duplicate native partition: {name}')
            parts[name] = (val.strip(), state)
            order.append(name)
        elif key == 'NodeName':
            words = val.split()
            need(bool(words), 'native node line')
            host = words[0]
            need(host not in seen_nodes, f'duplicate native worker: {host}')
            seen_nodes.add(host)
            pairs = [p.split('=', 1) for p in words[1:]]
            need(all(len(p) == 2 and p[0] for p in pairs), 'native node configuration')
            kv = dict(pairs)
            addr = kv.get('NodeAddr')
            need(bool(addr), f'native worker missing NodeAddr: {host}')
            need(addr not in seen_addrs, f'duplicate native worker address: {addr}')
            seen_addrs.add(addr)
            if 'State' in kv:
                need(kv['State'] == 'UNKNOWN', f'native worker state altered: {host}')
            nodes.append(line)
    return parts, order, nodes


def intent_states(intent):
    need(isinstance(intent, dict) and intent.get('schema') == 2, 'intent schema')
    need(isinstance(intent.get('lease_id'), str) and re.fullmatch('[0-9a-f]{16}', intent['lease_id']), 'lease id')
    phase = intent.get('phase')
    need(phase in ('closing', 'closed', 'opening') and intent.get('fence_active') is (phase != 'opening'), 'intent phase')
    original = intent.get('original', {})
    need(isinstance(original, dict), 'original evidence')
    parts, sets = original.get('partitions'), original.get('loginsets')
    declared = intent.get('declared_partitions')
    need(isinstance(parts, dict) and bool(parts) and isinstance(declared, dict), 'partition evidence')
    need(not set(parts) & set(declared), 'declared partition replaces original')
    states = dict(parts, **declared)
    need(all(re.fullmatch('[a-z][a-z0-9_-]*', k) and v in STATES for k, v in states.items()), 'partition states')
    need(isinstance(sets, dict) and set(sets) == {'slurm-login-prace'}, 'LoginSet membership')
    login = sets['slurm-login-prace']
    need(isinstance(login, dict) and isinstance(login.get('uid'), str) and bool(login['uid'])
         and type(login.get('replicas')) is int and login['replicas'] >= 0, 'LoginSet identity')
    return ({k: 'INACTIVE' if phase != 'opening' else v for k, v in states.items()},
            0 if phase != 'opening' else login['replicas'])


def overlay_spec(obj):
    """Accept abort and the legacy reinstall default, including an omitted policy."""
    spec = obj.get('spec')
    need(isinstance(spec, dict) and set(spec) in ({'valuesContent'}, {'valuesContent', 'failurePolicy'})
         and spec.get('failurePolicy', LEGACY_POLICY) in (POLICY, LEGACY_POLICY)
         and isinstance(spec.get('valuesContent'), str), 'overlay specification')
    return spec


def verify_overlay(intent, obj):
    states, replicas = intent_states(intent)
    need(isinstance(obj, dict) and obj.get('apiVersion') == 'helm.cattle.io/v1'
         and obj.get('kind') == 'HelmChartConfig', 'overlay kind')
    meta = obj.get('metadata', {})
    need(meta.get('name') == 'slurm' and meta.get('namespace') == 'kube-system', 'overlay target')
    annotations = meta.get('annotations', {})
    need(annotations.get('prace.fleet/window-id') == intent['lease_id']
         and annotations.get('prace.fleet/window-phase') == ('opening' if intent['phase'] == 'opening' else 'closed'), 'overlay window')
    values = load_json_unique(overlay_spec(obj)['valuesContent'])
    actual = {}
    for name, node in values.get('nodesets', {}).items():
        actual[name] = node['partition']['configMap']['State']
    for name, part in values.get('partitions', {}).items():
        need(name not in actual, 'duplicate partition')
        actual[name] = part['configMap']['State']
    if 'controller' in values:
        mode = _controller_mode(values)
        need(mode in ('map', 'string'), 'overlay controller representation')
        if mode == 'map':
            native = values['controller']['extraConfMap'].get('PartitionName')
            need(native is not None, 'native partition')
            name, state = _parse_partition_line(native)
            need(name in actual, 'native partition')
            need(state == states[name], 'native partition state')
        else:
            parts, _, _ = _parse_extraconf(values['controller']['extraConf'])
            need(bool(parts), 'native partition missing in controller extraConf')
            for name, (_, state) in parts.items():
                need(name in actual, 'native partition')
                need(state == states[name], 'native partition state')
    need(actual == states, 'overlay partition membership/state')
    need(values.get('loginsets') == {'prace': {'replicas': replicas}}, 'overlay LoginSet replicas')
    return obj


def closed_values(values):
    """every partition INACTIVE and the LoginSet at zero, in place; returns the partition names"""
    names = []
    for name, n in values.get('nodesets', {}).items():
        n['partition']['configMap']['State'] = 'INACTIVE'; names.append(name)
    for name, n in values.get('partitions', {}).items():
        n['configMap']['State'] = 'INACTIVE'; names.append(name)
    need(set(values.get('loginsets', {})) == {'prace'}, 'overlay LoginSet membership')
    values['loginsets']['prace']['replicas'] = 0
    if 'controller' in values:
        mode = _controller_mode(values)
        need(mode in ('map', 'string'), 'overlay controller representation')
        if mode == 'map':
            line = values['controller']['extraConfMap']['PartitionName']
            _, state = _parse_partition_line(line)
            if state is None:
                values['controller']['extraConfMap']['PartitionName'] = line.rstrip() + ' State=INACTIVE'
            else:
                values['controller']['extraConfMap']['PartitionName'] = re.sub(r'(?<= )State=\S+', 'State=INACTIVE', line)
        else:
            raw = values['controller']['extraConf']
            parts, _, _ = _parse_extraconf(raw)
            need(bool(parts), 'native partition missing in controller extraConf')
            out_lines = []
            for ln in raw.splitlines():
                if ln.startswith('PartitionName='):
                    _, state = _parse_partition_line(ln[len('PartitionName='):])
                    if state is None:
                        ln = ln.rstrip() + ' State=INACTIVE'
                    else:
                        ln = re.sub(r'(?<= )State=\S+', 'State=INACTIVE', ln)
                out_lines.append(ln)
            values['controller']['extraConf'] = '\n'.join(out_lines) + ('\n' if raw.endswith('\n') else '')
    return names
