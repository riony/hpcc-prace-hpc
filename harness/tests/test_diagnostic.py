"""Alice-only diagnostics retain honest labels and trace integrity gates."""
import importlib.util
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from harness.tests.test_syn_alice_workflow import SynAlice, ROOT
from harness.diagnostic import run_diagnostic, verify_diagnostic
from harness import diagnostic
from validation.adapters.prace_file_ops_helper import policy_sha256
from unittest.mock import Mock
import hashlib
from harness.evidence import package_run, verify_bundle
from harness.scenario import load_ssh
from validation.contracts import ContractError


class Diagnostic(unittest.TestCase):
    def setUp(self):
        SynAlice.setUp(self)
        config = json.loads(self.config.read_text())
        config['roles'] = {'actor':config['roles']['actor']}
        self.config.write_text(json.dumps(config))
        script = self.bin/'ssh'
        script.write_text(script.read_text().replace("alias=='prace-tracer' and os.environ.get('HS_MISSING_INVENTORY')", "os.environ.get('HS_MISSING_INVENTORY')"))

    def run_case(self, name='diag'):
        return run_diagnostic(self.root/name,name,self.config)

    def test_alice_only_two_jobs_pack_and_dashboard(self):
        m = self.run_case()
        self.assertEqual(m['slurm_job_ids'], ['8101','8102'])
        self.assertEqual(m['independent_verification'],'SKIPPED')
        calls = [json.loads(x) for x in self.calls.read_text().splitlines()]
        self.assertEqual({c['role'] for c in calls}, {'prace-actor'})
        self.assertFalse(any(c['operation'] in {'researcher-proof','output-proof'} for c in calls))
        self.assertFalse((self.fs/'runs/diag').exists())
        package_run(self.root/'diag',self.root/'bundle')
        self.assertEqual(verify_bundle(self.root/'bundle')['overall'],'UNVERIFIED')
        spec = importlib.util.spec_from_file_location('diagnostic_export',ROOT/'infra/tools/scenario-export.py')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        evidence = self.root/'evidence'; evidence.mkdir()
        folder, count = module.build(self.root/'bundle',evidence)
        self.assertEqual(count,28)
        self.assertIn('UNVERIFIED',json.loads((folder/'capture.json').read_text())['title'])
        self.assertIn('SKIPPED',(folder/'events.jsonl').read_text())
        # Rendered trust, through the dashboard's own reader: actor-collected snapshots and the
        # diagnostic's conclusion are actor-written (T3), never co-located (T2).
        run = module.check_with_dashboard(folder, str(folder.relative_to(evidence)))
        snapshots = [e for e in run['events'] if e['title'].startswith('tracer after action')]
        conclusion = [e for e in run['events'] if e['title'].startswith('Diagnostic:')]
        self.assertEqual(len(snapshots), 13); self.assertEqual(len(conclusion), 1)
        for e in snapshots + conclusion:
            self.assertEqual((e['src'], e['trust']), (['actor-collected'], 'actor-written'), e['title'])
        self.assertFalse([e['title'] for e in run['events'] if e['lane'] == 'fleet' and e['trust'] != 'actor-written'])

    def test_missing_snapshot_and_altered_pass_refused(self):
        self.run_case()
        root = self.root/'diag'
        result = json.loads((root/'result.json').read_text())
        result['overall'] = 'PASS'; (root/'result.json').write_text(json.dumps(result))
        with self.assertRaises(ContractError): verify_diagnostic(root)
        result['overall'] = 'UNVERIFIED'; (root/'result.json').write_text(json.dumps(result))
        next(root.glob('cluster-snapshot-*.json')).unlink()
        with self.assertRaises(OSError): package_run(root,self.root/'bad-bundle')

    def test_missing_inventory_live_failure_retained(self):
        with patch.dict(os.environ,{'HS_MISSING_INVENTORY':'1'}), self.assertRaises(ContractError): self.run_case('missing')
        root = self.root/'missing'
        self.assertEqual(json.loads((root/'run.json').read_text())['status'],'failed')
        self.assertIn('workspace-inventory-unavailable',(root/'events.jsonl').read_text())

    def test_portable_policy_roundtrip_uses_standard_bundle_and_sanitizer(self):
        policy = {'schema':'prace.helper-installation.v1', 'identity':'syn-alice', 'uid':30001,
                  'workspace_root':'/home/syn-alice/.prace-portable', 'source_revision':'a'*40}
        policy_file = self.root/'installation.json'; policy_file.write_text(json.dumps(policy))
        config = json.loads(self.config.read_text())
        config['roles']['actor']['remote_helper'] = '/home/syn-alice/.prace-helper/'+'a'*40+'/prace_file_ops_helper.py'
        self.config.write_text(json.dumps(config))
        script = self.bin/'ssh'
        code = script.read_text().replace('/home/syn-alice/.prace-researcher','/home/syn-alice/.prace-portable')
        code = code.replace("'uid':uid,", "'uid':30001,'installation_sha256':"+repr(policy_sha256(policy))+",")
        code = code.replace('/reviewed/helper rpc', config['roles']['actor']['remote_helper']+' rpc')
        script.write_text(code)
        with patch.object(diagnostic,'run_process',side_effect=[Mock(stdout=b'a'*40), Mock(stdout=b'')]):
            run_diagnostic(self.root/'portable','portable',self.config,policy_file)
        run = self.root/'portable'; bundle = self.root/'portable-bundle'
        package_run(run,bundle)
        self.assertEqual(verify_bundle(bundle)['installation_sha256'], policy_sha256(policy))
        self.assertEqual(json.loads((bundle/'installation.json').read_text()),policy)
        spec = importlib.util.spec_from_file_location('portable_export',ROOT/'infra/tools/scenario-export.py')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        evidence = self.root/'portable-evidence'; evidence.mkdir()
        folder, _ = module.build(bundle,evidence)
        mapped = module.check_with_dashboard(folder, '2026-10-08/portable')
        import prace_dash_common as common
        public_file = self.root/'public.json'
        common.publish(str(public_file), mapped, common.Scrubber({}, accounts={'synthetic':['syn-alice','syn-tracer','syn-observer']}))
        public = public_file.read_text()
        self.assertNotIn('syn-alice',public); self.assertNotIn('/home/',public)
        self.assertIn('UNVERIFIED',public)
        self.assertNotIn('separate observer',public)
        self.assertNotIn('reset, replay, observe',public)
        # Relocated archives need neither installation files on this PC nor SSH.
        policy_file.unlink(); self.config.unlink()
        moved = self.root/'relocated'; bundle.rename(moved)
        with patch.object(diagnostic,'ssh_adapter') as ssh:
            self.assertEqual(verify_bundle(moved)['overall'],'UNVERIFIED')
        ssh.assert_not_called()
        saved = json.loads((moved/'installation.json').read_text())
        saved['workspace_root']='/home/syn-alice/.prace-other'
        (moved/'installation.json').write_text(json.dumps(saved))
        self.reindex(moved)
        with self.assertRaises(ValueError): verify_bundle(moved)

    @staticmethod
    def reindex(bundle):
        # Model the original defect: a writer can regenerate all checksum metadata.
        from harness.evidence import checksum_text
        index = json.loads((bundle/'bundle.json').read_text())
        for entry in index['artifacts']:
            data=(bundle/entry['path']).read_bytes()
            entry.update(bytes=len(data),sha256=hashlib.sha256(data).hexdigest())
        (bundle/'bundle.json').write_text(json.dumps(index))
        (bundle/'SHA256SUMS').write_text(checksum_text(index['artifacts']))

    def test_reindexed_contradictory_pass_and_failed_status_are_rejected(self):
        self.run_case()
        bundle = self.root/'contradiction'; package_run(self.root/'diag',bundle)
        result = json.loads((bundle/'result.json').read_text())
        result['overall']='PASS'; result['independent_verification']='PASS'
        (bundle/'result.json').write_text(json.dumps(result)); self.reindex(bundle)
        with self.assertRaisesRegex(ValueError,'verdict altered'): verify_bundle(bundle)
        metadata = json.loads((bundle/'run.json').read_text()); metadata['status']='failed'
        (bundle/'run.json').write_text(json.dumps(metadata)); self.reindex(bundle)
        with self.assertRaises(ValueError): verify_bundle(bundle)

    def test_legacy_teammate_archive_cannot_enter_standard_export(self):
        self.run_case()
        run = self.root/'diag'; metadata=json.loads((run/'run.json').read_text())
        metadata['schema']='prace.teammate-diagnostic-run.v2'
        (run/'run.json').write_text(json.dumps(metadata))
        with self.assertRaisesRegex(ValueError,'unknown run format'):
            package_run(run,self.root/'legacy-bundle')

    def test_verified_config_still_requires_three_roles(self):
        with self.assertRaises(ContractError): load_ssh(self.config,'syn-alice')
        self.assertEqual(set(load_ssh(self.config,'syn-alice',diagnostic=True)['roles']),{'actor'})


if __name__ == '__main__': unittest.main()
