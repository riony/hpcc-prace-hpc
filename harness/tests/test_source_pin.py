"""Provenance checks in disposable Git fixtures."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from harness import source_pin


class SourcePin(unittest.TestCase):
    """A real temporary repository; the operator's git configuration cannot hide changes."""
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name).resolve() / 'checkout'; self.repo.mkdir()
        self.git('init', '-q')
        (self.repo / 'tool.py').write_text('print("pinned")\n')
        (self.repo / 'run.sh').write_text('#!/bin/sh\n'); os.chmod(self.repo / 'run.sh', 0o755)
        (self.repo / 'link').symlink_to('tool.py')
        (self.repo / '.gitignore').write_text('__pycache__/\n*.log\ninfra/collections/ansible_collections/\n')
        self.git('add', '-A'); self.git('commit', '-qm', 'pin')
        self.head = self.git('rev-parse', 'HEAD').strip()
        self.addCleanup(patch.stopall)
        patch.dict(os.environ, {}, clear=False).start(); os.environ.pop('PYTHONPYCACHEPREFIX', None)
        patch.object(sys, 'pycache_prefix', None, create=True).start()

    def git(self, *args):
        return subprocess.check_output(['git', '-c', 'user.name=Test Fixture', '-c', 'user.email=test@example.invalid',
                                        '-c', 'commit.gpgsign=false', *args], cwd=self.repo, text=True,
                                       stderr=subprocess.DEVNULL)

    def old_check_clean(self):
        # The previous source_pin: plain status, which follows the operator's configuration.
        return self.git('status', '--porcelain') == ''

    def assertRefused(self):
        with self.assertRaises((ValueError, OSError)): source_pin.verify(self.repo, self.head)

    def test_clean_pin_collections_prerequisite_and_git_environment(self):
        source_pin.verify(self.repo, self.head)
        posix = self.repo / 'infra/collections/ansible_collections/ansible/posix'
        posix.mkdir(parents=True); (posix / 'MANIFEST.json').write_text('{}')
        source_pin.verify(self.repo, self.head)
        with self.assertRaises(ValueError): source_pin.verify(self.repo, '0' * 40)
        other = self.repo.parent / 'other'; other.mkdir()
        subprocess.check_call(['git', 'init', '-q'], cwd=other)
        with patch.dict(os.environ, {'GIT_DIR': str(other / '.git'), 'GIT_WORK_TREE': str(other)}):
            source_pin.verify(self.repo, self.head)

    def test_untracked_file_refused_even_when_status_hides_it(self):
        self.git('config', 'status.showUntrackedFiles', 'no')
        (self.repo / 'extra.py').write_text('print("unpinned")\n')
        self.assertTrue(self.old_check_clean())
        self.assertRefused()

    def test_ignored_and_excluded_files_refused(self):
        exclude = self.repo.parent / 'operator-excludes'
        def info_exclude():
            (self.repo / '.git/info').mkdir(exist_ok=True)
            (self.repo / '.git/info/exclude').write_text('local.py\n')
        def global_exclude():
            exclude.write_text('global.py\n')
            self.git('config', 'core.excludesFile', str(exclude))
        cases = [('__pycache__/tool.cpython-312.pyc', None), ('notes.log', None),
                 ('local.py', info_exclude), ('global.py', global_exclude)]
        for name, configure in cases:
            with self.subTest(name):
                if configure: configure()
                path = self.repo / name; path.parent.mkdir(exist_ok=True); path.write_bytes(b'x')
                self.assertTrue(self.old_check_clean())
                self.assertRefused()
                path.unlink()

    def test_case_folded_and_dot_git_names_refused(self):
        # git's untracked listing follows core.ignorecase and never reports a path with a
        # `.git` component; the pin walks the checkout itself.
        self.git('config', 'core.ignorecase', 'true')
        cases = ['TOOL.py', 'Run.sh', 'a/.git/hook.py', 'b/.GIT/hook.py', 'c/.git', 'd/.git/config']
        for name in cases:
            with self.subTest(name):
                path = self.repo / name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(b'x')
                self.assertNotIn(name.encode(), subprocess.check_output(['git', 'ls-files', '--others', '-z'], cwd=self.repo))
                self.assertRefused()
                path.unlink()
        source_pin.verify(self.repo, self.head)

    def test_bytecode_cache_prefix_refused(self):
        # Caches under PYTHONPYCACHEPREFIX live outside the checkout and are still read under -B.
        with patch.object(sys, 'pycache_prefix', str(self.repo.parent / 'pycache'), create=True):
            with self.assertRaisesRegex(ValueError, 'bytecode cache prefix'): source_pin.verify(self.repo, self.head)
        source_pin.verify(self.repo, self.head)

    def test_modified_tracked_content_mode_link_or_index_refused(self):
        tool = self.repo / 'tool.py'
        tool.write_text('print("changed")\n')
        self.assertRefused()
        tool.write_text('print("pinned")\n'); source_pin.verify(self.repo, self.head)
        self.git('update-index', '--assume-unchanged', 'tool.py')
        tool.write_text('print("hidden!")\n')
        self.assertTrue(self.old_check_clean())
        self.assertRefused()
        tool.write_text('print("pinned")\n'); self.git('update-index', '--no-assume-unchanged', 'tool.py')
        self.git('config', 'core.fileMode', 'false'); os.chmod(self.repo / 'run.sh', 0o644)
        self.assertTrue(self.old_check_clean())
        self.assertRefused()
        os.chmod(self.repo / 'run.sh', 0o755); source_pin.verify(self.repo, self.head)
        (self.repo / 'link').unlink(); (self.repo / 'link').symlink_to('run.sh')
        self.assertRefused()
        (self.repo / 'link').unlink(); (self.repo / 'link').symlink_to('tool.py'); source_pin.verify(self.repo, self.head)
        (self.repo / 'staged.py').write_text('x\n'); self.git('add', 'staged.py')
        self.assertRefused()
        self.git('rm', '-q', '--cached', 'staged.py'); (self.repo / 'staged.py').unlink(); source_pin.verify(self.repo, self.head)
        tool.unlink()
        self.assertRefused()
