"""Check the campaign checkout against its source revision.

The working tree and index must agree with the commit. Run Python with -B
in a fresh checkout and keep evidence and caches outside it.
"""
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys

from validation.contracts import require

# Delivery needs the pinned Ansible collections inside the checkout (infra/ansible.cfg).
PREREQUISITES = (b'infra/collections/ansible_collections/',)


def _env():
    # No inherited GIT_* variables, agents or tokens reach git.
    return {'PATH': os.defpath, 'HOME': str(Path.home()), 'LANG': 'C.UTF-8'}


def head(root):
    out = subprocess.check_output(['git', 'rev-parse', '--verify', 'HEAD^{commit}'], cwd=root, env=_env(),
                                  stderr=subprocess.DEVNULL)
    return out.decode().strip()


def verify(root, expected, prerequisites=PREREQUISITES):
    """HEAD, index and working-tree bytes must equal the pinned commit exactly.

    Independent of the operator's git configuration: untracked and ignored
    files are found by walking the checkout itself, file bytes, link targets
    and the executable bit are compared here rather than through status,
    filters, fsmonitor or index flags. Run the controller with `python3 -B`;
    bytecode caches inside the checkout are refused like any other untracked
    file. Caches under a bytecode cache prefix live outside the checkout and
    are still read under -B, so a set prefix is refused.
    """
    def git(*args):
        return subprocess.check_output(['git', '-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false',
                                        '-c', 'core.ignorecase=false', *args],
                                       cwd=root, env=_env(), stderr=subprocess.DEVNULL)
    require(getattr(sys, 'pycache_prefix', None) is None,
            'bytecode cache prefix set (PYTHONPYCACHEPREFIX or -X pycache_prefix); unset it')
    root = Path(root).resolve()
    require(Path(os.fsdecode(git('rev-parse', '--show-toplevel').rstrip(b'\n'))).resolve() == root
            and git('rev-parse', '--verify', 'HEAD^{commit}').decode().strip() == expected, 'clean source pin changed')
    def entries(raw, fields):
        rows = {}
        for row in raw.split(b'\0')[:-1]:
            meta, path = row.split(b'\t', 1); rows[path] = tuple(meta.split()[i] for i in fields)
        return rows
    tree = entries(git('ls-tree', '-r', '-z', '--full-tree', 'HEAD'), (0, 2))
    index = entries(git('ls-files', '-s', '-z'), (0, 1, 2))
    require(all(stage == b'0' for _, _, stage in index.values())
            and {p: v[:2] for p, v in index.items()} == tree, 'index differs from the pinned commit')
    for path, (mode, obj) in tree.items():
        target = os.path.join(os.fsencode(root), path)
        if mode == b'120000':
            data = os.readlink(target); require(stat.S_ISLNK(os.lstat(target).st_mode), 'tracked link changed')
            digest = hashlib.sha1(b'blob %d\0' % len(data) + data)
        else:
            require(mode in {b'100644', b'100755'}, 'unsupported tracked entry')
            fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as f:
                s = os.fstat(f.fileno())
                require(stat.S_ISREG(s.st_mode) and bool(s.st_mode & 0o100) == (mode == b'100755'), 'tracked mode changed')
                digest, size = hashlib.sha1(b'blob %d\0' % s.st_size), 0
                for block in iter(lambda: f.read(1024 * 1024), b''): digest.update(block); size += len(block)
                require(size == s.st_size, 'tracked file changed while hashing')
        require(digest.hexdigest().encode() == obj, 'tracked file differs from the pinned commit')
    # Every other entry, found by walking the checkout rather than through git's untracked
    # listing: that listing never reports a path with a `.git` component and follows
    # core.ignorecase. Only the top-level `.git` (directory, or a worktree's file) is skipped;
    # empty directories hold nothing to run and, as in git, are not reported.
    def walk(relative):
        with os.scandir(os.path.join(os.fsencode(root), relative)) as found:
            for entry in found:
                path = relative + b'/' + entry.name if relative else entry.name
                if path == b'.git': continue
                if not entry.is_dir(follow_symlinks=False): yield path
                elif not (path + b'/').startswith(prerequisites): yield from walk(path)
    require(all(p in tree or p.startswith(prerequisites) for p in walk(b'')),
            'untracked or ignored files in the pinned checkout')
