#!/usr/bin/env python3
"""The ESP bundle version: VERSION plus the device commit, the source state, and the manual bump check.

  tools/bundle_version.py check --device DIR [--base REVISION]
"""
import argparse
import fnmatch
import os
import re
import subprocess
import tempfile
from pathlib import Path

SEMVER = r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
BUNDLE_VERSION = SEMVER + r'\+g[0-9a-f]{7}(-dirty)?'
MANIFEST_VERSION = 1
# Paths that never reach the bundle; every other change needs a VERSION bump.
NON_PACKAGING = (
    '*.md', 'docs/**', 'tools/tests/**', '.github/**', '.gitignore', 'local.toml.example', 'porting.toml',
    'VERSION', 'tools/host-check', 'tools/capture-yoga-cdc.ps1', 'tools/collect-windows-inventory.ps1',
    'tools/read-yoga-boot-log.py', 'tools/set-yoga-identity.ps1',
)


def parse_version(value):
    if not isinstance(value, str) or re.fullmatch(SEMVER, value) is None:
        raise ValueError(f'{value!r} is not MAJOR.MINOR.PATCH without leading zeroes')
    return tuple(int(part) for part in value.split('.'))


def parse_version_file(text):
    if not text.endswith('\n'):
        raise ValueError('VERSION must end with one LF')
    parse_version(text[:-1])
    return text[:-1]


def read_version(root):
    return parse_version_file((Path(root) / 'VERSION').read_bytes().decode('ascii'))


def is_bundle_version(value):
    return isinstance(value, str) and re.fullmatch(BUNDLE_VERSION, value) is not None


def git(root, *args, check=True):
    return subprocess.run(['git', '-C', str(root), *args], check=check, capture_output=True, text=True)


def git_state(root, commit=None, state=None):
    """(commit, dirty) of the checkout at root; commit and state are required only where root has no Git HEAD."""
    root = Path(root).resolve()
    if (commit is None) != (state is None):
        raise ValueError('Pass the source commit and its clean|dirty state together')
    if commit is not None and (re.fullmatch(r'[0-9a-f]{40}', commit) is None or state not in ('clean', 'dirty')):
        raise ValueError('The source commit must be 40 lowercase hex digits and its state clean or dirty')
    try:
        top = git(root, 'rev-parse', '--show-toplevel', check=False)
    except FileNotFoundError:
        top = None
    if top and top.returncode == 0 and Path(top.stdout.strip()).resolve() == root:
        head = git(root, 'rev-parse', '--verify', 'HEAD^{commit}', check=False)
        if head.returncode == 0:
            if commit is not None:
                raise ValueError(f'{root} is a Git checkout; its commit and state are read, not passed')
            # Python bytecode caches that builds leave in core submodules are not source changes; keep the user's rules.
            configured = git(root, 'config', '--type=path', '--get', 'core.excludesFile', check=False).stdout.strip()
            user = Path(configured or Path(os.environ.get('XDG_CONFIG_HOME') or Path.home() / '.config') / 'git/ignore')
            with tempfile.NamedTemporaryFile('w', suffix='.gitignore') as excludes:
                excludes.write((user.read_text() + '\n' if user.is_file() else '') + '__pycache__/\n*.pyc\n')
                excludes.flush()
                status = git(root, '-c', f'core.excludesFile={excludes.name}', 'status', '--porcelain=v1',
                             '--untracked-files=normal', '--ignore-submodules=none')
            return head.stdout.strip(), bool(status.stdout)
    elif top and top.returncode != 0 and (root / '.git').exists():
        raise ValueError(top.stderr.strip())
    if commit is None:
        raise ValueError(f'{root} has no Git HEAD; pass its source commit and clean|dirty state')
    return commit, state == 'dirty'


def bundle_metadata(base_version, device, core):
    """The manifest's version fields for the device and core (commit, dirty) states."""
    parse_version(base_version)
    (device_commit, device_dirty), (core_commit, core_dirty) = device, core
    dirty = device_dirty or core_dirty
    return {
        'manifest_version': MANIFEST_VERSION,
        'version': f'{base_version}+g{device_commit[:7]}' + ('-dirty' if dirty else ''),
        'base_version': base_version,
        'device_commit': device_commit,
        'device_dirty': device_dirty,
        'core_commit': core_commit,
        'core_dirty': core_dirty,
        'dirty': dirty,
    }


def packaging_relevant(path):
    return not any(fnmatch.fnmatchcase(path, pattern) for pattern in NON_PACKAGING)


def check(root, base=None):
    """Validate VERSION and, against base, require a higher version when any packaging-relevant path changed."""
    root = Path(root).resolve()
    current = read_version(root)
    if not base:
        print('VERSION valid; no base revision, so the bump check is skipped')
        return
    base = git(root, 'rev-parse', '--verify', '--end-of-options', base + '^{commit}').stdout.strip()
    changed = git(root, 'diff', '--name-only', '-z', '--no-renames', base, '--').stdout
    changed += git(root, 'ls-files', '--others', '--exclude-standard', '-z').stdout
    if not any(packaging_relevant(path) for path in changed.split('\0') if path):
        return
    if not git(root, 'ls-tree', '--name-only', base, '--', 'VERSION').stdout:
        print(f'VERSION {current} introduced; the base has none')
        return
    previous = parse_version_file(git(root, 'show', base + ':VERSION').stdout)
    if parse_version(current) <= parse_version(previous):
        raise ValueError(f'Packaging changes since {base[:7]} need VERSION above {previous}; it is {current}. '
                         'Bump MINOR for boot arguments, USB media layout or manifest and deploy changes, '
                         'otherwise PATCH.')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    checker = commands.add_parser('check')
    checker.add_argument('--device', required=True, type=Path)
    checker.add_argument('--base')
    args = parser.parse_args()
    try:
        check(args.device, args.base)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'{getattr(error, "stderr", None) or error}\n'.lstrip())


if __name__ == '__main__':
    main()
