import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bundle_version as version


class BundleVersionTests(unittest.TestCase):
    def test_shared_samples(self):
        cases = json.loads(Path(__file__).with_name('bundle-version-cases.json').read_text())
        for expected, key in ((True, 'valid'), (False, 'invalid')):
            for value in cases[key]:
                with self.subTest(value=value):
                    self.assertEqual(version.is_bundle_version(value), expected)

    def test_version_file(self):
        self.assertEqual(version.parse_version_file('0.1.0\n'), '0.1.0')
        self.assertGreater(version.parse_version('0.10.0'), version.parse_version('0.9.9'))
        for value in ('0.1.0', '0.1.0\r\n', '0.1.0\n\n', 'v0.1.0\n', '0.01.0\n'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                version.parse_version_file(value)

    def test_metadata(self):
        for device_dirty in (False, True):
            for core_dirty in (False, True):
                info = version.bundle_metadata('0.1.0', ('a' * 40, device_dirty),
                                               ('b' * 40, core_dirty))
                self.assertEqual(info['manifest_version'], 1)
                self.assertEqual(info['device_commit'], 'a' * 40)
                self.assertEqual(info['core_commit'], 'b' * 40)
                self.assertEqual(info['device_dirty'], device_dirty)
                self.assertEqual(info['core_dirty'], core_dirty)
                self.assertEqual(info['dirty'], device_dirty or core_dirty)
                self.assertEqual(info['version'], '0.1.0+gaaaaaaa' +
                                 ('-dirty' if device_dirty or core_dirty else ''))

    def test_relevance(self):
        for path in ('new-directory/input', 'tools/pack-esp.py', 'tools/bundle_version.py',
                     'tools/deploy-usb-root.ps1', 'tools/restart-to-macos.ps1'):
            self.assertTrue(version.packaging_relevant(path), path)
        for path in ('README.md', 'docs/guide.txt', 'tools/tests/test_new.py',
                     '.github/workflows/ci.yml', 'porting.toml', 'VERSION',
                     'tools/host-check', 'tools/capture-yoga-cdc.ps1', 'tools/set-yoga-identity.ps1'):
            self.assertFalse(version.packaging_relevant(path), path)


class GitVersionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.git('init', '-q')
        self.git('config', 'user.name', 'Version test')
        self.git('config', 'user.email', 'version@example.invalid')
        self.write('VERSION', '0.1.0\n')
        self.write('input', 'original\n')
        self.write('.gitignore', 'out/\n')
        self.base = self.commit()

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.root), *args], check=True,
                              capture_output=True, text=True).stdout.strip()

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode('ascii'))

    def commit(self):
        self.git('add', '.')
        self.git('commit', '--no-gpg-sign', '-qm', 'test')
        return self.git('rev-parse', 'HEAD')

    def check(self, base=None):
        with contextlib.redirect_stdout(io.StringIO()):
            version.check(self.root, self.base if base is None else base)

    def test_git_state(self):
        self.assertEqual(version.git_state(self.root), (self.base, False))
        self.write('out/generated', 'ignored')
        self.write('tools/__pycache__/module.cpython-313.pyc', 'bytecode')
        self.assertEqual(version.git_state(self.root), (self.base, False))
        user = self.root.parent / (self.root.name + '-excludes')
        self.addCleanup(user.unlink)
        user.write_text('*.swp\n')
        self.git('config', 'core.excludesFile', str(user))
        self.write('input.swp', 'editor state')
        self.assertEqual(version.git_state(self.root), (self.base, False))
        self.write('input', 'tar-synced changes\n')
        self.assertEqual(version.git_state(self.root), (self.base, True))
        self.git('add', 'input')
        self.assertEqual(version.git_state(self.root), (self.base, True))
        self.git('restore', '--staged', '--worktree', 'input')
        self.write('untracked', 'new')
        self.assertEqual(version.git_state(self.root), (self.base, True))

    def test_no_checkout_and_no_git(self):
        child = self.root / 'synced'
        child.mkdir()
        with self.assertRaises(ValueError):
            version.git_state(child)
        self.assertEqual(version.git_state(child, 'a' * 40, 'dirty'), ('a' * 40, True))
        with patch.object(version.subprocess, 'run', side_effect=FileNotFoundError):
            self.assertEqual(version.git_state(child, 'a' * 40, 'clean'), ('a' * 40, False))
            with self.assertRaises(ValueError):
                version.git_state(child)

    def test_submodule_changes(self):
        module = Path(self.temp.name + '-module')
        self.addCleanup(subprocess.run, ['rm', '-rf', str(module)])
        module.mkdir()
        run = lambda *args, cwd=module: subprocess.run(['git', *args], cwd=cwd, check=True, capture_output=True)
        run('init', '-q')
        (module / 'driver.c').write_text('int x;\n')
        run('add', '.')
        run('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '--no-gpg-sign', '-qm', 'm')
        run('-c', 'protocol.file.allow=always', 'submodule', 'add', '-q', str(module), 'drivers/module', cwd=self.root)
        base = self.commit()
        self.assertEqual(version.git_state(self.root), (base, False))
        (self.root / 'drivers/module/__pycache__').mkdir()
        (self.root / 'drivers/module/__pycache__/x.pyc').write_text('bytecode')
        self.assertEqual(version.git_state(self.root), (base, False))
        (self.root / 'drivers/module/driver.c').write_text('int y;\n')
        self.assertEqual(version.git_state(self.root), (base, True))

    def test_unborn_checkout(self):
        child = self.root / 'empty'
        child.mkdir()
        subprocess.run(['git', '-C', str(child), 'init', '-q'], check=True)
        self.assertEqual(version.git_state(child, 'a' * 40, 'clean'), ('a' * 40, False))

    def test_explicit_provenance(self):
        for commit, state in ((self.base, None), (None, 'dirty'), ('abc', 'clean'),
                              ('A' * 40, 'clean'), (self.base, 'unknown'),
                              (self.base, 'clean')):
            with self.subTest(commit=commit, state=state), self.assertRaises(ValueError):
                version.git_state(self.root, commit, state)

    def test_bump_for_new_directory(self):
        self.write('new-directory/input', 'new')
        for value in ('0.1.0\n', '0.0.9\n'):
            self.write('VERSION', value)
            with self.assertRaises(ValueError):
                self.check()
        self.write('VERSION', '0.1.1\n')
        self.check()
        self.git('add', '.')
        self.check()
        self.commit()
        self.check()

    def test_ignored_changes(self):
        self.write('docs/new.txt', 'docs')
        self.write('tools/tests/new.py', 'test')
        self.write('porting.toml', 'record')
        self.commit()
        self.check()

    def test_delete_and_rename(self):
        (self.root / 'input').unlink()
        with self.assertRaises(ValueError):
            self.check()
        self.git('restore', 'input')
        (self.root / 'docs').mkdir()
        (self.root / 'input').rename(self.root / 'docs/input.md')
        self.git('add', '.')
        with self.assertRaises(ValueError):
            self.check()

    def test_first_version(self):
        self.git('rm', 'VERSION')
        base = self.commit()
        self.write('VERSION', '0.1.0\n')
        self.write('input', 'changed')
        self.check(base)

    def test_invalid_and_absent_base(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.check('missing-base')
        child = self.root / 'synced'
        child.mkdir()
        (child / 'VERSION').write_bytes(b'0.1.0\n')
        with contextlib.redirect_stdout(io.StringIO()) as output:
            version.check(child)
        self.assertIn('skipped', output.getvalue())


if __name__ == '__main__':
    unittest.main()
