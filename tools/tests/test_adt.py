#!/usr/bin/env python3
"""The default and V3 identity ADTs from the device tree, checked with a synthetic identity.

Needs UNIXNU_ROOT, a UniXNU checkout, and a C compiler; tools/host-check sets both up.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import adt  # noqa: E402

SANITIZE = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined', '-fno-sanitize-recover=all']


class AdtTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = Path(tempfile.mkdtemp())
        cls.host = cls.work / 'identity-host'
        subprocess.run(['cc', *SANITIZE, '-I', str(TOOLS / 'darwinboot'), '-o', str(cls.host),
                        str(Path(__file__).with_name('identity-host.c'))], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.work)

    def test_identity_host(self):
        subprocess.run([str(self.host)], check=True, capture_output=True)

    def test_default_and_v3_trees(self):
        core = os.environ.get('UNIXNU_ROOT')
        if not core:
            self.skipTest('set UNIXNU_ROOT to a UniXNU checkout')
        _, default, v3 = adt.generate(Path(core).resolve(), TOOLS.parent, self.work, adt.DEVELOPMENT_SEED, True)
        paths = [self.work / name for name in ('default.adt', 'v3.adt', 'applied.adt')]
        paths[0].write_bytes(default)
        paths[1].write_bytes(v3)
        adt.check_v3(v3)
        subprocess.run([str(self.host), *map(str, paths)], check=True, capture_output=True)
        adt.check_v3(paths[2].read_bytes(), applied=True)

    def test_rejects_malformed_trees(self):
        core = os.environ.get('UNIXNU_ROOT')
        if not core:
            self.skipTest('set UNIXNU_ROOT to a UniXNU checkout')
        _, default, v3 = adt.generate(Path(core).resolve(), TOOLS.parent, self.work, adt.DEVELOPMENT_SEED, True)
        for data in (v3[:-4], v3 + bytes(4), default):
            with self.assertRaises(ValueError):
                adt.check_v3(data)
        with self.assertRaises(ValueError):
            adt.v3_identity(v3)
        (props, _), _ = adt.decode(default)
        duplicate = adt.encode(([*props, props[0]], adt.decode(default)[0][1]))
        with self.assertRaises(ValueError):
            adt.decode(duplicate)


if __name__ == '__main__':
    unittest.main()
