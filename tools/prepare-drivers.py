#!/usr/bin/env python3
"""Patched copies of the core drivers the Yoga build changes, exported from the core's recorded submodule commits.

  tools/prepare-drivers.py --unixnu-root CORE --output DIR

Prints one --local-module=driver:NAME=PATH argument per line for every later unixnu command, so the core checkout
stays unmodified and the bundle version can record it as clean.
"""
import argparse
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

DEVICE = Path(__file__).resolve().parents[1]
DRIVERS = {
    'ArmCpu': DEVICE / 'patches/armcpu/hamoa-12-cpu.patch',
    'ArmDTPlatform': DEVICE / 'patches/armdtplatform/psci-halt-restart.patch',
    'DarwinBoot': None,
}


def git(*args, **kwargs):
    return subprocess.run(['git', *args], check=True, capture_output=True, **kwargs).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--unixnu-root', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path, help='directory for the copies, replaced on every run')
    args = parser.parse_args()
    core, output = args.unixnu_root.resolve(), args.output.resolve()
    modules = []
    for name, patch in DRIVERS.items():
        commit = git('-C', str(core), 'rev-parse', f'HEAD:drivers/{name}', text=True).strip()
        copy = output / name
        shutil.rmtree(copy, ignore_errors=True)
        copy.mkdir(parents=True)
        archive = git('-C', str(core / 'drivers' / name), 'archive', '--format=tar', commit)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(copy, filter='data')
        if patch:
            # The ceiling keeps git apply from treating an output directory inside a checkout as part of it.
            subprocess.run(['git', 'apply', str(patch)], cwd=copy, check=True,
                           env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(copy.parent)))
        else:
            subprocess.run([sys.executable, str(DEVICE / 'tools/patch-darwinboot-el2.py'), '--driver-dir', str(copy)],
                           check=True, stdout=sys.stderr)
        modules.append(f'--local-module=driver:{name}={copy}')
    print('\n'.join(modules))


if __name__ == '__main__':
    main()
