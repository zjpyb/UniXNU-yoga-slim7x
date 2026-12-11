#!/usr/bin/env python3
"""Sign the three pinned IPSW APFS windows into the root policies the kernel build embeds."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

WINDOWS = (('OS', 'OS'), ('SystemOS', 'Cryptex1,SystemOS'), ('App', 'Cryptex1,AppOS'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--unixnu-root', type=Path, required=True, help='configured UniXNU checkout')
    parser.add_argument('--output', type=Path, required=True, help='policy directory to create')
    args = parser.parse_args()
    core = args.unixnu_root.resolve()
    sys.path.insert(0, str(core / 'scripts'))
    from unixnu.ipsw import decrypt_aea

    unixnu = lambda *argv: subprocess.check_output([str(core / 'unixnu'), *argv], cwd=core, text=True)
    status = json.loads(unixnu('status', '--json'))
    pins, tree = status['board']['root'], Path(status['output']) / 'tree'
    windows = []
    for name, component in WINDOWS:
        image = Path(unixnu('ipsw', 'fetch', component).strip().splitlines()[-1]).resolve()
        if image.suffix == '.aea':
            image = decrypt_aea(image)
        key = name.lower()
        with image.open('rb') as data:
            if hashlib.file_digest(data, 'sha256').hexdigest() != pins[f'{key}_image_sha256']:
                raise SystemExit(f'{name}: IPSW image digest differs from the pinned OS profile')
        windows += ['--window', f'{name}={image}:{pins[f"{key}_volume_uuid"]}']

    output = args.output.resolve()
    subprocess.run([sys.executable, str(tree / 'scripts/make-root-policies.py'), '--tree', str(tree),
                    '--output', str(output), *windows], check=True)
    for name, _ in WINDOWS:
        manifest = tree / f'build/verified-root-{name}/manifest.bin'
        shutil.copyfile(manifest, output / name / manifest.name)


if __name__ == '__main__':
    main()
