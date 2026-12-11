#!/usr/bin/env python3
"""Assemble the USB root ESP bundle: UniXNU.efi, DarwinBoot.efi, the sealed kernel, its ADTs, root policies,
Data seed, unixnu.toml and the Windows deploy and restart scripts."""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import adt  # noqa: E402
import bundle_version  # noqa: E402


def platform_seed(explicit, unixnu_root):
    """The platform seed and its source, in UniXNU's order; the public development seed when none is configured."""
    if explicit is not None:
        return explicit, 'argument'
    if os.environ.get('UNIXNU_UNIQUE_CHIP_ID'):
        return os.environ['UNIXNU_UNIQUE_CHIP_ID'], 'environment'
    local = unixnu_root / 'unixnu.local.toml'
    if local.is_file():
        value = tomllib.loads(local.read_text(encoding='utf-8')).get('build', {}).get('unique_chip_id')
        if value is not None:
            return value, 'unixnu.local.toml'
    return adt.DEVELOPMENT_SEED, 'development'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--unixnu-root', required=True, type=Path)
    parser.add_argument('--device-root', required=True, type=Path)
    parser.add_argument('--unixnu-efi', required=True, type=Path)
    parser.add_argument('--darwinboot-efi', required=True, type=Path)
    parser.add_argument('--kernel', required=True, type=Path)
    parser.add_argument('--root-policies', required=True, type=Path)
    parser.add_argument('--data-seed', required=True, type=Path)
    parser.add_argument('--output-dir', required=True, type=Path)
    parser.add_argument('--unique-chip-id')
    parser.add_argument('--device-commit', help='device source commit, only where --device-root has no Git HEAD')
    parser.add_argument('--device-state', choices=('clean', 'dirty'))
    parser.add_argument('--core-commit', help='core source commit, only where --unixnu-root has no Git HEAD')
    parser.add_argument('--core-state', choices=('clean', 'dirty'))
    args = parser.parse_args()
    with args.kernel.open('rb') as kernel, args.root_policies.open('rb') as policies, args.data_seed.open('rb') as seed:
        mach_magic, cpu, _, kind = struct.unpack('<4I', kernel.read(16).ljust(16, b'\0'))
        if (mach_magic, cpu, kind) != (0xfeedfacf, 0x100000c, 12):
            parser.error('USB root requires the prelinked arm64 fileset')
        policy_header = struct.unpack('<8sQQQ', policies.read(32).ljust(32, b'\0'))
        if policy_header != (b'VROOTB01', 1, 3, args.root_policies.stat().st_size):
            parser.error('USB root requires a complete three-volume policy bundle')
        if seed.read(8) != b'DBRDISK1':
            parser.error('USB root requires a packed Data seed')

    unixnu_root = args.unixnu_root.resolve()
    seed, seed_source = platform_seed(args.unique_chip_id, unixnu_root)
    try:
        seed_value = int(seed, 16)
    except (TypeError, ValueError):
        seed_value = 0
    if not 0 < seed_value < 1 << 64:
        parser.error(f'The platform seed from {seed_source} must be a nonzero u64 hexadecimal string')
    if seed_source == 'development':
        print('Using the public development platform seed', file=sys.stderr)
    device_root = args.device_root.resolve()
    out_dir = args.output_dir.resolve()
    try:
        version_info = bundle_version.bundle_metadata(
            bundle_version.read_version(device_root),
            bundle_version.git_state(device_root, args.device_commit, args.device_state),
            bundle_version.git_state(unixnu_root, args.core_commit, args.core_state),
        )
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
    version = version_info['version']
    zip_path = out_dir / f'yoga-slim7x-esp-{version}.zip'
    if zip_path.exists():
        parser.error(f'{zip_path} already exists; commit the changes or bump VERSION')
    esp_dir = out_dir / 'esp'
    if out_dir.exists() and any(path.name.lower().startswith('identity.bin') for path in out_dir.rglob('*')):
        parser.error(f'{out_dir} holds a machine identity file; package into a build directory, not an ESP')
    if esp_dir.exists():
        shutil.rmtree(esp_dir)

    boot_dir = esp_dir / 'EFI/BOOT'
    payloads_dir = esp_dir / 'EFI/UniXNU/Payloads'
    boot_dir.mkdir(parents=True, exist_ok=True)
    payloads_dir.mkdir(parents=True, exist_ok=True)

    board_config, adt_bytes, v3_adt = adt.generate(unixnu_root, device_root, out_dir, seed)
    v3_adt_path = payloads_dir / 'kernel.macho.v3.adt'
    v3_adt_path.write_bytes(v3_adt)
    adt.check_v3(v3_adt)

    shutil.copy2(args.unixnu_efi, boot_dir / 'BOOTAA64.EFI')
    shutil.copy2(args.darwinboot_efi, payloads_dir / 'DarwinBoot.efi')

    payload_cfg, os_cfg = board_config['payload'], board_config['os']
    kernel_args = ' '.join(payload_cfg['kernel_args'])
    shutil.copy2(args.root_policies, payloads_dir / 'kernel.macho.vroot')
    shutil.copy2(args.data_seed, payloads_dir / 'scratch-data.img')
    seal_script = unixnu_root / 'scripts/seal-source-crypto-kernel.py'
    seal_env = dict(
        os.environ,
        UNIXNU_XNU_ARCH=os_cfg['arch'],
        UNIXNU_IOS_VERSION=os_cfg['ios_version'],
    )
    kernel_dst = payloads_dir / 'kernel.macho'
    shutil.copy2(args.kernel, kernel_dst)
    (payloads_dir / 'kernel.macho.adt').write_bytes(adt_bytes)
    subprocess.run([sys.executable, str(seal_script), str(kernel_dst), '--kernel-args', kernel_args], env=seal_env,
                   check=True)
    title = f"{payload_cfg['title']} {version}"
    unixnu_toml = (
        'version = 1\n'
        '[boot]\n'
        'timeout = 3\n'
        'default = "xnu"\n'
        '[kits]\n'
        'autoload = false\n'
        '[[driver]]\n'
        'path = "Payloads/DarwinBoot.efi"\n'
        '[[entry]]\n'
        'id = "xnu"\n'
        f'title = {json.dumps(title)}\n'
        'type = "xnu"\n'
        'path = "Payloads/kernel.macho"\n'
        'initrd = "Payloads/scratch-data.img"\n'
        f'args = {json.dumps(kernel_args)}\n'
        '[[entry]]\n'
        'id = "xnu-v3"\n'
        f'title = {json.dumps(title + " - V3 NVRAM and identity")}\n'
        'type = "xnu"\n'
        'path = "Payloads/kernel.macho"\n'
        'initrd = "Payloads/scratch-data.img"\n'
        f'args = {json.dumps(kernel_args + " yoga-nvram=v3")}\n'
        '[[entry]]\n'
        'id = "xnu-panic-test"\n'
        f'title = {json.dumps(title + " - USB panic self-test")}\n'
        'type = "xnu"\n'
        'path = "Payloads/kernel.macho"\n'
        'initrd = "Payloads/scratch-data.img"\n'
        f'args = {json.dumps(kernel_args + " yoga-panic-test=1")}\n'
        '[[entry]]\n'
        'id = "reset"\n'
        'title = "Restart"\n'
        'type = "action"\n'
        'action = "reset"\n'
    )
    (esp_dir / 'EFI/UniXNU/unixnu.toml').write_text(unixnu_toml)
    scripts = [out_dir / 'deploy-usb.ps1', out_dir / 'restart-to-macos.ps1']
    shutil.copy2(device_root / 'tools/deploy-usb-root.ps1', scripts[0])
    shutil.copy2(device_root / 'tools/restart-to-macos.ps1', scripts[1])
    files = sorted(p for p in [*scripts, *esp_dir.rglob('*')] if p.is_file())
    hashes = {}
    for path in files:
        with path.open('rb') as stream:
            hashes[path.relative_to(out_dir).as_posix()] = hashlib.file_digest(stream, 'sha256').hexdigest()
    manifest = {
        **version_info,
        'boot_args': kernel_args,
        'usb_root_extent_required': True,
        'identity': {
            'os_profile': board_config['board']['os_profile'],
            'model': board_config['adt']['root']['string']['model'],
            'ipsw': {key: board_config['ipsw'][key] for key in ('product', 'build', 'device_class', 'chip_id', 'board_id')},
            'seed_source': seed_source,
            'seed_sha256': hashlib.sha256(struct.pack('<Q', seed_value)).hexdigest(),
        },
        'files': {p.relative_to(out_dir).as_posix(): p.stat().st_size for p in files},
        'sha256': hashes,
    }
    manifest_path = out_dir / 'manifest.json'
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')

    with zipfile.ZipFile(zip_path, 'x', compression=zipfile.ZIP_DEFLATED) as zf:
        for path in [manifest_path, *files]:
            zf.write(path, path.relative_to(out_dir).as_posix())

    with zipfile.ZipFile(zip_path) as zf:
        for name, expected in hashes.items():
            with zf.open(name) as stream:
                actual = hashlib.file_digest(stream, 'sha256').hexdigest()
            if actual != expected:
                raise SystemExit(f'ESP archive hash mismatch: {name}')
        if zf.read('manifest.json') != manifest_path.read_bytes():
            raise SystemExit('ESP archive manifest mismatch')
    print(f'Verified {len(files)} files in {zip_path.name} ({zip_path.stat().st_size} bytes)')
    if version_info['dirty']:
        print(f'Bundle {version} was packed from uncommitted sources', file=sys.stderr)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__':
    main()
