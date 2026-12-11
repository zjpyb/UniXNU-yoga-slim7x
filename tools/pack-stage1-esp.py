#!/usr/bin/env python3
"""Assemble a Stage 1 FAT32 ESP bundle (UniXNU.efi, DarwinBoot.efi, kernel.macho, ADT, unixnu.toml)."""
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

DEPLOY_PS1 = r'''param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z]$')]
    [string]$DriveLetter,
    [string]$SourceEsp = (Join-Path $PSScriptRoot 'esp')
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -Path (Join-Path $SourceEsp 'EFI\BOOT\BOOTAA64.EFI'))) {
    throw "Missing EFI\BOOT\BOOTAA64.EFI under $SourceEsp"
}

$part = Get-Partition -DriveLetter $DriveLetter -ErrorAction SilentlyContinue
if (-not $part) {
    $vol = (mountvol "${DriveLetter}:\" /L 2>$null | Out-String).Trim()
    if ($vol) {
        $part = Get-Partition | Where-Object { $_.AccessPaths -contains $vol } | Select-Object -First 1
    }
}
if (-not $part) {
    throw "Cannot resolve partition for drive ${DriveLetter}:"
}
$disk = Get-Disk -Number $part.DiskNumber
$volume = Get-Volume -DriveLetter $DriveLetter
if ($disk.BusType -ne 'USB' -or $disk.IsBoot -or $disk.IsSystem -or
    $part.IsBoot -or $part.IsSystem -or $volume.FileSystem -ne 'FAT32' -or
    $part.GptType -ne '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}') {
    throw "Target ${DriveLetter}: must be a FAT32 EFI System Partition on an external USB drive."
}

$targetRoot = "${DriveLetter}:\"
Write-Host "Deploying Yoga Slim 7x Stage 1 ESP to $targetRoot (Disk $($part.DiskNumber): $($disk.FriendlyName), Bus=$($disk.BusType))..."
$sourceRoot = (Resolve-Path -LiteralPath $SourceEsp).ProviderPath.TrimEnd('\')
foreach ($source in Get-ChildItem -LiteralPath (Join-Path $sourceRoot 'EFI') -Recurse -File) {
    $relative = $source.FullName.Substring($sourceRoot.Length + 1)
    $target = Join-Path $targetRoot $relative
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force
    Copy-Item -LiteralPath $source.FullName -Destination $target -Force
    if ((Get-FileHash -LiteralPath $source.FullName).Hash -ne (Get-FileHash -LiteralPath $target).Hash) {
        throw "Readback hash mismatch for $relative"
    }
    Write-Host "Verified $relative"
}
Write-Host "Safely eject ${DriveLetter}: after verifying the bundle manifest."
'''

DEVELOPMENT_SEED = '0x1122334455667788'
NVRAM_V3_BANK = 0x10000
CHRP_NVRAM = ('nvram-bank-size', 'nvram-bank-count', 'nvram-current-bank', 'nvram-proxy-data')
IDENTITY_SLOTS = {'chosen': (('yoga-identity-mac', 6),), '': (('yoga-identity-serial', 11), ('yoga-identity-mlb', 18))}
IDENTITY_PROPERTIES = {'nvram-raw', 'mac-address-wifi0', 'serial-number', 'mlb-serial-number',
                       *(name for slots in IDENTITY_SLOTS.values() for name, _ in slots)}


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
    return DEVELOPMENT_SEED, 'development'


def decode_adt(data, offset=0, depth=0):
    if depth > 64:
        raise SystemExit('The generated ADT nests too deeply')
    properties, children = struct.unpack_from('<II', data, offset)
    offset += 8
    props = []
    for _ in range(properties):
        name, length = struct.unpack_from('<32sI', data, offset)
        value = data[offset + 36:offset + 36 + (length & 0x7fffffff)]
        if b'\0' not in name or len(value) != length & 0x7fffffff:
            raise SystemExit('The generated ADT has a malformed property')
        props.append([name.split(b'\0', 1)[0].decode(), length, value])
        offset += 36 + len(value) + (-len(value) % 4)
    nodes = []
    for _ in range(children):
        child, offset = decode_adt(data, offset, depth + 1)
        nodes.append(child)
    return (props, nodes), offset


def encode_adt(node):
    props, children = node
    data = struct.pack('<II', len(props), len(children))
    for name, length, value in props:
        data += struct.pack('<32sI', name.encode(), length) + value + bytes(-len(value) % 4)
    return data + b''.join(encode_adt(child) for child in children)


def v3_identity_adt(adt):
    """The ADT with an empty V3 NVRAM bank and the inert slots DarwinBoot fills from EFI/UniXNU/Identity.bin."""
    root, end = decode_adt(adt)
    if end != len(adt) or encode_adt(root) != adt:
        raise SystemExit('The generated ADT does not round-trip')
    chosen = [child[0] for child in root[1] if ['name', 7, b'chosen\0'] in child[0]]
    names = [prop[0] for prop in chosen[0]] if len(chosen) == 1 else []
    ecid = [prop[2] for prop in chosen[0] if prop[0] == 'unique-chip-id'] if names else []
    if (any(names.count(name) != 1 for name in CHRP_NVRAM) or len(ecid) != 1 or len(ecid[0]) != 8 or
            IDENTITY_PROPERTIES & {*names, *(prop[0] for prop in root[0])}):
        raise SystemExit('The generated ADT lacks the CHRP NVRAM proxy and seed the V3 identity tree replaces')
    bank = struct.pack('<IIIBBBBII', 0x4E565633, NVRAM_V3_BANK, 1, 0, 0, 1, 0, 0x4000, 0xC000)
    bank += b'\xff' * (NVRAM_V3_BANK - len(bank))
    v3 = [[name, len(value), value] for name, value in (
        ('nvram-bank-size', struct.pack('<I', NVRAM_V3_BANK)), ('nvram-bank-count', struct.pack('<I', 1)),
        ('nvram-current-bank', struct.pack('<I', 0)), ('nvram-raw', struct.pack('<I', 0)), ('nvram-proxy-data', bank))]
    first = min(names.index(name) for name in CHRP_NVRAM)
    kept = [prop for prop in chosen[0] if prop[0] not in CHRP_NVRAM]
    chosen[0][:] = kept[:first] + v3 + kept[first:]
    for node, slots in (('chosen', chosen[0]), ('', root[0])):
        slots += [[name, length, bytes(length)] for name, length in IDENTITY_SLOTS[node]]
    return encode_adt(root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--unixnu-root', required=True, type=Path)
    parser.add_argument('--device-root', required=True, type=Path)
    parser.add_argument('--unixnu-efi', required=True, type=Path)
    parser.add_argument('--darwinboot-efi', required=True, type=Path)
    parser.add_argument('--kernel', required=True, type=Path)
    parser.add_argument('--root-policies', type=Path)
    parser.add_argument('--data-seed', type=Path)
    parser.add_argument('--output-dir', required=True, type=Path)
    parser.add_argument('--unique-chip-id')
    args = parser.parse_args()
    usb_root = args.root_policies is not None
    if usb_root != (args.data_seed is not None):
        parser.error('--root-policies and --data-seed must be supplied together')
    if usb_root:
        with args.kernel.open('rb') as kernel, args.root_policies.open('rb') as policies, args.data_seed.open('rb') as seed:
            mach_magic, cpu, _, kind = struct.unpack('<4I', kernel.read(16))
            if (mach_magic, cpu, kind) != (0xfeedfacf, 0x100000c, 12):
                parser.error('USB root requires the prelinked arm64 fileset')
            if struct.unpack('<8sQQQ', policies.read(32)) != (b'VROOTB01', 1, 3, args.root_policies.stat().st_size):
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
    esp_dir = out_dir / 'esp'
    if out_dir.exists() and any(path.name.lower().startswith('identity.bin') for path in out_dir.rglob('*')):
        parser.error(f'{out_dir} holds a machine identity file; package into a build directory, not an ESP')
    if esp_dir.exists():
        shutil.rmtree(esp_dir)

    boot_dir = esp_dir / 'EFI/BOOT'
    payloads_dir = esp_dir / 'EFI/UniXNU/Payloads'
    boot_dir.mkdir(parents=True, exist_ok=True)
    payloads_dir.mkdir(parents=True, exist_ok=True)

    dts_path = device_root / 'dts/yoga_slim7x.dts'
    dtb_path = out_dir / 'yoga_slim7x.dtb'
    subprocess.run(
        ['dtc', '-q', '-I', 'dts', '-O', 'dtb', '-i', str(dts_path.parent), '-o', str(dtb_path), str(dts_path)],
        check=True,
    )

    status_json = subprocess.check_output(
        [sys.executable, str(unixnu_root / 'unixnu'), 'status', '-D', str(device_root), '--json'],
        text=True,
    )
    board_config = json.loads(status_json)['board']

    sys.path.insert(0, str(unixnu_root / 'scripts'))
    from unixnu import devicetree  # noqa: E402

    adt_bytes = devicetree.generate(dtb_path, board_config, unique_chip_id=seed,
                                   root_policies=usb_root, data=usb_root)
    v3_adt_path = payloads_dir / 'kernel.macho.v3.adt'
    v3_adt_path.write_bytes(v3_identity_adt(adt_bytes))
    subprocess.run([sys.executable, str(device_root / 'tools/darwinboot/check-v3-adt.py'), str(v3_adt_path)], check=True)

    shutil.copy2(args.unixnu_efi, boot_dir / 'BOOTAA64.EFI')
    shutil.copy2(args.darwinboot_efi, payloads_dir / 'DarwinBoot.efi')

    payload_cfg = board_config.get('payload', {})
    kernel_args = ' '.join(str(x) for x in payload_cfg.get('kernel_args', ['-v', 'serial=3', 'vc-text=1', 'timebase-hz=19200000', 'debug=0x14e']))
    if usb_root:
        kernel_args += ' native-source-storage=1 yoga-usb-root=1'
        shutil.copy2(args.root_policies, payloads_dir / 'kernel.macho.vroot')
        shutil.copy2(args.data_seed, payloads_dir / 'scratch-data.img')
    early_reset_args = f'yoga-early-reset=1 {kernel_args}'
    early_reset_kernel = 'kernel.early-reset.macho'
    reset_after = '_PE_init_platform'
    reset_delay = 4
    probe_script = unixnu_root / 'scripts/patch-xnu-entry-probe.py'
    font_root = device_root / 'tools/uefi-font'
    font = font_root / 'Silicon/Silicium/SiliciumPkg/Library/FrameBufferSerialPortLib/Font.h'
    if not font.is_file():
        raise SystemExit(f'Missing panic-screen font: {font}')
    probe_env = dict(os.environ, UNIXNU_UEFI=str(font_root))
    seal_script = unixnu_root / 'scripts/seal-source-crypto-kernel.py'
    seal_env = dict(
        os.environ,
        UNIXNU_XNU_ARCH='arm64e',
        UNIXNU_IOS_VERSION=str(board_config.get('os', {}).get('ios_version', '27.0')),
    )
    variants = (
        ('kernel.macho', kernel_args, ['--panic-screen', '--no-reset']),
        (early_reset_kernel, early_reset_args, ['--reset-after', reset_after, '--reset-delay', str(reset_delay)]),
    ) if not usb_root else (('kernel.macho', kernel_args, []),)
    for name, boot_args, probe_args in variants:
        kernel_dst = payloads_dir / name
        shutil.copy2(args.kernel, kernel_dst)
        (payloads_dir / f'{name}.adt').write_bytes(adt_bytes)
        if probe_args:
            subprocess.run(
                [sys.executable, str(probe_script), str(kernel_dst), *probe_args],
                env=probe_env,
                cwd=unixnu_root,
                check=True,
            )
        subprocess.run(
            [sys.executable, str(seal_script), str(kernel_dst), '--kernel-args', boot_args],
            env=seal_env,
            check=True,
        )
    title = payload_cfg.get('title', 'UniXNU macOS 27.3 (Yoga Slim 7x)')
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
        + ('initrd = "Payloads/scratch-data.img"\n' if usb_root else '') +
        f'args = {json.dumps(kernel_args)}\n'
        '[[entry]]\n'
        'id = "xnu-v3"\n'
        f'title = {json.dumps(title + " - V3 NVRAM and identity")}\n'
        'type = "xnu"\n'
        'path = "Payloads/kernel.macho"\n'
        + ('initrd = "Payloads/scratch-data.img"\n' if usb_root else '') +
        f'args = {json.dumps(kernel_args + " yoga-nvram=v3")}\n'
        + ('[[entry]]\n'
           'id = "xnu-panic-test"\n'
           f'title = {json.dumps(title + " - USB panic self-test")}\n'
           'type = "xnu"\n'
           'path = "Payloads/kernel.macho"\n'
           'initrd = "Payloads/scratch-data.img"\n'
           f'args = {json.dumps(kernel_args + " yoga-panic-test=1")}\n' if usb_root else '') +
        '[[entry]]\n'
        'id = "reset"\n'
        'title = "Restart"\n'
        'type = "action"\n'
        'action = "reset"\n'
    )
    (esp_dir / 'EFI/UniXNU/unixnu.toml').write_text(unixnu_toml)
    scripts = [out_dir / 'deploy-usb.ps1']
    if usb_root:
        shutil.copy2(device_root / 'tools/deploy-usb-root.ps1', scripts[0])
        scripts.append(out_dir / 'restart-to-macos.ps1')
        shutil.copy2(device_root / 'tools/restart-to-macos.ps1', scripts[1])
    else:
        scripts[0].write_text(DEPLOY_PS1)

    font_notice = out_dir / 'FONT-NOTICE.txt'
    notice = font.read_text(encoding='utf-8').split('**/', 1)[0].removeprefix('/**')
    font_notice.write_text(notice.strip('\n') + '\n', encoding='utf-8')
    files = sorted(p for p in [*scripts, font_notice, *esp_dir.rglob('*')] if p.is_file())
    hashes = {}
    for path in files:
        with path.open('rb') as stream:
            hashes[path.relative_to(out_dir).as_posix()] = hashlib.file_digest(stream, 'sha256').hexdigest()
    manifest = {
        'boot_args': kernel_args,
        'usb_root_extent_required': usb_root,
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
    if not usb_root:
        manifest['early_reset'] = {'after': reset_after, 'delay_seconds': reset_delay, 'boot_args': early_reset_args}
    manifest_path = out_dir / 'manifest.json'
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')

    artifact = 'yoga-slim7x-usb-root-esp' if usb_root else 'yoga-slim7x-stage1-esp'
    zip_path = out_dir / f'{artifact}.zip'
    with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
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
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__':
    main()
