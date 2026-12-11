#!/usr/bin/env python3
"""The Yoga ADTs: the default tree from the device tree and its V3 identity variant.

Run as a check, it builds both with the public development seed, applies a synthetic identity with
tools/darwinboot/identity-host and validates the results with check-v3-adt.py.
"""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
DEVELOPMENT_SEED = '0x1122334455667788'
NVRAM_V3_BANK = 0x10000
CHRP_NVRAM = ('nvram-bank-size', 'nvram-bank-count', 'nvram-current-bank', 'nvram-proxy-data')
IDENTITY_SLOTS = {'chosen': (('yoga-identity-mac', 6),), '': (('yoga-identity-serial', 11), ('yoga-identity-mlb', 18))}
IDENTITY_PROPERTIES = {'nvram-raw', 'mac-address-wifi0', 'serial-number', 'mlb-serial-number',
                       *(name for slots in IDENTITY_SLOTS.values() for name, _ in slots)}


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


def generate(unixnu_root, device_root, work, seed, storage):
    """(merged board, default ADT, V3 ADT); storage adds the root policy and Data handoff properties."""
    dts = device_root / 'dts/yoga_slim7x.dts'
    dtb = work / 'yoga_slim7x.dtb'
    subprocess.run(['dtc', '-q', '-I', 'dts', '-O', 'dtb', '-i', str(dts.parent), '-o', str(dtb), str(dts)], check=True)
    board = json.loads(subprocess.check_output(
        [sys.executable, str(unixnu_root / 'unixnu'), 'status', '-D', str(device_root), '--json'], text=True))['board']
    sys.path.insert(0, str(unixnu_root / 'scripts'))
    from unixnu import devicetree
    default = devicetree.generate(dtb, board, unique_chip_id=seed, root_policies=storage, data=storage)
    return board, default, v3_identity_adt(default)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('unixnu_root', type=Path)
    parser.add_argument('identity_host', type=Path, help='built tools/darwinboot/identity-host.c')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        _, default, v3 = generate(args.unixnu_root.resolve(), HERE.parents[1], work, DEVELOPMENT_SEED, True)
        (work / 'default.adt').write_bytes(default)
        (work / 'v3.adt').write_bytes(v3)
        check = [sys.executable, str(HERE / 'check-v3-adt.py')]
        subprocess.run([*check, str(work / 'v3.adt')], check=True)
        subprocess.run([str(args.identity_host.resolve()), str(work / 'default.adt'), str(work / 'v3.adt'),
                        str(work / 'applied.adt')], check=True)
        subprocess.run([*check, '--applied', str(work / 'applied.adt')], check=True)


if __name__ == '__main__':
    main()
