#!/usr/bin/env python3
"""The Yoga ADTs: the default tree from the device tree, its V3 identity variant, and the checks of the V3 tree
against the rules IONVRAMV3Handler (xnu f6217f8) and tools/darwinboot/YogaIdentity.h rely on.

  tools/adt.py [--applied] ADT    check a V3 tree, or with --applied the tree after DarwinBoot applied an identity
"""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import zlib

DEVELOPMENT_SEED = '0x1122334455667788'
BANK = 0x10000
GUID = '4d1ede0538c74a6a9cc64bcca8b38c14'
CHRP_NVRAM = ('nvram-bank-size', 'nvram-bank-count', 'nvram-current-bank', 'nvram-proxy-data')
# (node, slot, published property): length. DarwinBoot renames each filled slot to its published property.
SLOTS = {('chosen', 'yoga-identity-mac', 'mac-address-wifi0'): 6, ('', 'yoga-identity-serial', 'serial-number'): 11,
         ('', 'yoga-identity-mlb', 'mlb-serial-number'): 18}
IDENTITY_PROPERTIES = {name for key in SLOTS for name in key[1:]} | {'nvram-raw'}


def decode(data, offset=0, depth=0):
    """(properties, children) with properties as [name, raw length, value] in tree order."""
    if depth > 64:
        raise ValueError('ADT nests too deeply')
    count, children = struct.unpack_from('<II', data, offset)
    offset += 8
    props = []
    for _ in range(count):
        raw, length = struct.unpack_from('<32sI', data, offset)
        value = data[offset + 36:offset + 36 + (length & 0x7fffffff)]
        if b'\0' not in raw or len(value) != length & 0x7fffffff:
            raise ValueError('malformed ADT property')
        name = raw.split(b'\0', 1)[0].decode()
        if any(prop[0] == name for prop in props):
            raise ValueError(f'duplicate ADT property {name!r}')
        props.append([name, length, value])
        offset += 36 + len(value) + (-len(value) % 4)
    nodes = []
    for _ in range(children):
        child, offset = decode(data, offset, depth + 1)
        nodes.append(child)
    return (props, nodes), offset


def encode(node):
    props, children = node
    data = struct.pack('<II', len(props), len(children))
    for name, length, value in props:
        data += struct.pack('<32sI', name.encode(), length) + value + bytes(-len(value) % 4)
    return data + b''.join(encode(child) for child in children)


def tree(data):
    """The root and /chosen of a whole ADT, each as (properties as a dict, the node)."""
    try:
        root, end = decode(data)
    except struct.error:
        raise ValueError('truncated ADT') from None
    if end != len(data) or encode(root) != data:
        raise ValueError('ADT does not round-trip')
    chosen = [child for child in root[1] if ['name', 7, b'chosen\0'] in child[0]]
    if len(chosen) != 1:
        raise ValueError('ADT needs exactly one /chosen')
    return {name: ({prop[0]: prop[2] for prop in node[0]}, node) for name, node in (('', root), ('chosen', chosen[0]))}


def v3_identity(data):
    """The ADT with an empty V3 NVRAM bank and the inert slots DarwinBoot fills from EFI/UniXNU/Identity.bin."""
    nodes = tree(data)
    chosen = nodes['chosen'][1][0]
    names = [prop[0] for prop in chosen]
    if (any(names.count(name) != 1 for name in CHRP_NVRAM) or len(nodes['chosen'][0].get('unique-chip-id', b'')) != 8
            or IDENTITY_PROPERTIES & {*names, *nodes[''][0]}):
        raise ValueError('ADT lacks the CHRP NVRAM proxy and seed the V3 identity tree replaces')
    bank = struct.pack('<IIIBBBBII', 0x4E565633, BANK, 1, 0, 0, 1, 0, 0x4000, 0xC000)
    bank += b'\xff' * (BANK - len(bank))
    v3 = [[name, len(value), value] for name, value in (
        ('nvram-bank-size', struct.pack('<I', BANK)), ('nvram-bank-count', struct.pack('<I', 1)),
        ('nvram-current-bank', struct.pack('<I', 0)), ('nvram-raw', struct.pack('<I', 0)), ('nvram-proxy-data', bank))]
    first = min(names.index(name) for name in CHRP_NVRAM)
    kept = [prop for prop in chosen if prop[0] not in CHRP_NVRAM]
    chosen[:] = kept[:first] + v3 + kept[first:]
    for (node, slot, _), length in SLOTS.items():
        nodes[node][1][0].append([slot, length, bytes(length)])
    return encode(nodes[''][1])


def import_bank(bank):
    """Mirror IONVRAMV3Handler::unserializeImage/unserializeVariables; return the imported (guid, name) -> data."""
    sig, size, _, _, _, version, _, system, common = struct.unpack_from('<IIIBBBBII', bank)
    if sig != 0x4E565633 or version != 1 or size != len(bank) or system + common != size or common <= 24:
        raise ValueError('invalid store header')
    found, offset = {}, 24
    while offset + 36 < len(bank):
        header = bank[offset:offset + 36]
        if all(b in (0, 0xFF) for b in header):
            break
        start, state, _, _, name_size, data_size, guid, crc = struct.unpack('<HBBIII16sI', header)
        end = offset + 36 + name_size + data_size
        if start != 0x55AA or end > len(bank) or name_size == 0:
            raise ValueError(f'invalid variable header at {offset:#x}')
        name = bank[offset + 36:offset + 36 + name_size]
        value = bank[offset + 36 + name_size:end]
        if state != 0x7F or zlib.crc32(value) != crc or name[-1:] != b'\0':
            raise ValueError(f'variable at {offset:#x} would be skipped')
        found[(guid.hex(), name[:-1].decode())] = value
        offset = end
    if any(b != 0xFF for b in bank[offset:]):
        raise ValueError('bytes after the last variable are not erased')
    return found


def check_v3(data, applied=False):
    """Raise ValueError unless data is the packaged V3 tree, or with applied the tree after an identity was applied."""
    nodes = {node: props for node, (props, _) in tree(data).items()}
    chosen = nodes['chosen']
    if {key: chosen.get(key) for key in CHRP_NVRAM[:3] + ('nvram-raw',)} != {
            'nvram-bank-size': struct.pack('<I', BANK), 'nvram-bank-count': struct.pack('<I', 1),
            'nvram-current-bank': struct.pack('<I', 0), 'nvram-raw': struct.pack('<I', 0)}:
        raise ValueError('/chosen NVRAM bank properties differ from the V3 proxy contract')
    bank = chosen.get('nvram-proxy-data', b'')
    if len(bank) != BANK:
        raise ValueError('nvram-proxy-data must be one 64 KiB bank')
    variables = import_bank(bank)
    if len(chosen.get('unique-chip-id', b'')) != 8:
        raise ValueError('/chosen/unique-chip-id must be 8 bytes')
    if applied:
        values = {name: nodes[node].get(name) for (node, _, name) in SLOTS}
        if any(nodes[node].get(slot) is not None for node, slot, _ in SLOTS):
            raise ValueError('An applied identity leaves no slot behind')
        if any(value is None or len(value) != length for value, length in zip(values.values(), SLOTS.values())):
            raise ValueError('An applied identity publishes every identity property')
        if variables != {(GUID, 'MLB'): values['mlb-serial-number'][:17], (GUID, 'ROM'): values['mac-address-wifi0']}:
            raise ValueError('The V3 bank must hold exactly MLB and ROM matching the published properties')
        return
    if variables:
        raise ValueError('The packaged V3 bank must be empty')
    for (node, slot, name), length in SLOTS.items():
        if nodes[node].get(slot) != bytes(length) or name in nodes[node]:
            raise ValueError(f'/{node}/{slot} must be {length} zero bytes and /{node}/{name} must be absent')


def generate(unixnu_root, device_root, work, seed, storage):
    """(merged board, default ADT, V3 ADT); storage adds the root policy and Data handoff properties."""
    board = json.loads(subprocess.check_output(
        [sys.executable, str(unixnu_root / 'unixnu'), 'status', '-D', str(device_root), '--json'], text=True))['board']

    def device_path(value):
        if not value.startswith('device:'):
            raise ValueError(f'unsupported device tree path {value!r}')
        return str(device_root / value.removeprefix('device:'))

    spec = board['device_tree']
    dtb = work / 'hardware.dtb'
    includes = [arg for directory in spec.get('include_dirs', []) for arg in ('-i', device_path(directory))]
    subprocess.run(['dtc', '-q', '-I', 'dts', '-O', 'dtb', *includes, '-o', str(dtb), device_path(spec['source'])],
                   check=True)
    sys.path.insert(0, str(unixnu_root / 'scripts'))
    from unixnu import devicetree
    default = devicetree.generate(dtb, board, unique_chip_id=seed, root_policies=storage, data=storage)
    return board, default, v3_identity(default)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('adt', type=Path)
    parser.add_argument('--applied', action='store_true', help='the tree after DarwinBoot applied an identity')
    args = parser.parse_args()
    try:
        check_v3(args.adt.read_bytes(), args.applied)
    except ValueError as error:
        raise SystemExit(f'{args.adt}: {error}')
    print(f'Verified {"applied identity" if args.applied else "V3 identity"} ADT {args.adt.stat().st_size} bytes')


if __name__ == '__main__':
    main()
