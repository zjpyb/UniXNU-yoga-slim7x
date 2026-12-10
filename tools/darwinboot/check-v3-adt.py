#!/usr/bin/env python3
"""Check a V3 identity ADT against the rules IONVRAMV3Handler (xnu f6217f8) and YogaIdentity.h rely on."""
import argparse
import struct
import sys
import zlib
from pathlib import Path

BANK = 0x10000
GUID = '4d1ede0538c74a6a9cc64bcca8b38c14'
SLOTS = {('chosen', 'yoga-identity-mac', 'mac-address-wifi0'): 6, ('', 'yoga-identity-serial', 'serial-number'): 11,
         ('', 'yoga-identity-mlb', 'mlb-serial-number'): 18}


def parse(data, offset=0, depth=0):
    if depth > 64:
        raise ValueError('tree too deep')
    count, children = struct.unpack_from('<II', data, offset)
    offset += 8
    props = {}
    for _ in range(count):
        raw, length = struct.unpack_from('<32sI', data, offset)
        name = raw.split(b'\0', 1)[0].decode()
        length &= 0x7fffffff
        value = data[offset + 36:offset + 36 + length]
        if len(value) != length or name in props:
            raise ValueError(f'bad property {name!r}')
        props[name] = value
        offset += 36 + length + (-length % 4)
    nodes = []
    for _ in range(children):
        child, offset = parse(data, offset, depth + 1)
        nodes.append(child)
    return (props, nodes), offset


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
        data = bank[offset + 36 + name_size:end]
        if state != 0x7F or zlib.crc32(data) != crc or name[-1:] != b'\0':
            raise ValueError(f'variable at {offset:#x} would be skipped')
        found[(guid.hex(), name[:-1].decode())] = data
        offset = end
    if any(b != 0xFF for b in bank[offset:]):
        raise ValueError('bytes after the last variable are not erased')
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('adt', type=Path)
    parser.add_argument('--applied', action='store_true', help='the tree after DarwinBoot applied an identity')
    args = parser.parse_args()
    data = args.adt.read_bytes()
    (root, children), end = parse(data)
    if end != len(data):
        raise SystemExit('ADT has trailing bytes')
    chosen = [c for c in children if c[0].get('name') == b'chosen\0']
    if len(chosen) != 1:
        raise SystemExit('ADT needs exactly one /chosen')
    nodes = {'': root, 'chosen': chosen[0][0]}
    u32 = {key: nodes['chosen'].get(key) for key in ('nvram-bank-size', 'nvram-bank-count', 'nvram-current-bank', 'nvram-raw')}
    if u32 != {'nvram-bank-size': struct.pack('<I', BANK), 'nvram-bank-count': struct.pack('<I', 1),
               'nvram-current-bank': struct.pack('<I', 0), 'nvram-raw': struct.pack('<I', 0)}:
        raise SystemExit('/chosen NVRAM bank properties differ from the V3 proxy contract')
    bank = nodes['chosen'].get('nvram-proxy-data', b'')
    if len(bank) != BANK:
        raise SystemExit('nvram-proxy-data must be one 64 KiB bank')
    try:
        variables = import_bank(bank)
    except ValueError as error:
        raise SystemExit(f'nvram-proxy-data: {error}')
    if len(nodes['chosen'].get('unique-chip-id', b'')) != 8:
        raise SystemExit('/chosen/unique-chip-id must be 8 bytes')
    if args.applied:
        values = {name: nodes[node].get(name) for (node, _, name), _ in SLOTS.items()}
        if any(nodes[node].get(slot) is not None for node, slot, _ in SLOTS):
            raise SystemExit('An applied identity leaves no slot behind')
        if any(value is None or len(value) != length for value, length in zip(values.values(), SLOTS.values())):
            raise SystemExit('An applied identity publishes every identity property')
        if variables != {(GUID, 'MLB'): values['mlb-serial-number'][:17], (GUID, 'ROM'): values['mac-address-wifi0']}:
            raise SystemExit('The V3 bank must hold exactly MLB and ROM matching the published properties')
        print(f'Verified applied identity ADT {len(data)} bytes')
        return
    if variables:
        raise SystemExit('The packaged V3 bank must be empty')
    for (node, slot, name), length in SLOTS.items():
        if nodes[node].get(slot) != bytes(length) or name in nodes[node]:
            raise SystemExit(f'/{node}/{slot} must be {length} zero bytes and /{node}/{name} must be absent')
    print(f'Verified V3 identity ADT {len(data)} bytes')


if __name__ == '__main__':
    sys.exit(main())
