#!/usr/bin/env python3
"""Extract the newest verified XNU console snapshot from the Yoga USB log file."""
import argparse
from pathlib import Path
import struct
import sys
import zlib


BLOCK = 4096
CAPACITY = 2 * 1024 * 1024
SLOT = BLOCK + CAPACITY


def read_log(raw, diagnostics=None):
    if (len(raw) != BLOCK + 2 * SLOT or raw[:8] != b'YOGALOG1' or
            struct.unpack_from('<I', raw, 24)[0] != len(raw) // BLOCK):
        raise ValueError('Invalid Yoga USB log container')
    snapshots = []
    for slot, offset in enumerate((BLOCK, BLOCK + SLOT)):
        magic, seq, total, size, crc, panic, reserved = struct.unpack_from('<8sQQIIII', raw, offset)
        if (magic != b'YOGASNP1' or seq == 0 or not 0 < size <= CAPACITY or
                size != min(total, CAPACITY) or panic not in (0, 1) or reserved != 0):
            continue
        payload = raw[offset + BLOCK:offset + BLOCK + size]
        valid = zlib.crc32(payload) == crc
        if valid:
            snapshots.append((seq, total, panic, payload))
        if diagnostics is not None:
            detail = f'total={total} panic={panic}' if valid else 'CRC mismatch'
            print(f'slot={slot} seq={seq} {detail}', file=diagnostics)
    if not snapshots:
        raise ValueError('No committed XNU logs in this container')
    seq, total, panic, payload = max(snapshots, key=lambda snap: snap[0])
    if total > len(payload):
        middle = CAPACITY // 2
        omitted = f'\n[{total - len(payload)} bytes omitted]\n'.encode()
        payload = payload[:middle] + omitted + payload[middle:]
    return seq, panic, payload.replace(b'\0', b'')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    args = parser.parse_args()
    try:
        seq, panic, payload = read_log(args.log.read_bytes(), sys.stderr)
    except (OSError, ValueError) as error:
        parser.exit(1, f'{error}\n')
    print(f'Snapshot {seq}, panic={panic}', file=sys.stderr)
    sys.stdout.buffer.write(payload)


if __name__ == '__main__':
    main()
