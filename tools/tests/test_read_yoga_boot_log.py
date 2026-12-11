#!/usr/bin/env python3
import importlib.util
import io
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

TOOLS = Path(__file__).resolve().parents[1]
SCRIPT = TOOLS / 'read-yoga-boot-log.py'
spec = importlib.util.spec_from_file_location('read_yoga_boot_log', SCRIPT)
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)

SOURCE = (TOOLS.parent / 'package/yoga-usb/YogaBootLog.cpp').read_text()
_table = SOURCE[SOURCE.index('table[] = {'):]
TABLE = tuple(int(value, 16) for value in re.findall(r'0x[0-9a-f]{8}', _table[:_table.index('};')]))
assert len(TABLE) == 16, 'crcUpdate table not found in YogaBootLog.cpp'


def kernel_crc(data):
    crc = 0xffffffff
    for value in data:
        crc ^= value
        crc = (crc >> 4) ^ TABLE[crc & 15]
        crc = (crc >> 4) ^ TABLE[crc & 15]
    return crc ^ 0xffffffff


def container(*snapshots):
    raw = bytearray(reader.BLOCK + 2 * reader.SLOT)
    raw[:8] = b'YOGALOG1'
    struct.pack_into('<I', raw, 24, len(raw) // reader.BLOCK)
    for slot, seq, payload, panic, total in snapshots:
        offset = reader.BLOCK + slot * reader.SLOT
        struct.pack_into('<8sQQIIII', raw, offset, b'YOGASNP1', seq, total or len(payload), len(payload),
                         kernel_crc(payload), panic, 0)
        raw[offset + reader.BLOCK:offset + reader.BLOCK + len(payload)] = payload
    return raw


SELF_TEST = ((0, 10, b'ordinary', 0, None), (1, 11, b'panic', 1, None))


class ReadYogaBootLogTest(unittest.TestCase):
    def test_geometry_matches_the_kernel_writer(self):
        writer = {}
        for name, value in re.findall(r'constexpr unsigned (k\w+) = ([^;]+);', SOURCE):
            try:
                writer[name] = eval(value, {}, writer)
            except NameError:
                pass
        self.assertEqual(reader.BLOCK, writer['kBlockBytes'])
        self.assertEqual(reader.CAPACITY, writer['kLogBytes'])
        self.assertEqual(reader.BLOCK + 2 * reader.SLOT, writer['kFileBlocks'] * writer['kBlockBytes'])

    def test_kernel_crc_matches_zlib(self):
        for payload in (b'', b'123456789', bytes(range(256)) * 9):
            self.assertEqual(kernel_crc(payload), zlib.crc32(payload))

    def test_newest_sequence_wins_in_either_slot(self):
        for first, second in ((0, 1), (1, 0)):
            raw = container((first, 10, b'ordinary', 0, None), (second, 11, b'panic', 1, None))
            self.assertEqual(reader.read_log(raw), (11, 1, b'panic'))

    def test_corrupt_slot_is_skipped(self):
        raw = container(*SELF_TEST)
        raw[2 * reader.BLOCK + reader.SLOT] ^= 1
        diagnostics = io.StringIO()
        self.assertEqual(reader.read_log(raw, diagnostics), (10, 0, b'ordinary'))
        self.assertEqual(diagnostics.getvalue(), 'slot=0 seq=10 total=8 panic=0\nslot=1 seq=11 CRC mismatch\n')

    def test_overflow_marks_the_omitted_middle(self):
        half = reader.CAPACITY // 2
        raw = container((0, 1, b'A' * half + b'Z' * half, 0, reader.CAPACITY + 123))
        self.assertEqual(reader.read_log(raw), (1, 0, b'A' * half + b'\n[123 bytes omitted]\n' + b'Z' * half))

    def test_no_committed_slot_is_an_error(self):
        corrupt = container((0, 1, b'bad', 0, None))
        corrupt[2 * reader.BLOCK] ^= 1
        for raw in (container(), corrupt):
            with self.assertRaisesRegex(ValueError, 'No committed XNU logs'):
                reader.read_log(raw)

    def test_command_reports_both_slots(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'kernel-boot-log.bin'
            path.write_bytes(container(*SELF_TEST))
            result = subprocess.run([sys.executable, SCRIPT, path], capture_output=True, check=True)
        self.assertEqual(result.stdout, b'panic')
        self.assertEqual(result.stderr.decode(), 'slot=0 seq=10 total=8 panic=0\nslot=1 seq=11 total=5 panic=1\n'
                                                 'Snapshot 11, panic=1\n')


if __name__ == '__main__':
    unittest.main()
