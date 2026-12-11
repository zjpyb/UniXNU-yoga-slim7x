#!/usr/bin/env python3
"""Compile the kernel link stubs the Yoga Slim 7x kernel needs."""
import json
import subprocess
from pathlib import Path

from kernel_target import TRIPLE, check_object

ROOT = Path(__file__).resolve().parents[1]
RECIPE = ROOT / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
OUT = ROOT / 'build/yoga-kernel-stubs'

STUB_SOURCE = """#include <stdint.h>

extern "C" {

/* ArmCpu writes &armcpuPlatformSleep when sleep=1; this provides the global slot. */
void (*arm64_platform_sleep_hook)(int boot_cpu) = 0;

/* macos-droidvm-k27-parity.patch checks if native_exit_trace is non-null on exit(). */
void native_exit_trace(int pid, const char *name, int status) {
    (void)pid;
    (void)name;
    (void)status;
}

}
"""


def main():
    if not RECIPE.is_file():
        raise SystemExit(f'Missing XNU compile recipe: {RECIPE}')
    record = json.loads(RECIPE.read_text().strip().rstrip(','))
    OUT.mkdir(parents=True, exist_ok=True)
    source = OUT / 'kernel_stubs.cpp'
    destination = OUT / 'kernel_stubs.o'
    source.write_text(STUB_SOURCE)

    arguments = record['arguments']
    command = []
    index = 0
    while index < len(arguments):
        value = arguments[index]
        if value == record['file']:
            command.append(str(source))
        elif value == '-o':
            command.extend(['-o', str(destination)])
            index += 1
        elif value in ('-MF', '-MT'):
            index += 1
        elif value in ('-MMD', '-MD'):
            pass
        elif value == '-Xclang' and index + 1 < len(arguments) and arguments[index + 1].startswith('-W'):
            index += 1
        elif not value.startswith('-W'):
            command.append(value)
        index += 1

    command.extend(['-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter'])
    (OUT / 'compile-command.json').write_text(json.dumps(command, indent=2) + '\n')
    result = subprocess.run(command, cwd=record['directory'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    (OUT / 'compile.log').write_text(result.stdout)
    if result.returncode:
        raise SystemExit(result.stdout[-3500:])

    check_object(destination.read_bytes(), 'YogaKernelStubs')
    archive = OUT / 'libYogaKernelStubs.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), str(destination)], check=True)
    subprocess.run(['xcrun', 'nm', '-g', str(archive)], check=True)
    print(f'YogaKernelStubs: built {archive} ({TRIPLE})')


if __name__ == '__main__':
    main()
