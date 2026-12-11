// SPDX-License-Identifier: MIT
#include "YogaUsbTransport.h"
#include "usb_msc.h"

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <kern/task.h>
#include <pexpert/pexpert.h>

extern "C" void yoga_bootlog_start(void);

namespace {
constexpr IOPhysicalAddress kRightXhciBase = 0x0a000000;
constexpr IOByteCount kRightXhciBytes = 0x8000;
constexpr IOByteCount kArenaBytes = 1024 * 1024;
constexpr uint32_t kSectorsPerBlock = 4096 / YOGA_USB_SECTOR_BYTES;

yoga_usb_msc storage;
IOBufferMemoryDescriptor *arena;
IOMemoryMap *registers;
IOLock *ioLock;
uint64_t firstSector;
uint64_t endSector;
bool storageReady;
bool busy;
uint64_t logSector;
uint32_t logBlocks;

bool claimBus()
{
    return !__atomic_exchange_n(&busy, true, __ATOMIC_ACQUIRE);
}

void releaseBus()
{
    __atomic_store_n(&busy, false, __ATOMIC_RELEASE);
}
}

extern "C" uint32_t xhci_rd32(uintptr_t address)
{
    return *reinterpret_cast<volatile uint32_t *>(address);
}

extern "C" void xhci_wr32(uintptr_t address, uint32_t value)
{
    *reinterpret_cast<volatile uint32_t *>(address) = value;
}

extern "C" uint64_t xhci_rd64(uintptr_t address)
{
    return *reinterpret_cast<volatile uint64_t *>(address);
}

extern "C" void xhci_wr64(uintptr_t address, uint64_t value)
{
    *reinterpret_cast<volatile uint64_t *>(address) = value;
}

extern "C" void xhci_delay_us(uint64_t us)
{
    if (us >= 1000) {
        IOSleep(static_cast<unsigned>(us / 1000));
        us %= 1000;
    }
    if (us) IODelay(static_cast<unsigned>(us));
}

extern "C" uint64_t xhci_now_us(void)
{
    uint64_t ticks;
    asm volatile("mrs %0, cntvct_el0" : "=r"(ticks));
    // Hamoa's 19.2 MHz architectural counter, independent of the CPU clock.
    return (ticks / 96) * 5 + (ticks % 96) * 5 / 96;
}

bool yogaUsbStart(const char **reason)
{
    if (storageReady) return true;
    uint64_t sectors = 0;
    if (!PE_parse_boot_argn("yoga-usb-root-lba", &firstSector, sizeof(firstSector)) ||
        !PE_parse_boot_argn("yoga-usb-root-sectors", &sectors, sizeof(sectors)) ||
        !firstSector || !sectors || (firstSector | sectors) % kSectorsPerBlock ||
        firstSector > UINT32_MAX || sectors > UINT32_MAX - firstSector) {
        *reason = "Yoga USB root extent missing or unaligned";
        return false;
    }
    endSector = firstSector + sectors;
    IODeviceMemory *mmio = IODeviceMemory::withRange(kRightXhciBase, kRightXhciBytes);
    if (mmio) {
        registers = mmio->map(kIOMapAnywhere | kIOMapInhibitCache);
        mmio->release();
    }
    if (!registers) {
        *reason = "Yoga right xHCI MMIO map failed";
        return false;
    }

    // The firmware leaves this controller's DMA domain available across EBS.
    // Keep one coherent physical arena pinned for the lifetime of the driver.
    arena = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task,
        static_cast<IOOptionBits>(kIODirectionInOut) | static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous) |
        static_cast<IOOptionBits>(kIOMapInhibitCache) | static_cast<IOOptionBits>(kIOMemoryMapperNone),
        kArenaBytes, YOGA_USB_READ_BYTES);
    if (!arena || arena->prepare() != kIOReturnSuccess) {
        *reason = "Yoga right xHCI DMA allocation failed";
        return false;
    }
    IOByteCount contiguous = 0;
    const uint64_t bus = arena->getPhysicalSegment(0, &contiguous, kIOMemoryMapperNone);
    ioLock = IOLockAlloc();
    if (!bus || bus % YOGA_USB_READ_BYTES || contiguous < kArenaBytes || !ioLock) {
        *reason = "Yoga right xHCI DMA arena is not contiguous and aligned";
        return false;
    }
    auto *memory = static_cast<uint8_t *>(arena->getBytesNoCopy());
    if (yoga_usb_msc_start(&storage, registers->getVirtualAddress(), memory, bus, kArenaBytes)) {
        printf("Yoga USB: xHCI init step %u, storage step %u\n", storage.controller.stats.init_step, storage.step);
        *reason = "Yoga right xHCI or USB mass storage initialization failed";
        return false;
    }
    if (endSector > storage.sectors) {
        *reason = "Yoga USB root extent exceeds the attached disk";
        return false;
    }
    storageReady = true;
    printf("Yoga USB: right xHCI ready, %u sectors, root [%llu, %llu)\n",
           storage.sectors, (unsigned long long)firstSector, (unsigned long long)endSector);
    yoga_bootlog_start();
    return true;
}

bool yogaUsbRootRange(uint64_t *first, uint64_t *last, const char **reason)
{
    if (!storageReady) {
        *reason = "Yoga USB root extent is unavailable";
        return false;
    }
    *first = firstSector / kSectorsPerBlock;
    *last = endSector / kSectorsPerBlock - 1;
    return true;
}

IOReturn yogaUsbRead4k(uint8_t lun, uint64_t lba, uint32_t blocks, void *buffer)
{
    const uint64_t sector = lba * kSectorsPerBlock;
    const uint64_t count = static_cast<uint64_t>(blocks) * kSectorsPerBlock;
    if (!storageReady || lun || !blocks || !buffer || lba > UINT32_MAX / kSectorsPerBlock ||
        sector < firstSector || sector >= endSector || count > endSector - sector) {
        return kIOReturnBadArgument;
    }
    IOLockLock(ioLock);
    if (!claimBus()) {
        IOLockUnlock(ioLock);
        return kIOReturnBusy;
    }
    IOReturn result = kIOReturnSuccess;
    auto *out = static_cast<uint8_t *>(buffer);
    for (uint64_t offset = 0; offset != count;) {
        constexpr uint32_t limit = YOGA_USB_READ_BYTES / YOGA_USB_SECTOR_BYTES;
        const uint32_t chunk = count - offset < limit ? static_cast<uint32_t>(count - offset) : limit;
        if (yoga_usb_msc_read(&storage, static_cast<uint32_t>(sector + offset), chunk)) {
            result = kIOReturnIOError;
            break;
        }
        const size_t bytes = chunk * YOGA_USB_SECTOR_BYTES;
        memcpy(out, storage.buffer, bytes);
        out += bytes;
        offset += chunk;
    }
    releaseBus();
    IOLockUnlock(ioLock);
    return result;
}

bool yogaUsbLogOpen(uint64_t lba, uint32_t blocks, const uint8_t identity[16])
{
    const uint64_t sectors = static_cast<uint64_t>(blocks) * kSectorsPerBlock;
    if (!storageReady || !lba || (lba % kSectorsPerBlock) || lba >= storage.sectors ||
        sectors > storage.sectors - lba || (lba < endSector && firstSector < lba + sectors)) return false;
    if (yoga_usb_msc_read(&storage, static_cast<uint32_t>(lba), kSectorsPerBlock)) return false;

    uint8_t header[28];
    const volatile uint8_t *dma = storage.buffer;
    for (unsigned i = 0; i < sizeof(header); ++i) header[i] = dma[i];
    if (memcmp(header, "YOGALOG1", 8) || memcmp(header + 8, identity, 16)) return false;
    uint32_t declaredBlocks;
    memcpy(&declaredBlocks, header + 24, sizeof(declaredBlocks));
    if (declaredBlocks != blocks) return false;
    logSector = lba;
    logBlocks = blocks;
    return true;
}

bool yogaUsbLogLock(bool panic)
{
    if (!logBlocks) return false;
    if (!panic) IOLockLock(ioLock);
    if (claimBus()) return true;
    if (!panic) IOLockUnlock(ioLock);
    return false;
}

void yogaUsbLogUnlock(bool panic)
{
    releaseBus();
    if (!panic) IOLockUnlock(ioLock);
}

bool yogaUsbLogRead(uint32_t block, uint8_t *bytes, uint32_t count)
{
    if (!count || block >= logBlocks || count > logBlocks - block || count > YOGA_USB_READ_BYTES / 4096 ||
        yoga_usb_msc_read(&storage, static_cast<uint32_t>(logSector + block * kSectorsPerBlock),
                          count * kSectorsPerBlock)) return false;
    memcpy(bytes, storage.buffer, count * 4096);
    return true;
}

bool yogaUsbLogWrite(uint32_t block, const uint8_t *bytes, uint32_t count)
{
    if (!block || !count || block >= logBlocks || count > logBlocks - block ||
        count > YOGA_USB_READ_BYTES / 4096) return false;
    memcpy(storage.buffer, bytes, count * 4096);
    return yoga_usb_msc_write(&storage, static_cast<uint32_t>(logSector + block * kSectorsPerBlock),
                              count * kSectorsPerBlock) == 0;
}

bool yogaUsbLogSync()
{
    return yoga_usb_msc_sync(&storage) == 0;
}
