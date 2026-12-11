// SPDX-License-Identifier: MIT
#include "YogaUsbTransport.h"
#include "usb_msc.h"

#include <IOKit/IOLib.h>
#include <kern/debug.h>
#include <kern/thread.h>
#include <pexpert/pexpert.h>

extern "C" void yoga_boot_stage(const char *stage);

namespace {
constexpr unsigned kBlockBytes = 4096;
constexpr unsigned kEarlyBytes = 256 * 1024;
constexpr unsigned kHalfBytes = 1024 * 1024;
constexpr unsigned kLogBytes = 2 * kHalfBytes;
constexpr unsigned kSlotBlocks = 1 + kLogBytes / kBlockBytes;
constexpr unsigned kFileBlocks = 1 + 2 * kSlotBlocks;
constexpr unsigned kChunkBytes = YOGA_USB_READ_BYTES;

struct Snapshot {
    char magic[8];
    uint64_t sequence;
    uint64_t total;
    uint32_t bytes;
    uint32_t crc;
    uint32_t panic;
    uint32_t reserved;
};
static_assert(sizeof(Snapshot) == 40, "USB log snapshot header size changed");

uint8_t earlyCapture[kEarlyBytes];
uint8_t *captureTail;
uint8_t *transfer;
uint64_t total;
uint64_t earlyDropped;
uint64_t nextSequence = 1;
uint64_t lastSaved;
bool ready;

int hexDigit(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;
}

uint32_t crcUpdate(uint32_t crc, const uint8_t *data, size_t size)
{
    static constexpr uint32_t table[] = {
        0x00000000, 0x1db71064, 0x3b6e20c8, 0x26d930ac,
        0x76dc4190, 0x6b6b51f4, 0x4db26158, 0x5005713c,
        0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c,
        0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c,
    };
    for (size_t i = 0; i < size; ++i) {
        crc ^= data[i];
        crc = (crc >> 4) ^ table[crc & 15];
        crc = (crc >> 4) ^ table[crc & 15];
    }
    return crc;
}

bool save(bool panic)
{
    if (!__atomic_load_n(&ready, __ATOMIC_ACQUIRE) || !yogaUsbLogLock(panic)) return false;
    const uint64_t end = __atomic_load_n(&total, __ATOMIC_ACQUIRE);
    const uint32_t bytes = end > kLogBytes ? kLogBytes : static_cast<uint32_t>(end);
    const uint64_t skipped = end - bytes;
    const uint32_t slot = 1 + ((nextSequence - 1) & 1) * kSlotBlocks;
    const uint64_t deadline = xhci_now_us() + 2000000;
    uint32_t crc = UINT32_MAX;
    bool complete = bytes && (panic || end != lastSaved);

    for (uint32_t offset = 0; complete && offset < bytes; offset += kChunkBytes) {
        const uint32_t count = bytes - offset < kChunkBytes ? bytes - offset : kChunkBytes;
        const uint32_t blocks = (count + kBlockBytes - 1) / kBlockBytes;
        for (uint32_t i = 0; i < count; ++i) {
            const uint32_t output = offset + i;
            const uint64_t index = output < kHalfBytes ? output : output + skipped;
            const uint32_t at = index < kHalfBytes ? static_cast<uint32_t>(index) :
                                kHalfBytes + (index - kHalfBytes) % kHalfBytes;
            const uint8_t *source = at < kEarlyBytes ? earlyCapture + at :
                                    captureTail + at - kEarlyBytes;
            transfer[i] = __atomic_load_n(source, __ATOMIC_RELAXED);
        }
        memset(transfer + count, 0, blocks * kBlockBytes - count);
        crc = crcUpdate(crc, transfer, count);
        complete = xhci_now_us() < deadline &&
                   yogaUsbLogWrite(slot + 1 + offset / kBlockBytes, transfer, blocks);
    }
    bool committed = false;
    if (complete) {
        Snapshot snapshot = {{'Y','O','G','A','S','N','P','1'}, nextSequence, end,
                             bytes, ~crc, static_cast<uint32_t>(panic), 0};
        memset(transfer, 0, kBlockBytes);
        memcpy(transfer, &snapshot, sizeof(snapshot));
        if (yogaUsbLogSync() && yogaUsbLogWrite(slot, transfer, 1) && yogaUsbLogSync()) {
            lastSaved = end;
            ++nextSequence;
            committed = true;
        }
    }
    yogaUsbLogUnlock(panic);
    return committed;
}

bool validSnapshot(uint32_t slot, const Snapshot &old)
{
    if (memcmp(old.magic, "YOGASNP1", 8) || !old.sequence || old.sequence == UINT64_MAX ||
        !old.bytes || old.bytes > kLogBytes || old.bytes > old.total) return false;
    uint32_t crc = UINT32_MAX;
    for (uint32_t offset = 0; offset < old.bytes; offset += kChunkBytes) {
        const uint32_t bytes = old.bytes - offset < kChunkBytes ? old.bytes - offset : kChunkBytes;
        if (!yogaUsbLogRead(slot + 1 + offset / kBlockBytes, transfer, (bytes + kBlockBytes - 1) / kBlockBytes)) {
            return false;
        }
        crc = crcUpdate(crc, transfer, bytes);
    }
    return ~crc == old.crc;
}

void worker(void *, wait_result_t)
{
    for (;;) {
        save(false);
        IOSleep(2000);
    }
}
}

extern "C" void yoga_bootlog_putc(char value)
{
    if (!value || value == '\r') return;
    const uint64_t index = __atomic_fetch_add(&total, 1, __ATOMIC_RELAXED);
    const uint32_t at = index < kHalfBytes ? static_cast<uint32_t>(index) :
                        kHalfBytes + (index - kHalfBytes) % kHalfBytes;
    uint8_t *destination = at < kEarlyBytes ? earlyCapture + at : nullptr;
    if (!destination) {
        uint8_t *tail = __atomic_load_n(&captureTail, __ATOMIC_ACQUIRE);
        if (tail) destination = tail + at - kEarlyBytes;
    }
    if (destination) {
        __atomic_store_n(destination, static_cast<uint8_t>(value), __ATOMIC_RELAXED);
    } else {
        __atomic_fetch_add(&earlyDropped, 1, __ATOMIC_RELAXED);
    }
}

extern "C" size_t yoga_bootlog_read(uint64_t *cursor, uint8_t *out, size_t capacity)
{
    const uint64_t end = __atomic_load_n(&total, __ATOMIC_ACQUIRE);
    const uint8_t *tail = __atomic_load_n(&captureTail, __ATOMIC_ACQUIRE);
    uint64_t position = *cursor;
    uint64_t limit = end;
    if (position < kHalfBytes && limit > kHalfBytes) limit = kHalfBytes;
    if (!tail && limit > kEarlyBytes) limit = kEarlyBytes;
    if (position >= kHalfBytes && end > kLogBytes && position < end - kHalfBytes) {
        position = end - kHalfBytes;
    }
    size_t count = 0;
    while (position < limit && count < capacity) {
        const size_t at = position < kHalfBytes ? static_cast<size_t>(position) :
                          kHalfBytes + (position - kHalfBytes) % kHalfBytes;
        const uint8_t *source = at < kEarlyBytes ? earlyCapture + at : tail + at - kEarlyBytes;
        out[count++] = __atomic_load_n(source, __ATOMIC_RELAXED);
        ++position;
    }
    *cursor = position;
    return count;
}

extern "C" void yoga_bootlog_start(void)
{
    uint64_t lba = 0;
    char id[33] = {};
    uint8_t identity[16];
    if (!PE_parse_boot_argn("yoga-usb-log-lba", &lba, sizeof(lba)) ||
        !PE_parse_boot_arg_str("yoga-usb-log-id", id, sizeof(id)) ||
        id[32] != '\0') return;
    for (unsigned i = 0; i < sizeof(identity); ++i) {
        const int high = hexDigit(id[2 * i]);
        const int low = hexDigit(id[2 * i + 1]);
        if (high < 0 || low < 0) return;
        identity[i] = static_cast<uint8_t>((high << 4) | low);
    }
    // The native kernel's prelink segment cannot fit a multi-MiB static console buffer.
    transfer = static_cast<uint8_t *>(IOMalloc(kChunkBytes));
    auto *tail = static_cast<uint8_t *>(IOMallocZero(kLogBytes - kEarlyBytes));
    if (!tail || !transfer) {
        if (tail) IOFree(tail, kLogBytes - kEarlyBytes);
        if (transfer) IOFree(transfer, kChunkBytes);
        printf("Yoga boot log: could not allocate log buffers\n");
        return;
    }
    __atomic_store_n(&captureTail, tail, __ATOMIC_RELEASE);
    const uint64_t skipped = __atomic_load_n(&earlyDropped, __ATOMIC_RELAXED);
    if (skipped) printf("Yoga boot log: %llu early bytes exceeded the static buffer\n", (unsigned long long)skipped);
    // The root transport calls here before publishing its first media.
    if (!yogaUsbLogOpen(lba, kFileBlocks, identity)) {
        printf("Yoga boot log: external save unavailable (invalid log region)\n");
        return;
    }
    // Read the committed headers before writing a new generation.
    constexpr uint32_t slots[] = {1, 1 + kSlotBlocks};
    for (uint32_t slot : slots) {
        if (!yogaUsbLogRead(slot, transfer, 1)) {
            printf("Yoga boot log: could not read the snapshot headers\n");
            return;
        }
        Snapshot old;
        memcpy(&old, transfer, sizeof(old));
        if (old.sequence >= nextSequence && validSnapshot(slot, old)) {
            nextSequence = old.sequence + 1;
        }
    }
    __atomic_store_n(&ready, true, __ATOMIC_RELEASE);
    printf("Yoga boot log: verified external log region\n");
    unsigned int panicTest = 0;
    if (PE_parse_boot_argn("yoga-panic-test", &panicTest, sizeof(panicTest)) && panicTest == 1) {
        // Before the worker starts, so the ordinary and panic snapshots fill both slots in order.
        yoga_boot_stage("Panic self-test");
        const bool committed = save(false);
        panic("Yoga panic self-test (periodic snapshot %s)", committed ? "committed" : "failed");
    }
    thread_t thread;
    if (kernel_thread_start(worker, nullptr, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    } else {
        printf("Yoga boot log: could not start the snapshot worker\n");
    }
}

extern "C" bool yoga_bootlog_ready(void)
{
    return __atomic_load_n(&ready, __ATOMIC_ACQUIRE);
}

extern "C" bool yoga_bootlog_panic(void)
{
    return save(true);
}
