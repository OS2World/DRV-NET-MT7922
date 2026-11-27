/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include "mt7922_dma.h"
#include "mt7922_regs_R005_reference.h"

#define REG_TX0       0x000D4300UL
#define REG_TX16      0x000D4400UL
#define REG_TX17      0x000D4410UL
#define REG_RX_EVENT  0x000D4500UL
#define REG_RX_DATA   0x000D4520UL
#define REG_RX_WA     0x000D4540UL
#define REG_BASE      0UL
#define REG_SIZE      4UL
#define REG_CPU_IDX   8UL
#define REG_DMA_IDX   12UL
#define RX_RING_FIRST 3UL
#define RX_RING_LAST  5UL
#define DESC_DONE     MT7922_DMA_DESC_DMA_DONE

typedef struct _MT7922_DMA_DESC {
    MT7922_FW_U32 buf0;
    MT7922_FW_U32 ctrl;
    MT7922_FW_U32 buf1;
    MT7922_FW_U32 info;
} MT7922_DMA_DESC;

typedef char MT7922_DMA_DESC_must_be_16_bytes[(sizeof(MT7922_DMA_DESC) == 16) ? 1 : -1];

static int valid_pool(MT7922_FW_U32 base, MT7922_FW_U32 size)
{
    if (base == 0 || (base & 0x0FUL) != 0) return 0;
    if (base > 0xFFFFFFFFUL - size) return 0;
    return 1;
}

int mt7922_dma_build_layout(MT7922_FW_U32 descriptor_bus,
                            MT7922_FW_U32 rx_buffer_bus,
                            MT7922_DMA_LAYOUT *layout)
{
    static const MT7922_FW_U32 regs[MT7922_DMA_RING_COUNT] = {
        REG_TX0, REG_TX16, REG_TX17, REG_RX_EVENT, REG_RX_WA, REG_RX_DATA
    };
    static const MT7922_FW_U32 offsets[MT7922_DMA_RING_COUNT] = {
        0x00000UL, 0x08000UL, 0x08800UL, 0x09800UL, 0x09880UL, 0x0B880UL
    };
    static const MT7922_FW_U32 counts[MT7922_DMA_RING_COUNT] = {
        2048UL, 128UL, 256UL, 8UL, 512UL, 1536UL
    };
    MT7922_FW_U32 i;
    if (layout == 0 || !valid_pool(descriptor_bus, MT7922_DMA_DESC_POOL_BYTES) ||
        !valid_pool(rx_buffer_bus, MT7922_DMA_RX_POOL_BYTES)) return -1;
    if (descriptor_bus < rx_buffer_bus + MT7922_DMA_RX_POOL_BYTES &&
        rx_buffer_bus < descriptor_bus + MT7922_DMA_DESC_POOL_BYTES) return -2;

    layout->descriptor_pool_bytes = MT7922_DMA_DESC_POOL_BYTES;
    layout->rx_pool_bytes = MT7922_DMA_RX_POOL_BYTES;
    for (i = 0; i < MT7922_DMA_RING_COUNT; ++i) {
        layout->ring[i].register_base = regs[i];
        layout->ring[i].descriptor_offset = offsets[i];
        layout->ring[i].descriptor_count = counts[i];
        layout->ring[i].bus_address = descriptor_bus + offsets[i];
    }
    layout->rx_event_offset = 0UL;
    /* mt76 keeps one slot empty in each RX ring to distinguish full/empty. */
    layout->rx_wa_offset = (counts[3] - 1UL) * MT7922_DMA_RX_BUFFER_BYTES;
    layout->rx_data_offset = (counts[3] - 1UL + counts[4] - 1UL) *
                             MT7922_DMA_RX_BUFFER_BYTES;
    layout->rx_event_bus = rx_buffer_bus + layout->rx_event_offset;
    layout->rx_wa_bus = rx_buffer_bus + layout->rx_wa_offset;
    layout->rx_data_bus = rx_buffer_bus + layout->rx_data_offset;
    return 0;
}

int mt7922_dma_init_descriptors(const MT7922_DMA_LAYOUT *layout,
                                void *descriptor_cpu, MT7922_FW_U32 descriptor_bytes,
                                void *rx_buffer_cpu, MT7922_FW_U32 rx_buffer_bytes)
{
    MT7922_DMA_DESC *desc;
    MT7922_FW_U32 i;
    MT7922_FW_U32 j;
    MT7922_FW_U32 rx_count;
    MT7922_FW_U32 rx_bus;
    MT7922_FW_U32 descriptor_total;

    if (layout == 0 || descriptor_cpu == 0 || rx_buffer_cpu == 0) return -1;
    if (((unsigned long)descriptor_cpu & 0x0FUL) != 0 ||
        ((unsigned long)rx_buffer_cpu & 0x0FUL) != 0) return -2;
    if (descriptor_bytes < layout->descriptor_pool_bytes ||
        rx_buffer_bytes < layout->rx_pool_bytes) return -3;

    descriptor_total = 0;
    for (i = 0; i < MT7922_DMA_RING_COUNT; ++i) {
        if (layout->ring[i].descriptor_offset +
            layout->ring[i].descriptor_count * MT7922_DMA_DESC_BYTES >
            layout->descriptor_pool_bytes) return -4;
        descriptor_total += layout->ring[i].descriptor_count;
    }
    if (descriptor_total * MT7922_DMA_DESC_BYTES != layout->descriptor_pool_bytes)
        return -5;

    /* Reset all TX/RX descriptors to the hardware's documented idle state. */
    desc = (MT7922_DMA_DESC *)descriptor_cpu;
    for (i = 0; i < descriptor_total; ++i) {
        desc[i].buf0 = 0;
        desc[i].ctrl = DESC_DONE;
        desc[i].buf1 = 0;
        desc[i].info = 0;
    }

    /* RX rings expose n-1 buffers; one descriptor remains unused per ring. */
    rx_count = 0;
    for (i = RX_RING_FIRST; i <= RX_RING_LAST; ++i) {
        const MT7922_DMA_RING *ring = &layout->ring[i];
        MT7922_FW_U32 active = ring->descriptor_count - 1UL;
        if (ring->descriptor_count < 2UL) return -6;
        if (i == 3UL) rx_bus = layout->rx_event_bus;
        else if (i == 4UL) rx_bus = layout->rx_wa_bus;
        else rx_bus = layout->rx_data_bus;
        for (j = 0; j < active; ++j) {
            MT7922_FW_U32 idx = ring->descriptor_offset / MT7922_DMA_DESC_BYTES + j;
            MT7922_FW_U32 buffer_bus = rx_bus + j * MT7922_DMA_RX_BUFFER_BYTES;
            if (buffer_bus == 0 || (buffer_bus & 0x0FUL) != 0 ||
                buffer_bus > 0xFFFFFFFFUL - MT7922_DMA_RX_BUFFER_BYTES) return -7;
            desc[idx].buf0 = buffer_bus;
            /* Match Linux mt76_dma_add_rx_buf(), not the TX helper
             * mt76_dma_add_buf(): RX posting writes SD_LEN0 only. LAST_SEC0
             * belongs to the generic TX scatter/gather path and is not set
             * when Linux posts an RX buffer. DMA_DONE stays clear while the
             * device owns this descriptor; CPU_IDX publishes the n-1 buffers. */
            desc[idx].ctrl = (MT7922_DMA_RX_BUFFER_BYTES <<
                              MT7922_DMA_DESC_RX_LEN_SHIFT);
            desc[idx].buf1 = 0;
            desc[idx].info = 0;
        }
        rx_count += active;
    }
    if (rx_count != MT7922_DMA_RX_BUFFER_COUNT) return -8;
    return 0;
}

int mt7922_dma_program_rings(const MT7922_DMA_LAYOUT *layout,
                             int dma_contract_verified,
                             MT7922_DMA_WRITE32 write32, void *context)
{
    static const MT7922_FW_U32 queue_order[MT7922_DMA_RING_COUNT] = {
        0UL, 2UL, 1UL, 3UL, 4UL, 5UL
    };
    MT7922_FW_U32 i;
    MT7922_FW_U32 ringIndex;
    int rc;
    if (!dma_contract_verified) return -1;
    if (layout == 0 || write32 == 0) return -2;

    /* Match Linux mt7921_dma_init() queue order: TX band0, MCU-WM q17,
     * FWDL q16, then RX event, RX MCU-WA and RX data. Between band0 and
     * q17 Linux writes TX_RING0_EXT_CTRL=0x4. Each mt76 queue reset clears
     * CPU_IDX/DMA_IDX, writes ring_size then desc_base, and reads DMA_IDX
     * immediately after descriptor-base publication. RX buffers are
     * published only after every ring has been installed. */
    for (i = 0; i < MT7922_DMA_RING_COUNT; ++i) {
        const MT7922_DMA_RING *r;
        ringIndex = queue_order[i];
        r = &layout->ring[ringIndex];
        if (r->bus_address == 0 || (r->bus_address & 0x0FUL) != 0 ||
            r->descriptor_count < 2UL || r->descriptor_count > 4096UL)
            return -3;
        rc = write32(context, r->register_base + REG_CPU_IDX, 0UL);
        if (rc != 0) return rc;
        rc = write32(context, r->register_base + REG_DMA_IDX, 0UL);
        if (rc != 0) return rc;
        /* Match mt76_dma_sync_idx(): publish ring_size first and desc_base
         * second. The desc_base write is the final ring-configuration write;
         * Linux then reads DMA_IDX to seed the software queue head/tail.
         * Reversing these two writes can expose a base pointer while the
         * hardware still has a stale/default ring size. */
        rc = write32(context, r->register_base + REG_SIZE,
                     r->descriptor_count);
        if (rc != 0) return rc;
        rc = write32(context, r->register_base + REG_BASE, r->bus_address);
        if (rc != 0) return rc;
        if (ringIndex == 0UL) {
            rc = write32(context, MT7922_TX_RING0_EXT_CTRL, 0x00000004UL);
            if (rc != 0) return rc;
        }
    }

    /* mt76_dma_rx_fill() posts ndesc-1 buffers after queue_reset().  Only now
     * expose the RX descriptors to hardware.  The final descriptor stays
     * unused to distinguish full from empty. */
    for (i = RX_RING_FIRST; i <= RX_RING_LAST; ++i) {
        const MT7922_DMA_RING *r = &layout->ring[i];
        rc = write32(context, r->register_base + REG_CPU_IDX,
                     r->descriptor_count - 1UL);
        if (rc != 0) return rc;
    }
    return 0;
}
