/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_DMA_H
#define MT7922_DMA_H
#include "mt7922_fw.h"

#define MT7922_DMA_PAGE_BYTES 4096UL
#define MT7922_DMA_DESC_BYTES 16UL
#define MT7922_DMA_RX_BUFFER_BYTES 2048UL
#define MT7922_DMA_DESC_POOL_BYTES 71808UL
#define MT7922_DMA_RX_POOL_BYTES 4204544UL
#define MT7922_DMA_TX_BUFFER_BYTES 4096UL /* one independently owned TX payload */
#define MT7922_DMA_TX_Q16_DESC_COUNT 128UL
#define MT7922_DMA_TX_Q17_DESC_COUNT 256UL
/* R0.9.2.0: 16 slots for TX ring 0 (802.11 management via TXD+TXP). Linux
 * keeps each skb until the TX-free token event; this diagnostic path never
 * reuses a slot within one DMA session (at most 16 frames per session). */
#define MT7922_DMA_TX_TX0_SLOT_COUNT 128UL  /* 1.0: was 64 (G14 HE 60 Mbit/s: TX ring full 17080x); R0.9.10.0: 64; bitmap is four ULONGs */
#define MT7922_DMA_TX_TX0_FIRST_SLOT (MT7922_DMA_TX_Q16_DESC_COUNT + MT7922_DMA_TX_Q17_DESC_COUNT)
#define MT7922_DMA_TX_BUFFER_COUNT (MT7922_DMA_TX_Q16_DESC_COUNT + MT7922_DMA_TX_Q17_DESC_COUNT + MT7922_DMA_TX_TX0_SLOT_COUNT)
/* R0.9.3.1: host-only pages behind the device slots of the same proven
 * D32AllocMem block (never given to the device): link packet pool, data
 * frame, STA request copy and RX capture. The DRV32 data object is a 16:16
 * alias and must stay below 64 KiB (R0.9.3.0 failed to load at 79,896 B). */
#define MT7922_DMA_TX_HOST_PAGES 96UL /* 1.0 Test 2: 128-slot link pool (+32 pages); R0.9.9.8: 96-slot link pool (+19 pages); R0.9.6.0: 64-slot link pool (+19 pages); R0.9.4.0: 32-slot link pool; R0.9.5.1: +1 page RSN IEs; R0.9.5.2: +3 pages scan workspace; R0.9.5.3: +2 pages last-join record */
#define MT7922_DMA_TX_HOST_FIRST_SLOT MT7922_DMA_TX_BUFFER_COUNT
#define MT7922_DMA_TX_POOL_BYTES ((MT7922_DMA_TX_BUFFER_COUNT + MT7922_DMA_TX_HOST_PAGES) * MT7922_DMA_TX_BUFFER_BYTES)
#define MT7922_DMA_RX_BUFFER_COUNT 2053UL
#define MT7922_DMA_DESC_DMA_DONE 0x80000000UL
#define MT7922_DMA_DESC_LAST_SEC0 0x40000000UL
#define MT7922_DMA_DESC_RX_LEN_SHIFT 16UL
#define MT7922_FW_RX_LENGTH_MASK 0x3FFF0000UL
#define MT7922_FW_RX_LENGTH_SHIFT 16UL
#define MT7922_DMA_RING_COUNT 6U

typedef struct _MT7922_DMA_RING {
    MT7922_FW_U32 register_base;
    MT7922_FW_U32 descriptor_offset;
    MT7922_FW_U32 descriptor_count;
    MT7922_FW_U32 bus_address;
} MT7922_DMA_RING;

typedef struct _MT7922_DMA_LAYOUT {
    MT7922_DMA_RING ring[MT7922_DMA_RING_COUNT];
    MT7922_FW_U32 rx_event_offset;
    MT7922_FW_U32 rx_wa_offset;
    MT7922_FW_U32 rx_data_offset;
    MT7922_FW_U32 rx_event_bus;
    MT7922_FW_U32 rx_wa_bus;
    MT7922_FW_U32 rx_data_bus;
    MT7922_FW_U32 descriptor_pool_bytes;
    MT7922_FW_U32 rx_pool_bytes;
} MT7922_DMA_LAYOUT;

typedef int (*MT7922_DMA_WRITE32)(void *context, MT7922_FW_U32 offset,
                                  MT7922_FW_U32 value);

int mt7922_dma_build_layout(MT7922_FW_U32 descriptor_bus,
                            MT7922_FW_U32 rx_buffer_bus,
                            MT7922_DMA_LAYOUT *layout);
int mt7922_dma_init_descriptors(const MT7922_DMA_LAYOUT *layout,
                                void *descriptor_cpu, MT7922_FW_U32 descriptor_bytes,
                                void *rx_buffer_cpu, MT7922_FW_U32 rx_buffer_bytes);
int mt7922_dma_program_rings(const MT7922_DMA_LAYOUT *layout,
                             int dma_contract_verified,
                             MT7922_DMA_WRITE32 write32, void *context);

#endif
