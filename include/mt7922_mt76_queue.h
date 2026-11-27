/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#ifndef MT7922_MT76_QUEUE_H
#define MT7922_MT76_QUEUE_H

#include "mt7922_fw.h"

/* Linux mt76 DMA queue accounting, reduced to the single-synchronous-command
 * use required by the initial Connac2 MCU/FWDL transport. */
#define MT7922_MT76_DMA_SD_LEN0_MASK 0x3FFF0000UL
#define MT7922_MT76_DMA_LAST_SEC0    0x40000000UL
#define MT7922_MT76_DMA_DONE         0x80000000UL

typedef struct _MT7922_MT76_TX_QUEUE {
    MT7922_FW_U32 head;
    MT7922_FW_U32 tail;
    MT7922_FW_U32 queued;
    MT7922_FW_U32 count;
} MT7922_MT76_TX_QUEUE;

int mt7922_mt76_txq_init(MT7922_MT76_TX_QUEUE *queue,
                         MT7922_FW_U32 descriptor_count,
                         MT7922_FW_U32 hardware_dma_index);
int mt7922_mt76_txq_reserve(const MT7922_MT76_TX_QUEUE *queue,
                            MT7922_FW_U32 *descriptor_index);
int mt7922_mt76_txq_commit(MT7922_MT76_TX_QUEUE *queue,
                           MT7922_FW_U32 descriptor_index);
int mt7922_mt76_txq_reclaim(MT7922_MT76_TX_QUEUE *queue,
                            MT7922_FW_U32 hardware_dma_index,
                            MT7922_FW_U32 *reclaimed);
int mt7922_mt76_tx_desc_control(MT7922_FW_U32 length,
                                 MT7922_FW_U32 *control);

#endif
