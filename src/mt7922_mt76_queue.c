/* SPDX-License-Identifier: BSD-2-Clause */
/* (c) Sigurd Fastenrath - 2026 */
#include "mt7922_mt76_queue.h"

int mt7922_mt76_txq_init(MT7922_MT76_TX_QUEUE *queue,
                         MT7922_FW_U32 descriptor_count,
                         MT7922_FW_U32 hardware_dma_index)
{
    if (queue == 0 || descriptor_count < 2UL || descriptor_count > 4096UL ||
        hardware_dma_index >= descriptor_count)
        return -1;
    queue->head = hardware_dma_index;
    queue->tail = hardware_dma_index;
    queue->queued = 0UL;
    queue->count = descriptor_count;
    return 0;
}

int mt7922_mt76_txq_reserve(const MT7922_MT76_TX_QUEUE *queue,
                            MT7922_FW_U32 *descriptor_index)
{
    if (queue == 0 || descriptor_index == 0 || queue->count < 2UL ||
        queue->head >= queue->count || queue->tail >= queue->count ||
        queue->queued >= queue->count - 1UL)
        return -1;
    *descriptor_index = queue->head;
    return 0;
}

int mt7922_mt76_txq_commit(MT7922_MT76_TX_QUEUE *queue,
                           MT7922_FW_U32 descriptor_index)
{
    if (queue == 0 || queue->count < 2UL || queue->head >= queue->count ||
        descriptor_index != queue->head || queue->queued >= queue->count - 1UL)
        return -1;
    queue->head++;
    if (queue->head == queue->count)
        queue->head = 0UL;
    queue->queued++;
    return 0;
}

/* Mirrors mt76_dma_tx_cleanup(): DMA_IDX is the producer/consumer boundary.
 * Descriptors before that index are reclaimed; a descriptor is never reused
 * merely because a host-side timeout expired. */
int mt7922_mt76_txq_reclaim(MT7922_MT76_TX_QUEUE *queue,
                            MT7922_FW_U32 hardware_dma_index,
                            MT7922_FW_U32 *reclaimed)
{
    MT7922_FW_U32 count;
    if (reclaimed != 0)
        *reclaimed = 0UL;
    if (queue == 0 || queue->count < 2UL ||
        hardware_dma_index >= queue->count || queue->head >= queue->count ||
        queue->tail >= queue->count || queue->queued >= queue->count)
        return -1;
    count = 0UL;
    while (queue->queued != 0UL && queue->tail != hardware_dma_index) {
        queue->tail++;
        if (queue->tail == queue->count)
            queue->tail = 0UL;
        queue->queued--;
        count++;
    }
    if (reclaimed != 0)
        *reclaimed = count;
    return 0;
}

int mt7922_mt76_tx_desc_control(MT7922_FW_U32 length,
                                 MT7922_FW_U32 *control)
{
    if (control == 0 || length == 0UL || length > 0x3FFFUL)
        return -1;
    *control = (length << 16) | MT7922_MT76_DMA_LAST_SEC0;
    return 0;
}
