#include <stdio.h>
#include "mt7922_dma.h"
static int writes;
static MT7922_FW_U32 last_offset, last_value;
static MT7922_FW_U32 write_offset[64], write_value[64];
static MT7922_FW_U32 g_desc_words[MT7922_DMA_DESC_POOL_BYTES / 4UL];
static MT7922_FW_U32 g_rx_words[MT7922_DMA_RX_POOL_BYTES / 4UL];
static int fake_write(void *context, MT7922_FW_U32 offset, MT7922_FW_U32 value)
{
    (void)context;
    if (writes < 64) { write_offset[writes] = offset; write_value[writes] = value; }
    ++writes; last_offset = offset; last_value = value; return 0;
}
int main(void)
{
    MT7922_DMA_LAYOUT l;
    int rc;
    rc = mt7922_dma_build_layout(0x10000000UL, 0x11000000UL, &l);
    if (rc != 0 || l.ring[0].descriptor_count != 2048UL ||
        l.ring[1].descriptor_count != 128UL || l.ring[2].descriptor_count != 256UL ||
        l.ring[3].descriptor_count != 8UL || l.ring[4].descriptor_count != 512UL ||
        l.ring[5].descriptor_count != 1536UL) return 1;
    if (l.ring[5].descriptor_offset + l.ring[5].descriptor_count * 16UL != 71808UL) return 2;
    if (l.rx_wa_offset != 14336UL || l.rx_data_offset != 1060864UL ||
        l.rx_pool_bytes != 4204544UL) return 3;
    writes = 0;
    if (mt7922_dma_program_rings(&l, 0, fake_write, 0) == 0 || writes != 0) return 4;
    if (mt7922_dma_program_rings(&l, 1, fake_write, 0) != 0 || writes != 28) return 5;
    if (last_offset != 0x000D4528UL || last_value != 1535UL) return 6;
    /* Linux mt76_dma_queue_reset() + mt76_dma_sync_idx():
     * CPU_IDX=0, DMA_IDX=0, ring_size, desc_base; then read DMA_IDX. */
    if (write_offset[0] != 0x000D4308UL || write_value[0] != 0UL ||
        write_offset[1] != 0x000D430CUL || write_value[1] != 0UL ||
        write_offset[2] != 0x000D4304UL || write_value[2] != 2048UL ||
        write_offset[3] != 0x000D4300UL || write_value[3] != 0x10000000UL)
        return 17;
    /* Linux creates band0, then q17, then q16; band0's intermediate
     * extension value is 0x4 before the final 14-register DMA prefetch stage. */
    if (write_offset[4] != 0x000D4600UL || write_value[4] != 0x00000004UL ||
        write_offset[5] != 0x000D4418UL || write_offset[6] != 0x000D441CUL ||
        write_offset[7] != 0x000D4414UL || write_offset[8] != 0x000D4410UL ||
        write_offset[9] != 0x000D4408UL || write_offset[13] != 0x000D4508UL)
        return 19;
    /* RX rings are only exposed after all six rings have been reset/installed. */
    if (write_offset[25] != 0x000D4508UL || write_value[25] != 7UL ||
        write_offset[26] != 0x000D4548UL || write_value[26] != 511UL ||
        write_offset[27] != 0x000D4528UL || write_value[27] != 1535UL)
        return 18;
    {
        MT7922_FW_U32 *d = g_desc_words;
        unsigned long rx0 = l.ring[3].descriptor_offset / 4UL;
        unsigned long rx1 = l.ring[4].descriptor_offset / 4UL;
        unsigned long rx2 = l.ring[5].descriptor_offset / 4UL;
        if (mt7922_dma_init_descriptors(&l, g_desc_words,
                MT7922_DMA_DESC_POOL_BYTES, g_rx_words, MT7922_DMA_RX_POOL_BYTES) != 0) return 9;
        if (d[0] != 0UL || d[1] != MT7922_DMA_DESC_DMA_DONE || d[2] != 0UL || d[3] != 0UL) return 10;
        if (d[rx0] != l.rx_event_bus || d[rx0 + 1] != (2048UL << 16)) return 11;
        if (d[rx0 + 7UL * 4UL] != 0UL) return 12;
        if (d[rx1] != l.rx_wa_bus || d[rx1 + 1] != (2048UL << 16)) return 13;
        if (d[rx2] != l.rx_data_bus || d[rx2 + 1] != (2048UL << 16)) return 14;
        if (d[rx2 + (1535UL - 1UL) * 4UL] == 0UL) return 15;
        if (d[rx2 + 1535UL * 4UL] != 0UL || d[rx2 + 1535UL * 4UL + 1] != MT7922_DMA_DESC_DMA_DONE) return 16;
    }
    if (mt7922_dma_build_layout(0x10000000UL, 0x10001000UL, &l) == 0) return 7;
    if (mt7922_dma_build_layout(0xFFFFFFF0UL, 0x11000000UL, &l) == 0) return 8;
    puts("MT7922 DMA descriptor and ring tests passed.");
    return 0;
}
