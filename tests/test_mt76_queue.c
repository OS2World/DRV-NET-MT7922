#include <stdio.h>
#include "mt7922_mt76_queue.h"

static int check(const char *name, int condition)
{
    printf("%s: %s\n", condition ? "PASS" : "FAIL", name);
    return condition ? 0 : 1;
}

int main(void)
{
    MT7922_MT76_TX_QUEUE q;
    MT7922_FW_U32 idx, ctrl, reclaimed;
    int failures = 0;

    failures += check("queue init seeds head/tail from hardware DMA_IDX",
        mt7922_mt76_txq_init(&q, 256UL, 7UL) == 0 &&
        q.head == 7UL && q.tail == 7UL && q.queued == 0UL);
    failures += check("reserve returns Linux mt76 producer head",
        mt7922_mt76_txq_reserve(&q, &idx) == 0 && idx == 7UL);
    failures += check("commit advances producer and queued count",
        mt7922_mt76_txq_commit(&q, 7UL) == 0 &&
        q.head == 8UL && q.tail == 7UL && q.queued == 1UL);
    failures += check("DMA_IDX is the authoritative reclaim boundary",
        mt7922_mt76_txq_reclaim(&q, 8UL, &reclaimed) == 0 &&
        reclaimed == 1UL && q.tail == 8UL && q.head == 8UL && q.queued == 0UL);
    failures += check("wrap-around is handled without losing queue ownership",
        mt7922_mt76_txq_init(&q, 8UL, 7UL) == 0 &&
        mt7922_mt76_txq_commit(&q, 7UL) == 0 && q.head == 0UL &&
        mt7922_mt76_txq_reclaim(&q, 0UL, &reclaimed) == 0 &&
        reclaimed == 1UL && q.tail == 0UL && q.queued == 0UL);
    failures += check("queue prevents one-slot-empty ring from overrun",
        mt7922_mt76_txq_init(&q, 4UL, 0UL) == 0 &&
        mt7922_mt76_txq_commit(&q, 0UL) == 0 &&
        mt7922_mt76_txq_commit(&q, 1UL) == 0 &&
        mt7922_mt76_txq_commit(&q, 2UL) == 0 &&
        mt7922_mt76_txq_reserve(&q, &idx) != 0);
    failures += check("descriptor control uses SD_LEN0 bits 29:16 and LAST_SEC0",
        mt7922_mt76_tx_desc_control(68UL, &ctrl) == 0 &&
        ctrl == ((68UL << 16) | MT7922_MT76_DMA_LAST_SEC0));
    failures += check("descriptor length zero and overflow are rejected",
        mt7922_mt76_tx_desc_control(0UL, &ctrl) != 0 &&
        mt7922_mt76_tx_desc_control(0x4000UL, &ctrl) != 0);
    failures += check("invalid hardware DMA_IDX is rejected",
        mt7922_mt76_txq_init(&q, 256UL, 256UL) != 0);
    printf("MT76 queue test result: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
