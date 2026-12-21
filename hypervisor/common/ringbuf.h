#pragma once
#include <stdint.h>
/* Raw binary shared-memory ring buffer: VMX-root producer -> Dom1 watchdog consumer.
 * No JSON, no filesystem, no locks: single-producer/single-consumer with release/acquire
 * head/tail indices over volatile shared physical memory. One record per trap event. */

struct trap_record {
    uint32_t type;        /* 1=EPT violation, 2=MSR trap, 3=VMCALL, 4=CR access */
    uint32_t reason;      /* VM-exit reason (low 16 bits) */
    uint64_t gpa;         /* guest physical address involved (0 if n/a) */
    uint64_t guest_rip;
    uint64_t aux;         /* qualification / MSR index / cr number */
    uint64_t seq;
} __attribute__((packed));

#define RINGBUF_CAPACITY 64
struct trap_ring {
    volatile uint32_t head; /* producer index (VMX root) */
    volatile uint32_t tail; /* consumer index (Dom1) */
    struct trap_record slots[RINGBUF_CAPACITY];
};

static inline int ring_try_push(struct trap_ring *r, const struct trap_record *rec)
{
    uint32_t head = r->head;
    uint32_t next = (head + 1) % RINGBUF_CAPACITY;
    if (next == r->tail) return -1; /* full: drop (counted by caller via seq gaps) */
    r->slots[head] = *rec;
    __atomic_store_n(&r->head, next, __ATOMIC_RELEASE);
    return 0;
}

static inline int ring_try_pop(struct trap_ring *r, struct trap_record *rec)
{
    uint32_t tail = r->tail;
    if (tail == __atomic_load_n(&r->head, __ATOMIC_ACQUIRE)) return -1; /* empty */
    *rec = r->slots[tail];
    __atomic_store_n(&r->tail, (tail + 1) % RINGBUF_CAPACITY, __ATOMIC_RELEASE);
    return 0;
}
