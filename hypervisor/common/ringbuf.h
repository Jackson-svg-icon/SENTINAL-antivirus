#pragma once
#include <stdint.h>
/* Raw binary shared-memory ring buffer: VMX-root producer -> Dom1 watchdog consumer.
 * No JSON, no filesystem, no locks: single-producer/single-consumer with release/acquire
 * head/tail indices over volatile shared physical memory. One record per trap event. */

/* Trap record types. */
#define RING_TYPE_EPT_VIOLATION 1u /* EPT/NPT violation (stage-2 fault) */
#define RING_TYPE_MSR_TRAP      2u /* MSR intercept (WRMSR to IA32_LSTAR) */
#define RING_TYPE_VMCALL        3u /* guest hypercall (VMCALL/VMMCALL/HVC) */
#define RING_TYPE_DEVICE_PROBE  4u /* PCI device discovered before Dom0 launch:
                                      gpa = BDF (bus<<8 | devfn),
                                      reason = (vendor<<16) | device,
                                      aux = class code dword (rev | prog-if<<8 |
                                            subclass<<16 | base_class<<24) */

struct trap_record {
    uint32_t type;        /* RING_TYPE_* */
    uint32_t reason;      /* VM-exit reason / vendor:device id */
    uint64_t gpa;         /* guest physical address involved (BDF for device probe) */
    uint64_t guest_rip;
    uint64_t aux;         /* qualification / MSR index / class code */
    uint64_t seq;
} __attribute__((packed));

#define RINGBUF_CAPACITY 64
struct trap_ring {
    volatile uint32_t head; /* producer index (VMX root) */
    volatile uint32_t tail; /* consumer index (Dom1) */
    struct trap_record slots[RINGBUF_CAPACITY];
};

/* Verdict area: lives in the same shared 4 KiB ring page, after struct trap_ring
 * (0xA08 bytes). Dom1 writes one verdict per DEVICE_PROBE record; the hypervisor
 * applies them to the VT-d context table when Dom1 signals completion. */
#define VERDICT_AREA_OFFSET 0xC00u
#define VERDICT_MAX         24u

#define VERDICT_QUARANTINE 0u /* device stays default-deny (context entry absent) */
#define VERDICT_ALLOW      1u /* device gets a context entry + S2 window */

struct device_verdict {
    uint32_t bdf;        /* bus<<8 | devfn */
    uint32_t action;     /* VERDICT_QUARANTINE | VERDICT_ALLOW */
    uint32_t did;        /* VT-d domain id (0 for quarantine) */
    uint32_t class_code; /* PCI class code dword from the probe record */
} __attribute__((packed));

struct verdict_area {
    volatile uint32_t count; /* entries written by Dom1 */
    volatile uint32_t done;  /* Dom1 sets to 1 once all verdicts are written */
    struct device_verdict entries[VERDICT_MAX];
};

_Static_assert(sizeof(struct trap_ring) <= VERDICT_AREA_OFFSET,
               "trap_ring must fit before the verdict area");
_Static_assert(VERDICT_AREA_OFFSET + sizeof(struct verdict_area) <= 4096,
               "verdict area must fit in the shared ring page");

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
