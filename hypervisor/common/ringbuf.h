#pragma once
#include <stdint.h>
/* Raw binary shared-memory ring buffer: VMX-root/SVM/EL2 producer -> Dom1
 * watchdog consumer. No JSON, no filesystem, no locks: single-producer /
 * single-consumer with release/acquire head/tail indices over volatile shared
 * physical memory. One record per trap event.
 *
 * The whole structure is exactly one 4 KiB page: trap ring, Dom1 device
 * verdicts and the hypervisor-written telemetry timing all live in this one
 * page (mapped RW at GPA 0x870000 in Dom1's second-level tables). */

/* Trap record types. */
#define RING_TYPE_EPT_VIOLATION 1u /* EPT/NPT violation (stage-2 fault) */
#define RING_TYPE_MSR_TRAP      2u /* MSR intercept (WRMSR to IA32_LSTAR) */
#define RING_TYPE_VMCALL        3u /* guest hypercall (VMCALL/VMMCALL/HVC) */
#define RING_TYPE_DEVICE_PROBE  4u /* PCI device discovered before Dom0 launch:
                                      gpa = BDF (bus<<8 | devfn),
                                      reason = (vendor<<16) | device,
                                      aux = class code dword (rev | prog-if<<8 |
                                            subclass<<16 | base_class<<24) */
#define RING_TYPE_DMA_FAULT     5u /* VT-d translation fault: gpa = faulting IOVA,
                                      reason = FRCD fault reason (0..0xff),
                                      aux = SID | (is_read << 16) */
#define RING_TYPE_DMA_GRANT_EXPIRED 6u /* device grant TTL expired: gpa = BDF,
                                      reason = device slot, aux = elapsed PM ticks */
#define RING_TYPE_CR_TRAP       7u /* CR0/CR4 write intercept (tamper attempt):
                                      reason = SVM exit code (0x10 CR0 / 0x14 CR4;
                                      QEMU TCG reports 0x10 for both),
                                      gpa = CR number decoded from ModRM.reg,
                                      aux = attempted value (exit_info_1) */
#define RING_TYPE_CTRR_AUDIT    8u /* CTRR update-engine audit record:
                                      gpa = component (0 Core / 1 Dom1),
                                      reason = audit op (1 unlock, 2 verify_ok,
                                      3 verify_fail, 4 timeout_relock, 5 lock),
                                      aux = argument (version / timeout).
                                      Untimed; never counted as AI trap features. */
#define RING_TYPE_MPU_REQUEST   9u /* EL2 guarded memory request accepted
                                      (query/seal_rx/unseal_rw):
                                      reason = op (0 query, 1 seal_rx,
                                      2 unseal_rw),
                                      gpa = requested IPA,
                                      aux = SPTM generation after request. */
#define RING_TYPE_MPU_DENIED    10u /* EL2 guarded memory request denied:
                                      reason = positive denial status
                                      (1 domain, 2 op, 3 align, 4 window,
                                      5 map, 6 state, 7 generation, 8 update),
                                      gpa = requested IPA,
                                      aux = (op << 32) | expected_gen. */

struct trap_record {
    uint32_t type;        /* RING_TYPE_* */
    uint32_t reason;      /* VM-exit reason / vendor:device id */
    uint64_t gpa;         /* guest physical address involved (BDF for device probe) */
    uint64_t guest_rip;
    uint64_t aux;         /* qualification / MSR index / class code */
    uint64_t seq;
} __attribute__((packed));

#define RINGBUF_CAPACITY 64

/* Verdict area (page offset 0xC00): Dom1 writes one verdict per DEVICE_PROBE
 * record; the hypervisor applies them to the VT-d context table when Dom1
 * signals completion. */
#define VERDICT_AREA_OFFSET 0xC00u
#define VERDICT_MAX         24u

#define VERDICT_QUARANTINE 0u /* device stays in its empty staging domain and is PCI-blocked */
#define VERDICT_ALLOW      1u /* device stays in its own domain and receives explicit page grants */

struct device_verdict {
    uint32_t bdf;        /* bus<<8 | devfn */
    uint32_t action;     /* VERDICT_QUARANTINE | VERDICT_ALLOW */
    uint32_t did;        /* advisory only: hypervisor assigns per-device DIDs (0x100+slot) */
    uint32_t class_code; /* PCI class code dword from the probe record */
} __attribute__((packed));

struct verdict_area {
    volatile uint32_t count; /* entries written by Dom1 */
    volatile uint32_t done;  /* Dom1 sets to 1 once all verdicts are written */
    struct device_verdict entries[VERDICT_MAX];
};

/* Telemetry area (page offset 0xE00): the hypervisor writes the measured Dom0
 * trap-burst timing here before launching Dom1; Dom1 reads burst_rate_us and
 * feeds it to the compiled-in anomaly model (Part 3). */
#define TELEMETRY_AREA_OFFSET 0xE00u
struct telemetry_area {
    volatile uint32_t trap_count;    /* non-probe traps pushed in the Dom0 run */
    volatile uint32_t burst_rate_us; /* mean inter-trap gap, ACPI PM timer (us) */
};

#define RINGBUF_HEADER_SIZE 8u
#define RINGBUF_SLOTS_END (RINGBUF_HEADER_SIZE + RINGBUF_CAPACITY * sizeof(struct trap_record))

struct trap_ring {
    volatile uint32_t head; /* producer index (VMX root / SVM host / EL2) */
    volatile uint32_t tail; /* consumer index (Dom1) */
    struct trap_record slots[RINGBUF_CAPACITY];
    uint8_t _pad_to_verdict[VERDICT_AREA_OFFSET - RINGBUF_SLOTS_END];
    struct verdict_area verdicts;
    uint8_t _pad_to_telemetry[TELEMETRY_AREA_OFFSET - (VERDICT_AREA_OFFSET + sizeof(struct verdict_area))];
    struct telemetry_area telemetry;
    uint8_t _pad_to_page[4096u - (TELEMETRY_AREA_OFFSET + sizeof(struct telemetry_area))];
};

_Static_assert(sizeof(struct trap_ring) == 4096u, "trap_ring must be exactly one 4 KiB page");
_Static_assert(__builtin_offsetof(struct trap_ring, verdicts) == VERDICT_AREA_OFFSET,
               "verdict area offset mismatch");
_Static_assert(__builtin_offsetof(struct trap_ring, telemetry) == TELEMETRY_AREA_OFFSET,
               "telemetry area offset mismatch");
_Static_assert(sizeof(struct device_verdict) == 16u, "device_verdict layout");
_Static_assert(sizeof(struct trap_record) == 40u, "trap_record layout");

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
