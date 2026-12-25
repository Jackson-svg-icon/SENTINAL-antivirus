#pragma once
#include <stdint.h>
/* Guest-visible physical layout shared by the Intel VMX path (main.c) and the
 * AMD SVM path (svm.c). Both EPT and NPT hide hypervisor RAM [1 MiB, 8 MiB),
 * so anything the guest MMU or CPU reads (page tables, GDT, IDT) lives in the
 * guest data window [8 MiB + 64 KiB, 16 MiB).
 *
 * SPTM v3: 4 KiB guest page tables (identity map [0x100000, 0x1000000), low
 * 1 MiB non-present). Dom0 owns 0x830000..0x83B000 (11 GUEST_PT pages); Dom1
 * owns 0x8C0000..0x8CB000 (11 GUEST_PT pages). Dom1-private GPA ranges are
 * unmapped in Dom0's NPT/EPT and mapped only in Dom1's second-level tables. */

/* Dom0 4K guest page tables: PML4 + PDPT + PD + 8 PTs = 11 GUEST_PT pages. */
#define GUEST_PML4_GPA      0x830000ULL
#define GUEST_PDPT_GPA      0x831000ULL
#define GUEST_PD_GPA        0x832000ULL
#define GUEST_PT_BASE_GPA   0x833000ULL  /* 8 PTs: 0x833000..0x83B000 */
#define GUEST_PT_END_GPA    0x83B000ULL
#define GUEST_GDT_GPA       0x83B000ULL  /* Dom0 GDT: null, code64 (0x08), data (0x10) */
#define GUEST_IDT_GPA       0x83C000ULL  /* Dom0 IDT (4 KiB) */

/* Protected guest AV .text region (Part 2): registered as DOM0_KERNEL_RX /
 * SPTM_GUEST_CODE, executable leaf in the guest page tables, locked R+X in
 * NPT/EPT. A guest write must trap as a hardware NPF/EPT violation and be
 * counted in Dom1 tamper_flag_count. 64 KiB at 0x8B0000..0x8C0000. */
#define DOM0_KERNEL_RX_GPA      0x8B0000ULL
#define DOM0_KERNEL_RX          DOM0_KERNEL_RX_GPA
#define DOM0_KERNEL_RX_END_GPA  0x8C0000ULL

/* Dom1 watchdog private GPA ranges (unmapped in Dom0 NPT/EPT). */
#define DOM1_RING_GPA       0x870000ULL  /* -> PA(&trap_ring), RW NX in Dom1 NPT/EPT */
#define DOM1_CODE_GPA       0x880000ULL  /* .guest2 payload, R+X */
#define DOM1_CODE_END_GPA   0x890000ULL
#define DOM1_GDT_GPA        0x8A0000ULL
#define DOM1_IDT_GPA        0x8A1000ULL
#define DOM1_GDT_END_GPA    0x8A2000ULL
#define DOM1_PML4_GPA       0x8C0000ULL  /* Dom1 CR3: PML4+PDPT+PD+8 PTs */
#define DOM1_PDPT_GPA       0x8C1000ULL
#define DOM1_PD_GPA         0x8C2000ULL
#define DOM1_PT_BASE_GPA    0x8C3000ULL  /* 8 PTs: 0x8C3000..0x8CB000 */
#define DOM1_PT_END_GPA     0x8CB000ULL
#define DOM1_STACK_GPA      0x8F0000ULL  /* 64 pages (256 KiB); Dom1 RSP=0x8F8000 */
#define DOM1_STACK_END_GPA  0x930000ULL

void build_guest_tables(void);
/* Mark SPTM ownership states for HV RAM (carving out the ring frame as
 * AI_PRIVATE), Dom0 code/data/PTs and Dom1 private code/GDT/IDT/PTs/stack. */
void guestmem_mark_sptm(uint64_t ring_pa);
/* Validator negative self-tests + live Dom0/Dom1 table validation. */
int guestmem_validator_selftest(uint64_t l2_root_dom0, uint64_t l2_root_dom1, int is_ept);
