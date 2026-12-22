#pragma once
/* Guest-visible physical layout shared by the Intel VMX path (main.c) and the
 * AMD SVM path (svm.c). Both EPT and NPT hide hypervisor RAM [1 MiB, 8 MiB),
 * so anything the guest MMU or CPU reads (page tables, GDT, IDT) must live in
 * the guest data window [8 MiB + 64 KiB, 16 MiB) which is RW NX in EPT/NPT. */

#define GUEST_PML4_GPA  0x830000ULL  /* guest CR3: identity map 0..16 MiB */
#define GUEST_PDPT_GPA  0x831000ULL
#define GUEST_PD_GPA    0x832000ULL
#define GUEST_GDT_GPA   0x833000ULL  /* Dom0 GDT: null, code64 (0x08), data (0x10) */
#define GUEST_IDT_GPA   0x834000ULL  /* Dom0 IDT (4 KiB) */

#define DOM1_GDT_GPA    0x8A0000ULL  /* Dom1 GDT (mapped in Dom1 EPT/NPT) */
#define DOM1_IDT_GPA    0x8A1000ULL  /* Dom1 IDT (mapped in Dom1 EPT/NPT) */
