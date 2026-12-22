#pragma once
#include <stdint.h>

/* AMD SVM definitions. Field layouts per AMD APM Vol.2 App. B (VMCB),
 * cross-checked against Linux arch/x86/include/asm/svm.h struct layouts. */

struct vmcb_seg {
    uint16_t selector;
    uint16_t attrib;
    uint32_t limit;
    uint64_t base;
} __attribute__((packed));

struct vmcb_control {
    uint32_t intercepts[6];
    uint32_t reserved_1[9];
    uint16_t pause_filter_thresh;
    uint16_t pause_filter_count;
    uint64_t iopm_base_pa;      /* 0x40 */
    uint64_t msrpm_base_pa;     /* 0x48 */
    uint64_t tsc_offset;        /* 0x50 */
    uint32_t asid;              /* 0x58 */
    uint8_t tlb_ctl;
    uint8_t erap_ctl;
    uint8_t reserved_2[2];
    uint32_t int_ctl;           /* 0x60 */
    uint32_t int_vector;
    uint32_t int_state;
    uint8_t reserved_3[4];
    uint64_t exit_code;         /* 0x70 */
    uint64_t exit_info_1;       /* 0x78 */
    uint64_t exit_info_2;       /* 0x80 */
    uint32_t exit_int_info;
    uint32_t exit_int_info_err;
    uint64_t misc_ctl;          /* 0x90: bit0 = NP (nested paging) enable */
    uint64_t avic_vapic_bar;
    uint64_t ghcb_gpa;
    uint32_t event_inj;         /* 0xA8 */
    uint32_t event_inj_err;
    uint64_t nested_cr3;        /* 0xB0: NPT root PA */
    uint64_t misc_ctl2;
    uint32_t clean;
    uint32_t reserved_5;
    uint64_t next_rip;          /* 0xC8 */
    uint8_t insn_len;           /* 0xD0 */
    uint8_t insn_bytes[15];
    uint8_t reserved_rest[0x400 - 0xE0];
} __attribute__((packed));

struct vmcb_save {
    struct vmcb_seg es, cs, ss, ds, fs, gs, gdtr, ldtr, idtr, tr; /* 0x00..0x9F */
    uint8_t reserved_0xa0[42];
    uint8_t vmpl;
    uint8_t cpl;
    uint8_t reserved_0xcc[4];
    uint64_t efer;              /* 0xD0 */
    uint8_t reserved_0xd8[112];
    uint64_t cr4;               /* 0x148 */
    uint64_t cr3;
    uint64_t cr0;
    uint64_t dr7;
    uint64_t dr6;
    uint64_t rflags;
    uint64_t rip;               /* 0x178 */
    uint8_t reserved_0x180[88];
    uint64_t rsp;               /* 0x1D8 */
    uint64_t s_cet, ssp, isst_addr;
    uint64_t rax;               /* 0x1F8 */
    uint64_t star, lstar, cstar, sfmask, kernel_gs_base;
    uint64_t sysenter_cs, sysenter_esp, sysenter_eip;
    uint64_t cr2;               /* 0x240 */
    uint8_t reserved_0x248[32];
    uint64_t g_pat;             /* 0x268 */
    uint8_t reserved_rest[3072 - 0x270];
} __attribute__((packed));

struct vmcb {
    struct vmcb_control control;  /* 0x000..0x3FF */
    struct vmcb_save save;        /* 0x400.. */
} __attribute__((packed));

/* Intercept bits (global bit number = word*32 + bit). */
#define SVM_INTERCEPT_EXCP_BASE   64u
#define SVM_INTERCEPT_MSR_PROT    124u
#define SVM_INTERCEPT_VMMCALL     129u
#define SVM_INTERCEPT_IOIO        123u

#define SVM_MISC_ENABLE_NP        (1ULL << 0)
#define SVM_TLB_FLUSH_ALL         1u
#define SVM_V_GIF_ENABLE          (1u << 25)

/* Exit codes (AMD APM). */
#define SVM_EXITCODE_VMMCALL      0x81ULL
#define SVM_EXITCODE_MSR          0x7CULL
#define SVM_EXITCODE_CR0_WRITE    0x10ULL
#define SVM_EXITCODE_CR4_WRITE    0x14ULL
#define SVM_EXITCODE_NPF          0x400ULL

#define MSR_VM_HSAVE_PA           0xC0010117u
#define EFER_SVME                 (1ULL << 12)

/* Runs the full SVM milestone sequence (guest1 + Dom1). Never returns. */
void svm_main(uint64_t cr0_adj, uint64_t cr4_adj);
/* asm loop in svm.S: runs VMRUN until svm_dispatch returns stop. */
extern uint64_t svm_vmcb_pa;
/* shared with main.c */
extern int current_domain;
void hv_ring_push(uint32_t type, uint64_t reason, uint64_t gpa, uint64_t aux, uint64_t rip);
void hv_ring_push_untimed(uint32_t type, uint64_t reason, uint64_t gpa, uint64_t aux, uint64_t rip);
