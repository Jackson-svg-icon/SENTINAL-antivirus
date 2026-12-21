#pragma once
#include <stdint.h>

/* VMCS field encodings (Intel SDM App. B; cross-checked vs Linux arch/x86/include/asm/vmx.h). */
#define VMCS_VIRTUAL_PROCESSOR_ID    0x00000000
#define VMCS_GUEST_ES_SEL            0x00000800
#define VMCS_GUEST_CS_SEL            0x00000802
#define VMCS_GUEST_SS_SEL            0x00000804
#define VMCS_GUEST_DS_SEL            0x00000806
#define VMCS_GUEST_FS_SEL            0x00000808
#define VMCS_GUEST_GS_SEL            0x0000080A
#define VMCS_GUEST_LDTR_SEL          0x0000080C
#define VMCS_GUEST_TR_SEL            0x0000080E
#define VMCS_HOST_ES_SEL             0x00000C00
#define VMCS_HOST_CS_SEL             0x00000C02
#define VMCS_HOST_SS_SEL             0x00000C04
#define VMCS_HOST_DS_SEL             0x00000C06
#define VMCS_HOST_FS_SEL             0x00000C08
#define VMCS_HOST_GS_SEL             0x00000C0A
#define VMCS_HOST_TR_SEL             0x00000C0C
#define VMCS_IO_BITMAP_A             0x00002000
#define VMCS_IO_BITMAP_B             0x00002002
#define VMCS_MSR_BITMAP              0x00002004
#define VMCS_EXIT_MSR_STORE_ADDR     0x00002006
#define VMCS_EXIT_MSR_LOAD_ADDR      0x00002008
#define VMCS_ENTRY_MSR_LOAD_ADDR     0x0000200A
#define VMCS_EPT_POINTER             0x0000201A
#define VMCS_GUEST_PHYSICAL_ADDR     0x00002400
#define VMCS_LINK_POINTER            0x00002800
#define VMCS_GUEST_IA32_PAT          0x00002804
#define VMCS_GUEST_IA32_EFER         0x00002806
#define VMCS_HOST_IA32_PAT           0x00002C00
#define VMCS_HOST_IA32_EFER          0x00002C02
#define VMCS_PIN_CONTROL             0x00004000
#define VMCS_PRIMARY_CONTROL         0x00004002
#define VMCS_EXCEPTION_BITMAP        0x00004004
#define VMCS_PF_ERROR_MASK           0x00004006
#define VMCS_PF_ERROR_MATCH          0x00004008
#define VMCS_CR3_TARGET_COUNT        0x0000400A
#define VMCS_EXIT_CONTROL            0x0000400C
#define VMCS_EXIT_MSR_STORE_COUNT    0x0000400E
#define VMCS_EXIT_MSR_LOAD_COUNT     0x00004010
#define VMCS_ENTRY_CONTROL           0x00004012
#define VMCS_ENTRY_MSR_LOAD_COUNT    0x00004014
#define VMCS_SECONDARY_CONTROL       0x0000401E
#define VMCS_INSTR_ERROR             0x00004400
#define VMCS_EXIT_REASON             0x00004402
#define VMCS_EXIT_INTR_INFO          0x00004404
#define VMCS_EXIT_INSTR_LEN          0x0000440C
#define VMCS_GUEST_ES_LIMIT          0x00004800
#define VMCS_GUEST_CS_LIMIT          0x00004802
#define VMCS_GUEST_SS_LIMIT          0x00004804
#define VMCS_GUEST_DS_LIMIT          0x00004806
#define VMCS_GUEST_FS_LIMIT          0x00004808
#define VMCS_GUEST_GS_LIMIT          0x0000480A
#define VMCS_GUEST_LDTR_LIMIT        0x0000480C
#define VMCS_GUEST_TR_LIMIT          0x0000480E
#define VMCS_GUEST_GDTR_LIMIT        0x00004810
#define VMCS_GUEST_IDTR_LIMIT        0x00004812
#define VMCS_GUEST_ES_AR             0x00004814
#define VMCS_GUEST_CS_AR             0x00004816
#define VMCS_GUEST_SS_AR             0x00004818
#define VMCS_GUEST_DS_AR             0x0000481A
#define VMCS_GUEST_FS_AR             0x0000481C
#define VMCS_GUEST_GS_AR             0x0000481E
#define VMCS_GUEST_LDTR_AR           0x00004820
#define VMCS_GUEST_TR_AR             0x00004822
#define VMCS_GUEST_INTERRUPTIBILITY  0x00004824
#define VMCS_GUEST_ACTIVITY          0x00004826
#define VMCS_GUEST_SYSENTER_CS       0x0000482A
#define VMCS_HOST_SYSENTER_CS        0x00004C00
#define VMCS_CR0_GUEST_HOST_MASK     0x00006000
#define VMCS_CR4_GUEST_HOST_MASK     0x00006002
#define VMCS_CR0_READ_SHADOW         0x00006004
#define VMCS_CR4_READ_SHADOW         0x00006006
#define VMCS_EXIT_QUALIFICATION      0x00006400
#define VMCS_GUEST_LINEAR_ADDR       0x0000640A
#define VMCS_GUEST_CR0                0x00006800
#define VMCS_GUEST_CR3                0x00006802
#define VMCS_GUEST_CR4                0x00006804
#define VMCS_GUEST_ES_BASE            0x00006806
#define VMCS_GUEST_CS_BASE            0x00006808
#define VMCS_GUEST_SS_BASE            0x0000680A
#define VMCS_GUEST_DS_BASE            0x0000680C
#define VMCS_GUEST_FS_BASE            0x0000680E
#define VMCS_GUEST_GS_BASE            0x00006810
#define VMCS_GUEST_LDTR_BASE          0x00006812
#define VMCS_GUEST_TR_BASE            0x00006814
#define VMCS_GUEST_GDTR_BASE          0x00006816
#define VMCS_GUEST_IDTR_BASE          0x00006818
#define VMCS_GUEST_DR7                0x0000681A
#define VMCS_GUEST_RSP                0x0000681C
#define VMCS_GUEST_RIP                0x0000681E
#define VMCS_GUEST_RFLAGS             0x00006820
#define VMCS_GUEST_PENDING_DEBUG      0x00006822
#define VMCS_GUEST_SYSENTER_ESP       0x00006824
#define VMCS_GUEST_SYSENTER_EIP       0x00006826
#define VMCS_HOST_CR0                 0x00006C00
#define VMCS_HOST_CR3                 0x00006C02
#define VMCS_HOST_CR4                 0x00006C04
#define VMCS_HOST_FS_BASE             0x00006C06
#define VMCS_HOST_GS_BASE             0x00006C08
#define VMCS_HOST_TR_BASE             0x00006C0A
#define VMCS_HOST_GDTR_BASE           0x00006C0C
#define VMCS_HOST_IDTR_BASE           0x00006C0E
#define VMCS_HOST_SYSENTER_ESP        0x00006C10
#define VMCS_HOST_SYSENTER_EIP        0x00006C12
#define VMCS_HOST_RSP                 0x00006C14
#define VMCS_HOST_RIP                 0x00006C16

/* Control bits */
#define PIN_EXT_INTR_EXITING   (1u << 0)
#define PRIMARY_USE_IO_BITMAPS (1u << 25)
#define PRIMARY_USE_MSR_BITMAPS (1u << 28)
#define PRIMARY_ACTIVATE_SECONDARY (1u << 31)
#define SECONDARY_ENABLE_EPT   (1u << 1)
#define SECONDARY_MODE_BASED_EPT_EXEC (1u << 7)
#define EXIT_HOST_ADDR_SPACE   (1u << 9)
#define EXIT_LOAD_EFER         (1u << 21)
#define ENTRY_IA32E_MODE       (1u << 9)
#define ENTRY_LOAD_EFER        (1u << 15)

/* Exit reasons */
#define EXIT_REASON_VMCALL        18
#define EXIT_REASON_CR_ACCESS     28
#define EXIT_REASON_MSR_READ      31
#define EXIT_REASON_MSR_WRITE     32
#define EXIT_REASON_EPT_VIOLATION 48
#define EXIT_REASON_EPT_MISCONFIG 49

static inline uint64_t rdmsr(uint32_t msr){ uint32_t lo,hi; __asm__ volatile("rdmsr":"=a"(lo),"=d"(hi):"c"(msr)); return ((uint64_t)hi<<32)|lo; }
static inline void wrmsr(uint32_t msr, uint64_t v){ __asm__ volatile("wrmsr"::"a"((uint32_t)v),"d"((uint32_t)(v>>32)),"c"(msr)); }
/* vmread/vmwrite helpers live in vmx.S (vmwrite_asm/vmread_asm) to keep encodings obvious. */
int vmwrite_asm(uint64_t field, uint64_t val);
int vmread_asm(uint64_t field, uint64_t *out);
int vmclear_asm(uint64_t phys);
int vmptrld_asm(uint64_t phys);
int vmxon_asm(uint64_t phys);

extern uint8_t vmx_entry_failed;
int vmx_launch(void);           /* vmx.S: returns 0 = guest stopped cleanly, 1 = entry failure */
void vmexit_entry(void);        /* vmx.S host RIP target */

static inline uint64_t read_cr0(void){ uint64_t v; __asm__ volatile("mov %%cr0,%0":"=r"(v)); return v; }
static inline void write_cr0(uint64_t v){ __asm__ volatile("mov %0,%%cr0"::"r"(v):"memory"); }
static inline uint64_t read_cr3(void){ uint64_t v; __asm__ volatile("mov %%cr3,%0":"=r"(v)); return v; }
static inline void write_cr3(uint64_t v){ __asm__ volatile("mov %0,%%cr3"::"r"(v):"memory"); }
static inline uint64_t read_cr4(void){ uint64_t v; __asm__ volatile("mov %%cr4,%0":"=r"(v)); return v; }
static inline void write_cr4(uint64_t v){ __asm__ volatile("mov %0,%%cr4"::"r"(v):"memory"); }
static inline uint16_t read_cs(void){ uint16_t v; __asm__ volatile("mov %%cs,%0":"=r"(v)); return v; }
static inline uint16_t read_tr(void){ uint16_t v; __asm__ volatile("str %0":"=r"(v)); return v; }
struct dt_reg { uint16_t limit; uint64_t base; } __attribute__((packed));
static inline void read_gdtr(struct dt_reg *d){ __asm__ volatile("sgdt %0":"=m"(*d)); }
static inline void read_idtr(struct dt_reg *d){ __asm__ volatile("sidt %0":"=m"(*d)); }
static inline void cpu_halt_forever(void){ for(;;) __asm__ volatile("cli; hlt"); }
