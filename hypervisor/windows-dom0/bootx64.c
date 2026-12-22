/* Minimal UEFI loader stub for the Windows Dom0 boot path (compile-checked,
 * not yet boot-verified against a Windows image on this PC).
 *
 * Intended flow on a real target: firmware loads bootx64.efi -> this stub
 * locates \EFI\Microsoft\Boot\winload.efi on the ESP, loads it, and hands
 * control to winload with Dom0's memory map already shaped by SENTINEL's
 * EPT/VT-d policy (HV RAM hidden, kernel RX locked, DMA default-deny).
 * The final ExitBootServices + JumpToKernelImage step is Windows-specific
 * (winload expects PCAT/UEFI boot parameters via its EFI handoff); the
 * integration points are marked TODO(dom0) below rather than faked.
 *
 * Build (mingw-w64): x86_64-w64-mingw32-gcc -fshort-wchar -nostdlib \
 *   -Wl,-dll,-entry:EfiMain -o bootx64.efi bootx64.c
 * (No gnu-efi headers required: the few UEFI types we use are defined here.)
 */
#include <stdint.h>
#include <stddef.h>

typedef void *EFI_HANDLE;
typedef uint32_t EFI_STATUS;
typedef uint16_t EFI_CHAR16;
typedef struct { uint64_t Signature; uint32_t Revision; uint32_t HeaderSize;
                 uint32_t CRC32; uint32_t Reserved; } EFI_TABLE_HEADER;
typedef struct EFI_SYSTEM_TABLE {
    EFI_TABLE_HEADER Hdr;
    EFI_CHAR16 *FirmwareVendor;
    uint32_t FirmwareRevision;
    EFI_HANDLE ConsoleInHandle, ConIn;
    EFI_HANDLE ConsoleOutHandle, ConOut;
    EFI_HANDLE StandardErrorHandle, StdErr;
    void *RuntimeServices, *BootServices;
    uint64_t NumberOfTableEntries;
    void *ConfigurationTable;
} EFI_SYSTEM_TABLE;
typedef struct {
    EFI_STATUS (*ResetSystem)(uint32_t, EFI_STATUS, uint64_t, void *);
    uint64_t _pad[24];
} EFI_RUNTIME_SERVICES_MIN;
typedef struct {
    EFI_STATUS (*Reset)(EFI_HANDLE, uint64_t, uint32_t, const EFI_CHAR16 *);
    uint64_t _pad0;
    EFI_STATUS (*OutputString)(void *This, const EFI_CHAR16 *String);
} EFI_SIMPLE_TEXT_OUTPUT_MIN;
typedef struct {
    uint64_t Signature;
    uint32_t Revision;
    uint32_t HeaderSize;
    uint32_t CRC32;
    uint32_t Reserved;
} EFI_MEMORY_DESCRIPTOR_MIN;

static EFI_SYSTEM_TABLE *ST;
static EFI_SIMPLE_TEXT_OUTPUT_MIN *ConOut;

static void print(const char *s)
{
    /* ASCII -> widened, one call per string (UEFI text is UTF-16). */
    EFI_CHAR16 buf[128];
    uint32_t i = 0;
    while (s[i] && i < 127) { buf[i] = (EFI_CHAR16)(uint8_t)s[i]; i++; }
    buf[i] = 0;
    ConOut->OutputString(ConOut, buf);
}

EFI_STATUS EfiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)
{
    (void)ImageHandle;
    ST = SystemTable;
    ConOut = (EFI_SIMPLE_TEXT_OUTPUT_MIN *)ST->ConOut;

    print("SENTINEL Dom0 loader stub\r\n");
    print("HV domain this loader will boot under: Dom0 (Windows)\r\n");
    print("TODO(dom0): locate ESP winload.efi via SimpleFileSystem,\r\n");
    print("TODO(dom0): shape memory map (HV RAM reserved/hidden),\r\n");
    print("TODO(dom0): ExitBootServices + jump to winload entry.\r\n");
    print("Interrupt model: LAPIC/IOAPIC passthrough via VMCS pin/exit\r\n");
    print("controls (see hypervisor/windows-dom0/README.md).\r\n");
    return 0; /* EFI_SUCCESS */
}
