using Microsoft.Win32;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;
using System.Security.Cryptography;
using System.Text;

namespace Sentinel;

/// <summary>
/// Aura/guest surface dump from user mode:
///  - ACPI: GetSystemFirmwareTable('ACPI', ...) enumerates table signatures; each table is
///    fetched and its (public ACPI-spec) header parsed. Raw table bodies are NOT dumped:
///    header + SHA-256 is enough for baseline drift detection and keeps reports small.
///  - CPUID: leaves 0/1/7/0x40000000/0x80000000+ via X86Base.CpuId on x86/x64 guests.
///    On ARM64 guests there is no CPUID; Sentinel reports the registry processor identity
///    and says so explicitly instead of inventing values.
///  - MSRs: not readable from user mode at all (RDMSR faults outside ring 0). Sentinel
///    ships no kernel driver, so MSR entries state that plainly.
/// </summary>
public static class SurfaceDump
{
    public static SurfaceInfo Dump(bool includeAcpi, bool includeCpuid, Action<string>? log = null)
    {
        var surface = new SurfaceInfo();
        if (includeAcpi) surface.Acpi = DumpAcpi(log);
        else surface.Acpi.Error = "skipped (--skip-acpi)";
        if (includeCpuid) surface.Cpu = DumpCpu(log);
        else surface.Cpu.Note = "skipped (--skip-cpuid)";
        surface.Msrs = KnownMsrs();
        return surface;
    }

    // ---------- ACPI ----------

    /// <summary>
    /// Public ACPI table signatures (UEFI/ACPI specification registry). Windows'
    /// GetSystemFirmwareTable has no true enumeration (ID 0 returns the first table),
    /// so Sentinel probes this known list and cross-checks the hit count against the
    /// XSDT pointer-entry count. Multiple tables sharing one signature (common for
    /// SSDT) cannot be distinguished through this API — only the first is returned.
    /// </summary>
    internal static readonly string[] KnownAcpiSignatures =
    {
        "APIC", "BERT", "BGRT", "BOOT", "CSRT", "DBGP", "DBG2", "DMAR", "DSDT", "ERST",
        "FACP", "FPDT", "GTDT", "HEST", "HPET", "IVRS", "LPIT", "MCFG", "MSDM", "NFIT",
        "PCCT", "PHAT", "RGRT", "RSDT", "SLIC", "SPMI", "SRAT", "SSDT", "TCPA", "TMOR",
        "TPM2", "UEFI", "WAET", "WDAT", "WDRT", "XSDT",
    };

    internal static AcpiInfo DumpAcpi(Action<string>? log = null)
    {
        var info = new AcpiInfo();
        try
        {
            info.Enumerated = true;
            info.TablesProbed = KnownAcpiSignatures.Length;
            foreach (string requested in KnownAcpiSignatures)
            {
                try
                {
                    byte[]? raw = FetchFirmwareTable("ACPI", requested);
                    if (raw is null || raw.Length == 0) continue;
                    var table = ParseAcpiTable(requested, raw);
                    if (table is not null) { info.Tables.Add(table); log?.Invoke($"ACPI table {table.Signature} len={table.Length}"); }
                }
                catch (Exception ex)
                {
                    log?.Invoke($"ACPI table {requested} fetch failed: {ex.Message}");
                }
            }
            // RSDP is not exposed through this API on current Windows (verified live);
            // try anyway and note the outcome instead of pretending to parse it.
            var rsdpRaw = FetchFirmwareTable("ACPI", "RSDP");
            if (rsdpRaw is not null && rsdpRaw.Length >= 20)
            {
                var rsdp = ParseAcpiTable("RSDP", rsdpRaw);
                if (rsdp is not null) info.Tables.Add(rsdp);
                info.RsdpNote = "RSDP was returned by GetSystemFirmwareTable and parsed (see Tables).";
            }
            else
            {
                info.RsdpNote = "RSDP not exposed via GetSystemFirmwareTable from user mode on this Windows build; " +
                                "XSDT/RSDT pointer entries in Tables are the guest-visible substitute. " +
                                "An EL1/EL2-level RSDP walk would need kernel or host-hypervisor access.";
            }
            // SMBIOS via the 'FIRM' provider ('RSMB' table id), if the platform exposes it.
            try
            {
                if (FetchFirmwareTable("FIRM", "RSMB") is not null)
                    info.FirmProviderSignatures.Add("RSMB");
            }
            catch { /* best effort */ }

            var xsdt = info.Tables.FirstOrDefault(t => t.Signature == "XSDT");
            info.XsdtPointerEntryCount = xsdt?.PointerEntryCount;
            info.EnumerationNote =
                $"Probed {info.TablesProbed} known ACPI signatures via GetSystemFirmwareTable (no true enumeration exists). " +
                $"Matched {info.Tables.Count} table(s). " +
                (xsdt is not null
                    ? $"XSDT lists {xsdt.PointerEntryCount} pointer entries; any gap vs matched count means tables with " +
                      "signatures outside the probed list, duplicate-signature tables (SSDT), or OEM tables not reachable this way."
                    : "No XSDT matched; pointer-count cross-check unavailable.");
            info.Tables.Sort((a, b) => string.Compare(a.Signature, b.Signature, StringComparison.Ordinal));
        }
        catch (Exception ex)
        {
            info.Error = ex.Message;
        }
        return info;
    }

    internal static byte[]? FetchFirmwareTable(string providerFourCc, string tableIdFourCc)
    {
        uint provider = NativeMethods.FourCc(providerFourCc);
        uint tableId = NativeMethods.FourCcTableId(tableIdFourCc);
        uint size = NativeMethods.GetSystemFirmwareTable(provider, tableId, IntPtr.Zero, 0);
        if (size == 0) return null;
        var buf = new byte[size];
        GCHandle handle = GCHandle.Alloc(buf, GCHandleType.Pinned);
        try
        {
            uint written = NativeMethods.GetSystemFirmwareTable(provider, tableId, handle.AddrOfPinnedObject(), size);
            if (written == 0) return null;
            if (written < buf.Length) Array.Resize(ref buf, (int)written);
            return buf;
        }
        finally { handle.Free(); }
    }

    /// <summary>Pure header parser (ACPI specification, public). Unit-tested by SelfTest with synthetic tables.</summary>
    internal static AcpiTableInfo? ParseAcpiTable(string requestedSignature, byte[] raw)
    {
        if (raw.Length < 20) return null;
        string sig = Encoding.ASCII.GetString(raw, 0, 4).TrimEnd('\0', ' ');
        if (sig != "RSDP" && requestedSignature != "RSDP" && raw.Length < 36) return null;
        // RSDP does not follow the common header layout from byte 8 onward.
        if (sig == "RSDP" || requestedSignature == "RSDP")
        {
            var rsdp = new AcpiTableInfo
            {
                Signature = "RSDP",
                RequestedSignature = requestedSignature,
                Length = raw.Length >= 24 && BitConverter.ToUInt32(raw, 20) != 0 ? BitConverter.ToUInt32(raw, 20) : (uint)raw.Length,
                Revision = raw.Length > 15 ? raw[15] : (byte)0,
                OemId = raw.Length >= 15 ? Encoding.ASCII.GetString(raw, 9, 6).Trim() : null,
                Sha256 = HexSha256(raw),
            };
            // RSDP v1 checksum: sum of the first 20 bytes == 0 (mod 256).
            rsdp.ChecksumValid = raw.Take(20).Sum(b => (int)b) % 256 == 0;
            if (raw.Length >= 20) rsdp.RsdtPhysicalAddress = BitConverter.ToUInt32(raw, 16);
            if (raw.Length >= 32 && rsdp.Revision >= 2) rsdp.XsdtPhysicalAddress = BitConverter.ToUInt64(raw, 24);
            return rsdp;
        }

        uint length = BitConverter.ToUInt32(raw, 4);
        var t = new AcpiTableInfo
        {
            Signature = sig,
            RequestedSignature = requestedSignature,
            Length = length == 0 ? (uint)raw.Length : length,
            Revision = raw[8],
            OemId = Encoding.ASCII.GetString(raw, 10, 6).Trim(),
            OemTableId = Encoding.ASCII.GetString(raw, 16, 8).Trim(),
            OemRevision = BitConverter.ToUInt32(raw, 24),
            CreatorId = Encoding.ASCII.GetString(raw, 28, 4).Trim(),
            CreatorRevision = BitConverter.ToUInt32(raw, 32),
            Sha256 = HexSha256(raw),
        };
        t.ChecksumValid = raw.Sum(b => (int)b) % 256 == 0;

        if (sig is "RSDT" or "XSDT")
        {
            int entrySize = sig == "RSDT" ? 4 : 8;
            int payload = (int)t.Length - 36;
            if (payload >= 0)
            {
                int count = payload / entrySize;
                t.PointerEntryCount = count;
                for (int i = 0; i < count && i < 512; i++)
                {
                    ulong addr = entrySize == 4 ? BitConverter.ToUInt32(raw, 36 + i * 4) : BitConverter.ToUInt64(raw, 36 + i * 8);
                    t.PointerEntriesHex.Add($"0x{addr:X}");
                }
            }
        }
        return t;
    }

    private static string HexSha256(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    // ---------- CPU ----------

    internal static CpuInfo DumpCpu(Action<string>? log = null)
    {
        var cpu = new CpuInfo();
        try
        {
            using RegistryKey? k = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0", writable: false);
            cpu.RegistryProcessorNameString = k?.GetValue("ProcessorNameString") as string;
            cpu.RegistryIdentifier = k?.GetValue("Identifier") as string;
            cpu.RegistryVendorIdentifier = k?.GetValue("VendorIdentifier") as string;
        }
        catch { /* registry identity is best-effort */ }

        var arch = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture;
        bool isX86Family = arch is System.Runtime.InteropServices.Architecture.X64 or System.Runtime.InteropServices.Architecture.X86;
        if (!isX86Family)
        {
            cpu.Source = "NotApplicableOnArm64";
            cpu.Note = "Guest process is ARM64: there is no CPUID. ARM MIDR_EL1/ID registers are not readable from Windows user mode; " +
                       "the registry processor identity above is the user-mode-visible surface. " +
                       "On the M5/Aura stack this still fingerprints which virtual CPU model the hypervisor presents.";
            return cpu;
        }

        try
        {
            if (!X86Base.IsSupported) { cpu.Source = "Unavailable"; cpu.Note = "X86Base CPUID intrinsic not supported on this runtime."; return cpu; }
            cpu.Source = "CpuidX86";
            var leaf0 = X86Base.CpuId(0, 0);
            cpu.MaxBasicLeaf = (uint)leaf0.Eax;
            cpu.CpuidVendor = DecodeVendor(leaf0.Ebx, leaf0.Edx, leaf0.Ecx);
            cpu.Leaves["0x00000000/0"] = Fmt(leaf0);

            var leaf1 = X86Base.CpuId(1, 0);
            cpu.Leaves["0x00000001/0"] = Fmt(leaf1);
            cpu.HypervisorPresent = ((uint)leaf1.Ecx & 0x8000_0000) != 0;
            cpu.DecodedFeatures = DecodeLeaf1Features((uint)leaf1.Ecx, (uint)leaf1.Edx);

            if (cpu.MaxBasicLeaf >= 7)
            {
                var leaf7 = X86Base.CpuId(7, 0);
                cpu.Leaves["0x00000007/0"] = Fmt(leaf7);
            }

            var ext0 = X86Base.CpuId(unchecked((int)0x8000_0000), 0);
            cpu.MaxExtendedLeaf = (uint)ext0.Eax;
            cpu.Leaves["0x80000000/0"] = Fmt(ext0);
            if (cpu.MaxExtendedLeaf >= 0x8000_0004)
            {
                var b2 = X86Base.CpuId(unchecked((int)0x8000_0002), 0);
                var b3 = X86Base.CpuId(unchecked((int)0x8000_0003), 0);
                var b4 = X86Base.CpuId(unchecked((int)0x8000_0004), 0);
                cpu.Leaves["0x80000002/0"] = Fmt(b2);
                cpu.Leaves["0x80000003/0"] = Fmt(b3);
                cpu.Leaves["0x80000004/0"] = Fmt(b4);
                cpu.CpuidBrandString = DecodeBrand(b2, b3, b4);
            }

            if (cpu.HypervisorPresent == true)
            {
                var hv = X86Base.CpuId(0x4000_0000, 0);
                cpu.Leaves["0x40000000/0"] = Fmt(hv);
                cpu.HypervisorVendor = DecodeVendor(hv.Ebx, hv.Ecx, hv.Edx);
            }
            cpu.Note = "Leaves are raw EAX,EBX,ECX,EDX hex. 0x40000000 is only queried when the hypervisor-present bit (leaf 1 ECX.31) is set.";
        }
        catch (PlatformNotSupportedException ex)
        {
            cpu.Source = "Unavailable";
            cpu.Note = $"CPUID intrinsic unavailable on this platform: {ex.Message}";
        }
        catch (Exception ex)
        {
            cpu.Source = "Unavailable";
            cpu.Note = $"CPUID query failed: {ex.Message}";
        }
        return cpu;
    }

    internal static string DecodeVendor(int ebx, int edx, int ecx)
    {
        var bytes = new byte[12];
        BitConverter.GetBytes(ebx).CopyTo(bytes, 0);
        BitConverter.GetBytes(edx).CopyTo(bytes, 4);
        BitConverter.GetBytes(ecx).CopyTo(bytes, 8);
        return Encoding.ASCII.GetString(bytes).TrimEnd('\0', ' ');
    }

    internal static string DecodeBrand((int Eax, int Ebx, int Ecx, int Edx) b2, (int Eax, int Ebx, int Ecx, int Edx) b3, (int Eax, int Ebx, int Ecx, int Edx) b4)
    {
        var bytes = new byte[48];
        int i = 0;
        foreach (int reg in new[] { b2.Eax, b2.Ebx, b2.Ecx, b2.Edx, b3.Eax, b3.Ebx, b3.Ecx, b3.Edx, b4.Eax, b4.Ebx, b4.Ecx, b4.Edx })
        {
            BitConverter.GetBytes(reg).CopyTo(bytes, i);
            i += 4;
        }
        return Encoding.ASCII.GetString(bytes).TrimEnd('\0', ' ').Trim();
    }

    internal static List<string> DecodeLeaf1Features(uint ecx, uint edx)
    {
        var f = new List<string>();
        void Bit(uint reg, uint mask, string name) { if ((reg & mask) != 0) f.Add(name); }
        Bit(ecx, 1u << 0, "SSE3"); Bit(ecx, 1u << 12, "FMA"); Bit(ecx, 1u << 19, "SSE4.1");
        Bit(ecx, 1u << 20, "SSE4.2"); Bit(ecx, 1u << 23, "POPCNT"); Bit(ecx, 1u << 25, "AES");
        Bit(ecx, 1u << 26, "XSAVE"); Bit(ecx, 1u << 27, "OSXSAVE"); Bit(ecx, 1u << 28, "AVX");
        Bit(ecx, 1u << 30, "RDRAND"); Bit(ecx, 1u << 31, "HypervisorPresent");
        Bit(edx, 1u << 15, "CMOV"); Bit(edx, 1u << 23, "MMX"); Bit(edx, 1u << 25, "SSE");
        Bit(edx, 1u << 26, "SSE2"); Bit(edx, 1u << 28, "HTT");
        return f;
    }

    private static string Fmt((int Eax, int Ebx, int Ecx, int Edx) r) =>
        $"EAX={(uint)r.Eax:X8} EBX={(uint)r.Ebx:X8} ECX={(uint)r.Ecx:X8} EDX={(uint)r.Edx:X8}";

    // ---------- MSRs ----------

    internal static List<MsrInfo> KnownMsrs() => new()
    {
        new() { Index = "0x0000003A", Name = "IA32_FEATURE_CONTROL" },
        new() { Index = "0xC0000080", Name = "IA32_EFER" },
        new() { Index = "0xC0000082", Name = "IA32_LSTAR" },
        new() { Index = "0xC0000084", Name = "IA32_FMASK" },
        new() { Index = "0xC0000101", Name = "IA32_GS_BASE (kernel)" },
        new() { Index = "0x000001D9", Name = "IA32_DEBUGCTL" },
        new() { Index = "0x000006E7", Name = "IA32_MTRRCAP (representative)" },
        new() { Index = "ARM64:ID_AA64PFR0_EL1 etc.", Name = "ARM64 ID/sys registers (EL1 view needs kernel/hypervisor access)" },
    };
}
