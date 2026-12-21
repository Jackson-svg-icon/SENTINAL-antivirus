using System.Text.Json.Serialization;

namespace Sentinel;

/// <summary>Top-level report. Serialized to JSON; also used as the baseline format.</summary>
public sealed class SentinelReport
{
    public string Tool { get; set; } = "Sentinel";
    public string ToolVersion { get; set; } = SentinelReportVersion.Version;
    public DateTimeOffset GeneratedUtc { get; set; } = DateTimeOffset.UtcNow;
    public string HostName { get; set; } = Environment.MachineName;
    public string OperatingSystem { get; set; } = System.Runtime.InteropServices.RuntimeInformation.OSDescription;
    public string OsArchitecture { get; set; } = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString();
    public string ProcessArchitecture { get; set; } = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString();
    public string FrameworkDescription { get; set; } = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription;
    public bool IsAdministrator { get; set; }

    public IntegrityState Integrity { get; set; } = new();
    public List<DriverInfo> Drivers { get; set; } = new();
    public SurfaceInfo Surface { get; set; } = new();
    public List<Anomaly> Anomalies { get; set; } = new();
    public ComparisonSummary? Comparison { get; set; }
    public AiSummary Ai { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
}

public static class SentinelReportVersion
{
    public const string Version = "0.1.0";
}

public sealed class IntegrityState
{
    /// <summary>"Enabled" | "Disabled" | "Unknown"</summary>
    public string SecureBoot { get; set; } = "Unknown";
    public string? SecureBootEvidence { get; set; }

    /// <summary>"Enabled" | "Disabled" | "Unknown"</summary>
    public string VirtualizationBasedSecurity { get; set; } = "Unknown";
    public string? VirtualizationBasedSecurityEvidence { get; set; }

    /// <summary>"Enabled" | "Disabled" | "Unknown"</summary>
    public string Hvci { get; set; } = "Unknown";
    public string? HvciEvidence { get; set; }

    /// <summary>"Yes" | "No" | "Unknown" (requires elevation for bcdedit on most systems)</summary>
    public string TestSigning { get; set; } = "Unknown";
    public string? TestSigningEvidence { get; set; }

    public Dictionary<string, string> RawRegistryValues { get; set; } = new();
}

public sealed class DriverInfo
{
    public string? ServiceName { get; set; }
    public string ImageName { get; set; } = "";
    public string ImagePath { get; set; } = "";
    public ulong BaseAddress { get; set; }
    public ulong Size { get; set; }

    /// <summary>Service registry Type: 1=kernel driver, 2=file-system driver, 8=driver recognizer.</summary>
    public int? ServiceType { get; set; }
    /// <summary>Service registry Start: 0=boot, 1=system, 2=auto, 3=manual, 4=disabled.</summary>
    public int? ServiceStart { get; set; }
    public string? ServiceStateFromScm { get; set; }
    public string? CompanyName { get; set; }
    public string? FileVersion { get; set; }
    public string? Sha256 { get; set; }

    public SignatureInfo Signature { get; set; } = new();
    public List<string> Flags { get; set; } = new();
    /// <summary>Tiny logistic model risk score in [0,1] (synthetic-trained; triage only). Null if AI unavailable.</summary>
    public double? AiRiskScore { get; set; }
    public string? AiVerdict { get; set; }
}

public sealed class SignatureInfo
{
    /// <summary>Signed | Unsigned | TestSignedSuspected | InvalidSignature | Expired | Unknown | Skipped | FileNotFound</summary>
    public string Status { get; set; } = "Unknown";
    public string? WinTrustError { get; set; }
    /// <summary>How the verdict was reached (embedded PKCS7 digest / catalog / unavailable), for auditability.</summary>
    public string? VerificationDetail { get; set; }
    public string? SignerSubject { get; set; }
    public string? SignerIssuer { get; set; }
    public string? SignerThumbprint { get; set; }
    public DateTimeOffset? SignerNotBefore { get; set; }
    public DateTimeOffset? SignerNotAfter { get; set; }
    public bool? SignerSelfSigned { get; set; }
    public bool? ChainBuildsToTrustedRoot { get; set; }
    public string? Note { get; set; }
}

public sealed class SurfaceInfo
{
    public AcpiInfo Acpi { get; set; } = new();
    public CpuInfo Cpu { get; set; } = new();
    public List<MsrInfo> Msrs { get; set; } = new();
    public double? AiRiskScore { get; set; }
    public string? AiVerdict { get; set; }
}

public sealed class AiSummary
{
    public bool AiModelLoaded { get; set; }
    public string? ModelTrainedOn { get; set; }
    public double? DriverHighestRisk { get; set; }
    public int DriversHighRisk { get; set; }
    public int DriversSuspicious { get; set; }
    public double? SurfaceRisk { get; set; }
    public string? SurfaceVerdict { get; set; }
    public double? OverallRisk { get; set; }
    public string? Note { get; set; }
}

public sealed class AcpiInfo
{
    public bool Enumerated { get; set; }
    public string? Error { get; set; }
    public List<AcpiTableInfo> Tables { get; set; } = new();
    /// <summary>Signatures reachable via the 'FIRM' firmware provider (e.g. RSMB), if any.</summary>
    public List<string> FirmProviderSignatures { get; set; } = new();
    /// <summary>How many known ACPI signatures were probed (GetSystemFirmwareTable has no true enumeration).</summary>
    public int TablesProbed { get; set; }
    /// <summary>Pointer entries in XSDT, when an XSDT table was fetched. Compare with Tables.Count.</summary>
    public int? XsdtPointerEntryCount { get; set; }
    public string? EnumerationNote { get; set; }
    public string? RsdpNote { get; set; }
}

public sealed class AcpiTableInfo
{
    public string Signature { get; set; } = "";
    public string RequestedSignature { get; set; } = "";
    public uint Length { get; set; }
    public byte Revision { get; set; }
    public bool ChecksumValid { get; set; }
    public string? OemId { get; set; }
    public string? OemTableId { get; set; }
    public uint? OemRevision { get; set; }
    public string? CreatorId { get; set; }
    public uint? CreatorRevision { get; set; }
    public string Sha256 { get; set; } = "";
    // RSDP-specific
    public ulong? RsdtPhysicalAddress { get; set; }
    public ulong? XsdtPhysicalAddress { get; set; }
    // RSDT/XSDT-specific
    public int? PointerEntryCount { get; set; }
    public List<string> PointerEntriesHex { get; set; } = new();
}

public sealed class CpuInfo
{
    /// <summary>x86/x64 CPUID, or NotApplicableOnArm64, or Unavailable.</summary>
    public string Source { get; set; } = "Unavailable";
    public string? RegistryProcessorNameString { get; set; }
    public string? RegistryIdentifier { get; set; }
    public string? RegistryVendorIdentifier { get; set; }
    public string? CpuidVendor { get; set; }
    public string? CpuidBrandString { get; set; }
    public uint? MaxBasicLeaf { get; set; }
    public uint? MaxExtendedLeaf { get; set; }
    public bool? HypervisorPresent { get; set; }
    public string? HypervisorVendor { get; set; }
    public Dictionary<string, string> Leaves { get; set; } = new();
    public List<string> DecodedFeatures { get; set; } = new();
    public string? Note { get; set; }
}

public sealed class MsrInfo
{
    public string Index { get; set; } = "";
    public string Name { get; set; } = "";
    public string Status { get; set; } = "NotAccessibleFromUserMode";
    public string Note { get; set; } = "RDMSR is privileged (ring 0). Sentinel ships no kernel driver in the MVP, so no MSR values are read.";
}

public sealed class Anomaly
{
    /// <summary>Info | Warning | High</summary>
    public string Severity { get; set; } = "Info";
    public string Category { get; set; } = "";
    public string Message { get; set; } = "";
    public string? Detail { get; set; }
}

public sealed class ComparisonSummary
{
    public string BaselineToolVersion { get; set; } = "";
    public DateTimeOffset BaselineGeneratedUtc { get; set; }
    public int DriverCountBaseline { get; set; }
    public int DriverCountCurrent { get; set; }
    public int TotalAnomalies { get; set; }
    public int HighAnomalies { get; set; }
    public int WarningAnomalies { get; set; }
}
