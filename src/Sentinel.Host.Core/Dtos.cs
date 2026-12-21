namespace Sentinel.Host;

/// <summary>
/// Guest report schema subset consumed by the host. Mirrors the camelCase JSON
/// emitted by Sentinel.Antivirus (Sentinel.Core Models.cs) — the host deliberately
/// depends only on the schema, not on the Windows-only sensor assembly.
/// </summary>
public sealed class GuestReport
{
    public string Tool { get; set; } = "";
    public string ToolVersion { get; set; } = "";
    public DateTimeOffset GeneratedUtc { get; set; }
    public string HostName { get; set; } = "";
    public List<GuestDriver> Drivers { get; set; } = new();
    public GuestIntegrity? Integrity { get; set; }
    public GuestSurface? Surface { get; set; }
}

public sealed class GuestDriver
{
    public string? ServiceName { get; set; }
    public string ImageName { get; set; } = "";
    public string ImagePath { get; set; } = "";
    public ulong Size { get; set; }
    public string? Sha256 { get; set; }
    public GuestSignature? Signature { get; set; }
    public double? AiRiskScore { get; set; }
    public string? AiVerdict { get; set; }
}

public sealed class GuestSignature
{
    public string Status { get; set; } = "Unknown";
    public string? SignerSubject { get; set; }
    public string? VerificationDetail { get; set; }
}

public sealed class GuestIntegrity
{
    public string SecureBoot { get; set; } = "Unknown";
    public string Hvci { get; set; } = "Unknown";
    public string TestSigning { get; set; } = "Unknown";
}

public sealed class GuestSurface
{
    public GuestAcpi? Acpi { get; set; }
    public GuestCpu? Cpu { get; set; }
}

public sealed class GuestAcpi
{
    public List<GuestAcpiTable> Tables { get; set; } = new();
}

public sealed class GuestAcpiTable
{
    public string Signature { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public bool ChecksumValid { get; set; } = true;
    public uint Length { get; set; }
}

public sealed class GuestCpu
{
    public string? CpuidVendor { get; set; }
    public string? CpuidBrandString { get; set; }
    public bool? HypervisorPresent { get; set; }
}

/// <summary>Host-side verdict emitted after consuming a guest report.</summary>
public sealed class HostReport
{
    public string Tool { get; set; } = "Sentinel.Host";
    public DateTimeOffset GeneratedUtc { get; set; } = DateTimeOffset.UtcNow;
    public string? GuestToolVersion { get; set; }
    public DateTimeOffset? GuestReportUtc { get; set; }
    public int GuestDriverCount { get; set; }
    public Dictionary<string, int> OwnershipSummary { get; set; } = new();
    public List<HostAlert> Alerts { get; set; } = new();
    public List<string> AuditTrail { get; set; } = new();
}

public sealed class HostAlert
{
    /// <summary>Info | Warning | Critical</summary>
    public string Severity { get; set; } = "Info";
    public string Category { get; set; } = "";
    public string Message { get; set; } = "";
    public string? Detail { get; set; }
}
