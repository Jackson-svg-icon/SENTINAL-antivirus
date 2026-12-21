using System.Text;
using System.Text.Json;

namespace Sentinel;

/// <summary>JSON + human-readable rendering, and --redact post-processing.</summary>
public static class ReportWriter
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    public static string ToJson(SentinelReport report) => JsonSerializer.Serialize(report, JsonOptions);

    /// <summary>
    /// Atomic publish for the guest→host telemetry channel: write to a temp name in the
    /// same folder, then rename — the host consumer only ever sees complete JSON files
    /// (works over shared folders / virtio-fs on the Aura stack).
    /// </summary>
    public static string AtomicWriteJson(string dir, string baseName, string content)
    {
        Directory.CreateDirectory(dir);
        string finalPath = Path.Combine(dir, baseName);
        string tmpPath = finalPath + ".tmp-" + Guid.NewGuid().ToString("N");
        File.WriteAllText(tmpPath, content);
        File.Move(tmpPath, finalPath);
        return finalPath;
    }

    public static SentinelReport FromJson(string json) =>
        JsonSerializer.Deserialize<SentinelReport>(json, JsonOptions)
        ?? throw new InvalidOperationException("baseline JSON deserialized to null");

    /// <summary>Replaces hostname and the current user's profile path segment. Applied to rendered output.</summary>
    public static string Redact(string rendered)
    {
        string user = Environment.UserName;
        string host = Environment.MachineName;
        var sb = new StringBuilder(rendered);
        if (!string.IsNullOrEmpty(host))
            sb.Replace(host, "REDACTED-HOST");
        if (!string.IsNullOrEmpty(user))
        {
            sb.Replace($"\\Users\\{user}\\", "\\Users\\REDACTED\\");
            sb.Replace($"/Users/{user}/", "/Users/REDACTED/");
            sb.Replace(user, "REDACTED-USER");
        }
        return sb.ToString();
    }

    public static string ToText(SentinelReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Sentinel integrity report");
        sb.AppendLine("=========================");
        sb.AppendLine($"Tool:        {r.Tool} {r.ToolVersion}");
        sb.AppendLine($"Generated:   {r.GeneratedUtc:yyyy-MM-ddTHH:mm:ssZ} (UTC)");
        sb.AppendLine($"Host:        {r.HostName}");
        sb.AppendLine($"OS:          {r.OperatingSystem} ({r.OsArchitecture})");
        sb.AppendLine($"Process:     {r.ProcessArchitecture}, elevated={r.IsAdministrator}");
        sb.AppendLine();

        sb.AppendLine("[Integrity]");
        sb.AppendLine($"  Secure Boot:          {r.Integrity.SecureBoot}  ({r.Integrity.SecureBootEvidence})");
        sb.AppendLine($"  VBS:                  {r.Integrity.VirtualizationBasedSecurity}  ({r.Integrity.VirtualizationBasedSecurityEvidence})");
        sb.AppendLine($"  HVCI/Memory Integrity:{r.Integrity.Hvci,8}  ({r.Integrity.HvciEvidence})");
        sb.AppendLine($"  Test signing:         {r.Integrity.TestSigning}  ({r.Integrity.TestSigningEvidence})");
        sb.AppendLine();

        sb.AppendLine($"[Drivers] {r.Drivers.Count} loaded kernel module(s)");
        foreach (var d in r.Drivers)
        {
            string svc = d.ServiceName ?? "<no service>";
            string flags = d.Flags.Count > 0 ? $"  FLAGS: {string.Join(",", d.Flags)}" : "";
            sb.AppendLine($"  {d.ImageName,-28} svc={svc,-28} sig={d.Signature.Status,-20} {d.ImagePath}{flags}");
            if (d.Signature.SignerSubject is not null)
                sb.AppendLine($"      signer: {d.Signature.SignerSubject} (issuer: {d.Signature.SignerIssuer})");
        }
        sb.AppendLine();

        sb.AppendLine("[ACPI surface]");
        if (!r.Surface.Acpi.Enumerated)
            sb.AppendLine($"  enumeration failed: {r.Surface.Acpi.Error}");
        else
        {
            foreach (var t in r.Surface.Acpi.Tables)
                sb.AppendLine($"  {t.Signature,-6} len={t.Length,-8} rev={t.Revision} csum={(t.ChecksumValid ? "ok" : "INVALID")} oem={t.OemId}/{t.OemTableId} sha256={t.Sha256[..12]}...");
            if (r.Surface.Acpi.FirmProviderSignatures.Count > 0)
                sb.AppendLine($"  FIRM provider signatures: {string.Join(", ", r.Surface.Acpi.FirmProviderSignatures.Select(s => s.Trim()))}");
        }
        sb.AppendLine();

        sb.AppendLine("[CPU surface]");
        sb.AppendLine($"  source: {r.Surface.Cpu.Source}");
        if (r.Surface.Cpu.RegistryProcessorNameString is not null) sb.AppendLine($"  registry name: {r.Surface.Cpu.RegistryProcessorNameString}");
        if (r.Surface.Cpu.RegistryIdentifier is not null) sb.AppendLine($"  registry id:   {r.Surface.Cpu.RegistryIdentifier}");
        if (r.Surface.Cpu.CpuidVendor is not null) sb.AppendLine($"  CPUID vendor:  {r.Surface.Cpu.CpuidVendor}");
        if (r.Surface.Cpu.CpuidBrandString is not null) sb.AppendLine($"  CPUID brand:   {r.Surface.Cpu.CpuidBrandString}");
        if (r.Surface.Cpu.HypervisorPresent is not null)
            sb.AppendLine($"  hypervisor:    present={r.Surface.Cpu.HypervisorPresent} vendor={r.Surface.Cpu.HypervisorVendor ?? "<none>"}");
        foreach (var (leaf, regs) in r.Surface.Cpu.Leaves) sb.AppendLine($"  leaf {leaf}: {regs}");
        if (r.Surface.Cpu.DecodedFeatures.Count > 0) sb.AppendLine($"  features: {string.Join(", ", r.Surface.Cpu.DecodedFeatures)}");
        if (r.Surface.Cpu.Note is not null) sb.AppendLine($"  note: {r.Surface.Cpu.Note}");
        sb.AppendLine();

        sb.AppendLine("[MSRs]");
        sb.AppendLine("  No MSR values are read: RDMSR requires ring 0 and Sentinel ships no kernel driver.");
        foreach (var m in r.Surface.Msrs) sb.AppendLine($"  {m.Index,-28} {m.Name} [{m.Status}]");
        sb.AppendLine();

        sb.AppendLine("[AI risk (triage only)]");
        if (!r.Ai.AiModelLoaded)
            sb.AppendLine($"  model unavailable: {r.Ai.Note}");
        else
        {
            sb.AppendLine($"  overall={r.Ai.OverallRisk?.ToString("F2") ?? "-"}  driverHighest={r.Ai.DriverHighestRisk?.ToString("F2") ?? "-"} (high={r.Ai.DriversHighRisk}, suspicious={r.Ai.DriversSuspicious})  surface={r.Ai.SurfaceRisk?.ToString("F2") ?? "-"} ({r.Ai.SurfaceVerdict ?? "-"})");
            sb.AppendLine($"  model: {r.Ai.ModelTrainedOn}");
            sb.AppendLine($"  note: {r.Ai.Note}");
        }
        sb.AppendLine();

        if (r.Comparison is not null)
        {
            sb.AppendLine("[Baseline comparison]");
            sb.AppendLine($"  baseline: {r.Comparison.BaselineGeneratedUtc:yyyy-MM-ddTHH:mm:ssZ}Z (Sentinel {r.Comparison.BaselineToolVersion})");
            sb.AppendLine($"  drivers: baseline={r.Comparison.DriverCountBaseline} current={r.Comparison.DriverCountCurrent}");
            sb.AppendLine($"  anomalies: total={r.Comparison.TotalAnomalies} high={r.Comparison.HighAnomalies} warning={r.Comparison.WarningAnomalies}");
            foreach (var a in r.Anomalies)
            {
                sb.AppendLine($"  [{a.Severity}] ({a.Category}) {a.Message}");
                if (a.Detail is not null) sb.AppendLine($"      {a.Detail}");
            }
            if (r.Anomalies.Count == 0) sb.AppendLine("  (no anomalies)");
            sb.AppendLine();
        }

        if (r.Warnings.Count > 0)
        {
            sb.AppendLine("[Warnings]");
            foreach (var w in r.Warnings) sb.AppendLine($"  ! {w}");
            sb.AppendLine();
        }
        return sb.ToString();
    }
}
