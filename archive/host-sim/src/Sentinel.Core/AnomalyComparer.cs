namespace Sentinel;

/// <summary>
/// Baseline diff. Pure function over two reports (no I/O), so SelfTest can exercise it
/// with synthetic reports. Driver identity key: service name if known, else image name.
/// </summary>
public static class AnomalyComparer
{
    public static (List<Anomaly> Anomalies, ComparisonSummary Summary) Compare(SentinelReport baseline, SentinelReport current)
    {
        var anomalies = new List<Anomaly>();

        void Add(string severity, string category, string message, string? detail = null) =>
            anomalies.Add(new Anomaly { Severity = severity, Category = category, Message = message, Detail = detail });

        // ---- Drivers ----
        var baseDrivers = baseline.Drivers.ToDictionary(Key, StringComparer.OrdinalIgnoreCase);
        var curDrivers = current.Drivers.ToDictionary(Key, StringComparer.OrdinalIgnoreCase);

        foreach (var (key, cur) in curDrivers)
        {
            if (!baseDrivers.TryGetValue(key, out var baseD))
            {
                bool risky = cur.Signature.Status is "Unsigned" or "TestSignedSuspected" or "InvalidSignature" or "Expired";
                Add(risky ? "High" : "Warning", "driver-added",
                    $"New loaded driver not in baseline: {cur.ImageName} ({cur.ImagePath})",
                    $"service={cur.ServiceName ?? "<unknown>"} signature={cur.Signature.Status} sha256={cur.Sha256 ?? "<none>"}");
                continue;
            }
            if (!string.Equals(baseD.ImagePath, cur.ImagePath, StringComparison.OrdinalIgnoreCase))
                Add("Warning", "driver-path-changed",
                    $"Driver {cur.ImageName} loaded from a different path",
                    $"baseline={baseD.ImagePath} current={cur.ImagePath}");
            if (!string.Equals(baseD.Signature.Status, cur.Signature.Status, StringComparison.Ordinal))
            {
                bool degraded = cur.Signature.Status is "Unsigned" or "TestSignedSuspected" or "InvalidSignature" or "Expired";
                Add(degraded ? "High" : "Warning", "driver-signature-changed",
                    $"Driver {cur.ImageName} signature status changed: {baseD.Signature.Status} -> {cur.Signature.Status}",
                    $"signer baseline={baseD.Signature.SignerSubject ?? "<none>"} current={cur.Signature.SignerSubject ?? "<none>"}");
            }
            else if (!string.Equals(baseD.Signature.SignerThumbprint, cur.Signature.SignerThumbprint, StringComparison.OrdinalIgnoreCase)
                     && baseD.Signature.SignerThumbprint is not null && cur.Signature.SignerThumbprint is not null)
            {
                Add("Warning", "driver-signer-changed",
                    $"Driver {cur.ImageName} signer certificate changed (status unchanged: {cur.Signature.Status})",
                    $"baseline thumbprint={baseD.Signature.SignerThumbprint} current={cur.Signature.SignerThumbprint}");
            }
            if (baseD.Sha256 is not null && cur.Sha256 is not null
                && !string.Equals(baseD.Sha256, cur.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                // Legitimate driver updates change the hash too; this is a prompt to review, not proof of tampering.
                Add("Warning", "driver-hash-changed",
                    $"Driver {cur.ImageName} file hash changed since baseline (may be a legitimate update)",
                    $"baseline sha256={baseD.Sha256} current={cur.Sha256}");
            }
        }
        foreach (var (key, baseD) in baseDrivers)
        {
            if (!curDrivers.ContainsKey(key))
                Add("Info", "driver-removed",
                    $"Driver present in baseline is no longer loaded: {baseD.ImageName}",
                    $"service={baseD.ServiceName ?? "<unknown>"} was={baseD.ImagePath}");
        }

        // ---- Integrity state ----
        CompareTriState("testsigning", baseline.Integrity.TestSigning, current.Integrity.TestSigning, badWhenYes: true);
        CompareTriState("hvci", baseline.Integrity.Hvci, current.Integrity.Hvci, badWhenYes: false);
        CompareTriState("secureboot", baseline.Integrity.SecureBoot, current.Integrity.SecureBoot, badWhenYes: false);

        void CompareTriState(string label, string from, string to, bool badWhenYes)
        {
            if (string.Equals(from, to, StringComparison.OrdinalIgnoreCase)) return;
            if (from == "Unknown" || to == "Unknown")
            {
                Add("Info", $"{label}-state-unknown-change", $"{label} state changed {from} -> {to} (one side unknown; check elevation/evidence)",
                    $"baseline={from} current={to}");
                return;
            }
            bool nowBad = badWhenYes ? to == "Yes" : to == "Disabled";
            Add(nowBad ? "High" : "Info", $"{label}-changed",
                $"{label} changed: {from} -> {to}" + (nowBad ? " (security-relevant weakening)" : ""),
                $"baseline evidence={baselineEvidence(label)} current evidence={currentEvidence(label)}");
        }
        string baselineEvidence(string label) => label switch
        {
            "testsigning" => baseline.Integrity.TestSigningEvidence ?? "<none>",
            "hvci" => baseline.Integrity.HvciEvidence ?? "<none>",
            _ => baseline.Integrity.SecureBootEvidence ?? "<none>",
        };
        string currentEvidence(string label) => label switch
        {
            "testsigning" => current.Integrity.TestSigningEvidence ?? "<none>",
            "hvci" => current.Integrity.HvciEvidence ?? "<none>",
            _ => current.Integrity.SecureBootEvidence ?? "<none>",
        };

        // ---- ACPI surface ----
        var baseTables = baseline.Surface.Acpi.Tables.ToDictionary(t => t.Signature, StringComparer.OrdinalIgnoreCase);
        var curTables = current.Surface.Acpi.Tables.ToDictionary(t => t.Signature, StringComparer.OrdinalIgnoreCase);
        foreach (var (sig, cur) in curTables)
        {
            if (!baseTables.TryGetValue(sig, out var baseT))
            {
                Add("Warning", "acpi-table-added", $"ACPI table not in baseline: {sig}",
                    $"oem={cur.OemId}/{cur.OemTableId} len={cur.Length} sha256={cur.Sha256}");
                continue;
            }
            if (!string.Equals(baseT.Sha256, cur.Sha256, StringComparison.OrdinalIgnoreCase))
                Add("Warning", "acpi-table-changed", $"ACPI table {sig} content changed since baseline",
                    $"baseline len={baseT.Length} sha256={baseT.Sha256} current len={cur.Length} sha256={cur.Sha256}");
            if (!cur.ChecksumValid)
                Add("Warning", "acpi-checksum-invalid", $"ACPI table {sig} header/table checksum does not validate in current scan",
                    $"len={cur.Length}");
        }
        foreach (var sig in baseTables.Keys)
            if (!curTables.ContainsKey(sig))
                Add("Warning", "acpi-table-removed", $"ACPI table present in baseline is gone: {sig}", null);

        // ---- CPU surface ----
        var bc = baseline.Surface.Cpu; var cc = current.Surface.Cpu;
        if (!Eq(bc.CpuidVendor, cc.CpuidVendor) || !Eq(bc.CpuidBrandString, cc.CpuidBrandString)
            || !Eq(bc.RegistryIdentifier, cc.RegistryIdentifier))
        {
            Add("Warning", "cpu-identity-changed", "CPU identity presented to the guest changed since baseline",
                $"baseline vendor={bc.CpuidVendor ?? bc.RegistryIdentifier ?? "<none>"} brand={bc.CpuidBrandString ?? bc.RegistryProcessorNameString ?? "<none>"} " +
                $"current vendor={cc.CpuidVendor ?? cc.RegistryIdentifier ?? "<none>"} brand={cc.CpuidBrandString ?? cc.RegistryProcessorNameString ?? "<none>"}");
        }
        if (bc.HypervisorPresent is not null && cc.HypervisorPresent is not null && bc.HypervisorPresent != cc.HypervisorPresent)
            Add("Warning", "cpu-hypervisor-bit-changed", $"CPUID hypervisor-present bit changed: {bc.HypervisorPresent} -> {cc.HypervisorPresent}",
                $"baseline hypervisor vendor={bc.HypervisorVendor ?? "<none>"} current={cc.HypervisorVendor ?? "<none>"}");

        var summary = new ComparisonSummary
        {
            BaselineToolVersion = baseline.ToolVersion,
            BaselineGeneratedUtc = baseline.GeneratedUtc,
            DriverCountBaseline = baseline.Drivers.Count,
            DriverCountCurrent = current.Drivers.Count,
            TotalAnomalies = anomalies.Count,
            HighAnomalies = anomalies.Count(a => a.Severity == "High"),
            WarningAnomalies = anomalies.Count(a => a.Severity == "Warning"),
        };
        return (anomalies, summary);
    }

    private static string Key(DriverInfo d) =>
        !string.IsNullOrEmpty(d.ServiceName) ? $"svc:{d.ServiceName}" : $"img:{d.ImageName}";

    private static bool Eq(string? a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
}
