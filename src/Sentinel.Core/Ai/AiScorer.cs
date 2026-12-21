using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sentinel;

/// <summary>
/// Local tiny-AI risk scoring. Three logistic-regression (soft perceptron) models —
/// driver / surface / device — trained offline by tools/train_model.py on synthetic
/// feature templates and embedded as Ai/model.json. Inference is a dot product +
/// sigmoid, runs fully offline, and produces triage scores only: the deterministic
/// signature checks and baseline diff in this repo remain authoritative. A high AI
/// score means "review this", never "delete this" (the MVP has no remediation).
/// </summary>
public static class AiScorer
{
    public sealed class AiModelFile
    {
        public string Format { get; set; } = "";
        public string TrainedOn { get; set; } = "";
        public string Warning { get; set; } = "";
        public Dictionary<string, SubModel> Models { get; set; } = new();
    }

    public sealed class SubModel
    {
        public List<string> Features { get; set; } = new();
        public List<double> Weights { get; set; } = new();
        public double Bias { get; set; }
        public double Threshold { get; set; } = 0.5;
    }

    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };
    private static AiModelFile? _model;
    private static bool _loadAttempted;
    private static string? _loadError;

    public static AiModelFile? LoadDefault()
    {
        if (_loadAttempted) return _model;
        _loadAttempted = true;
        try
        {
            var asm = typeof(AiScorer).Assembly;
            string? name = asm.GetManifestResourceNames().FirstOrDefault(n => n.EndsWith("model.json", StringComparison.OrdinalIgnoreCase));
            if (name is null) { _loadError = "embedded model.json not found"; return null; }
            using var stream = asm.GetManifestResourceStream(name)!;
            using var reader = new StreamReader(stream);
            _model = JsonSerializer.Deserialize<AiModelFile>(reader.ReadToEnd(), JsonOptions);
            if (_model is null || _model.Models.Count == 0) _loadError = "model.json deserialized empty";
            return _model;
        }
        catch (Exception ex)
        {
            _loadError = ex.Message;
            return null;
        }
    }

    public static string? LoadError => _loadError;

    /// <summary>Sigmoid(dot(weights, features-by-name) + bias). Missing features count as 0 and are reported in <paramref name="missing"/>.</summary>
    public static double? Score(string modelName, IReadOnlyDictionary<string, double> features, out List<string> missing)
    {
        missing = new List<string>();
        var model = LoadDefault();
        if (model is null || !model.Models.TryGetValue(modelName, out var sub)) return null;
        if (sub.Features.Count != sub.Weights.Count) return null;
        double z = sub.Bias;
        for (int i = 0; i < sub.Features.Count; i++)
        {
            if (features.TryGetValue(sub.Features[i], out double v))
                z += sub.Weights[i] * Math.Clamp(v, 0.0, 1.0);
            else
                missing.Add(sub.Features[i]);
        }
        return 1.0 / (1.0 + Math.Exp(-Math.Clamp(z, -30, 30)));
    }

    public static string VerdictFor(string modelName, double score)
    {
        double threshold = 0.5;
        var model = LoadDefault();
        if (model is not null && model.Models.TryGetValue(modelName, out var sub)) threshold = sub.Threshold;
        if (score >= Math.Max(0.8, threshold + 0.3)) return "HighRisk";
        if (score >= threshold) return "Suspicious";
        return "LowRisk";
    }

    /// <summary>Applies driver + surface models to a report. Baseline (if any) enables drift features.</summary>
    public static void Apply(SentinelReport report, SentinelReport? baseline)
    {
        var model = LoadDefault();
        report.Ai.AiModelLoaded = model is not null;
        report.Ai.ModelTrainedOn = model?.TrainedOn;
        if (model is null)
        {
            report.Ai.Note = $"AI model unavailable ({_loadError ?? "unknown error"}); deterministic checks only.";
            return;
        }

        var baselineByKey = baseline?.Drivers.ToDictionary(
            d => !string.IsNullOrEmpty(d.ServiceName) ? $"svc:{d.ServiceName}" : $"img:{d.ImageName}",
            StringComparer.OrdinalIgnoreCase);

        double? highest = null;
        foreach (var d in report.Drivers)
        {
            DriverInfo? match = null;
            if (baselineByKey is not null)
            {
                string key = !string.IsNullOrEmpty(d.ServiceName) ? $"svc:{d.ServiceName}" : $"img:{d.ImageName}";
                baselineByKey.TryGetValue(key, out match);
            }
            var feats = FeatureExtractor.DriverFeatures(d, match);
            double? score = Score("driver", feats, out _);
            if (score is null) continue;
            d.AiRiskScore = Math.Round(score.Value, 4);
            d.AiVerdict = VerdictFor("driver", score.Value);
            if (d.AiVerdict == "HighRisk") { report.Ai.DriversHighRisk++; d.Flags.Add("ai-high-risk"); }
            if (d.AiVerdict == "Suspicious") { report.Ai.DriversSuspicious++; d.Flags.Add("ai-suspicious"); }
            if (highest is null || score > highest) highest = score;
        }
        report.Ai.DriverHighestRisk = highest is null ? null : Math.Round(highest.Value, 4);

        var surfaceFeats = FeatureExtractor.SurfaceFeatures(report, baseline);
        double? surfaceScore = Score("surface", surfaceFeats, out _);
        if (surfaceScore is not null)
        {
            report.Surface.AiRiskScore = Math.Round(surfaceScore.Value, 4);
            report.Surface.AiVerdict = VerdictFor("surface", surfaceScore.Value);
            report.Ai.SurfaceRisk = report.Surface.AiRiskScore;
            report.Ai.SurfaceVerdict = report.Surface.AiVerdict;
        }

        var candidates = new[] { report.Ai.DriverHighestRisk, report.Ai.SurfaceRisk };
        report.Ai.OverallRisk = candidates.Where(c => c is not null).Select(c => c!.Value).DefaultIfEmpty(0).Max();
        if (candidates.All(c => c is null)) report.Ai.OverallRisk = null;
        report.Ai.Note = "AI = tiny logistic models trained on synthetic templates (tools/train_model.py). " +
                         "Scores are triage for human review; signature verification and the baseline diff are authoritative. " +
                         (model.Warning ?? "");
    }
}

/// <summary>
/// Feature extraction. Feature NAMES are the contract with tools/train_model.py;
/// the scorer looks values up by name from the model file, so order drift is safe.
/// All features are in [0,1].
/// </summary>
public static class FeatureExtractor
{
    public static Dictionary<string, double> DriverFeatures(DriverInfo d, DriverInfo? baseline)
    {
        double B(bool b) => b ? 1.0 : 0.0;
        string status = d.Signature.Status;
        return new Dictionary<string, double>
        {
            ["unsigned"] = B(status == "Unsigned"),
            ["test_signed_suspected"] = B(status == "TestSignedSuspected"),
            ["invalid_signature"] = B(status is "InvalidSignature" or "Expired"),
            ["unknown_signature"] = B(status == "Unknown"),
            ["self_signed_signer"] = B(d.Signature.SignerSelfSigned == true),
            ["chain_untrusted"] = B(d.Signature.ChainBuildsToTrustedRoot == false),
            ["path_outside_standard"] = B(d.Flags.Contains("path-outside-system32-or-driverstore")),
            ["no_service_entry"] = B(string.IsNullOrEmpty(d.ServiceName)),
            ["boot_start_service"] = B(d.ServiceStart == 0),
            ["hash_changed_vs_baseline"] = B(baseline?.Sha256 is not null && d.Sha256 is not null
                && !string.Equals(baseline.Sha256, d.Sha256, StringComparison.OrdinalIgnoreCase)),
            ["signature_changed_vs_baseline"] = B(baseline is not null
                && !string.Equals(baseline.Signature.Status, status, StringComparison.Ordinal)),
            ["signer_changed_vs_baseline"] = B(baseline?.Signature.SignerThumbprint is not null && d.Signature.SignerThumbprint is not null
                && !string.Equals(baseline.Signature.SignerThumbprint, d.Signature.SignerThumbprint, StringComparison.OrdinalIgnoreCase)),
        };
    }

    public static Dictionary<string, double> SurfaceFeatures(SentinelReport current, SentinelReport? baseline)
    {
        double B(bool b) => b ? 1.0 : 0.0;
        var tables = current.Surface.Acpi.Tables;
        double invalidRatio = tables.Count == 0 ? 0 : (double)tables.Count(t => !t.ChecksumValid) / tables.Count;

        double changed = 0, added = 0, removed = 0;
        if (baseline is not null)
        {
            var baseBySig = baseline.Surface.Acpi.Tables.ToDictionary(t => t.Signature, StringComparer.OrdinalIgnoreCase);
            var curBySig = tables.ToDictionary(t => t.Signature, StringComparer.OrdinalIgnoreCase);
            int both = 0, diff = 0;
            foreach (var (sig, cur) in curBySig)
            {
                if (baseBySig.TryGetValue(sig, out var b))
                {
                    both++;
                    if (!string.Equals(b.Sha256, cur.Sha256, StringComparison.OrdinalIgnoreCase)) diff++;
                }
            }
            changed = both == 0 ? 0 : (double)diff / Math.Max(1, baseline.Surface.Acpi.Tables.Count);
            added = tables.Count == 0 ? 0 : (double)curBySig.Keys.Count(k => !baseBySig.ContainsKey(k)) / Math.Max(1, tables.Count);
            removed = baseline.Surface.Acpi.Tables.Count == 0 ? 0
                : (double)baseBySig.Keys.Count(k => !curBySig.ContainsKey(k)) / Math.Max(1, baseline.Surface.Acpi.Tables.Count);
        }

        double mismatch = 0;
        int? xsdtCount = current.Surface.Acpi.XsdtPointerEntryCount ?? tables.FirstOrDefault(t => t.Signature == "XSDT")?.PointerEntryCount;
        if (xsdtCount is > 0) mismatch = Math.Clamp((xsdtCount.Value - tables.Count) / (double)xsdtCount.Value, 0, 1);

        bool cpuChanged = baseline is not null &&
            (!Eq(baseline.Surface.Cpu.CpuidVendor, current.Surface.Cpu.CpuidVendor)
             || !Eq(baseline.Surface.Cpu.CpuidBrandString, current.Surface.Cpu.CpuidBrandString)
             || !Eq(baseline.Surface.Cpu.RegistryIdentifier, current.Surface.Cpu.RegistryIdentifier));
        bool hvChanged = baseline?.Surface.Cpu.HypervisorPresent is not null && current.Surface.Cpu.HypervisorPresent is not null
            && baseline.Surface.Cpu.HypervisorPresent != current.Surface.Cpu.HypervisorPresent;

        double Tri(string state, string bad) => state == bad ? 1.0 : state == "Unknown" ? 0.5 : 0.0;

        return new Dictionary<string, double>
        {
            ["acpi_checksum_invalid_ratio"] = invalidRatio,
            ["acpi_changed_ratio"] = changed,
            ["acpi_added_ratio"] = added,
            ["acpi_removed_ratio"] = removed,
            ["xsdt_mismatch_ratio"] = mismatch,
            ["cpu_identity_changed"] = B(cpuChanged),
            ["hypervisor_bit_changed"] = B(hvChanged),
            ["hvci_disabled"] = Tri(current.Integrity.Hvci, "Disabled"),
            ["secureboot_disabled"] = Tri(current.Integrity.SecureBoot, "Disabled"),
            ["testsigning_on"] = current.Integrity.TestSigning == "Yes" ? 1.0 : current.Integrity.TestSigning == "Unknown" ? 0.5 : 0.0,
        };
    }

    public static Dictionary<string, double> DeviceFeatures(DeviceInfo device, double keysPerSecond, bool regularBurst, bool sustainedHighRate, bool isNew)
    {
        double B(bool b) => b ? 1.0 : 0.0;
        bool hid = device.IsKeyboardHid;
        return new Dictionary<string, double>
        {
            ["is_keyboard_hid"] = B(hid),
            ["report_rate_norm"] = Math.Clamp(keysPerSecond / 100.0, 0, 1),
            ["unknown_vendor"] = B(device.UnknownVendor),
            ["new_device"] = B(isNew),
            ["regular_burst"] = B(regularBurst),
            ["sustained_high_rate"] = B(sustainedHighRate),
            ["hid_over_usb"] = B(hid && string.Equals(device.Transport, "USB", StringComparison.OrdinalIgnoreCase)),
            ["spoofed_class"] = B(hid && device.UnknownVendor),
        };
    }

    private static bool Eq(string? a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
}
