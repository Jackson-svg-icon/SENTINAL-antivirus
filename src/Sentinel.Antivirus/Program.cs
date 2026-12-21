using System.Security.Principal;

namespace Sentinel;

/// <summary>
/// Sentinel CLI (MVP).
///   sentinel scan [--output FILE] [--baseline FILE] [--save-baseline FILE]
///                 [--format text|json|both] [--redact] [--verbose]
///                 [--skip-signatures] [--skip-hashes] [--skip-acpi] [--skip-cpuid]
///   sentinel drivers   [--output FILE] [--skip-signatures] [--skip-hashes] [--redact]
///   sentinel surface   [--output FILE] [--skip-acpi] [--skip-cpuid] [--redact]
///   sentinel compare --baseline FILE [--output FILE] [same scan flags]
///   sentinel self-test
///   sentinel --help | --version
/// Exit codes: 0 ok · 2 anomalies found (compare mode) · 1 usage / I/O error.
/// </summary>
internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length == 0) { PrintHelp(); return 1; }
        string command = args[0].ToLowerInvariant();
        var rest = args.Skip(1).ToArray();

        try
        {
            return command switch
            {
                "scan" => RunScan(rest, baselineRequired: false),
                "compare" => RunScan(rest, baselineRequired: true),
                "drivers" => RunDrivers(rest),
                "surface" => RunSurface(rest),
                "self-test" => SelfTest.Run(),
                "--help" or "-h" or "help" => PrintHelp(),
                "--version" or "-v" or "version" => PrintVersion(),
                _ => UnknownCommand(command),
            };
        }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine($"error: {ex.Message}");
            Console.Error.WriteLine("run `sentinel --help` for usage.");
            return 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"error: {ex.GetType().Name}: {ex.Message}");
            return 1;
        }
    }

    // ---------------- commands ----------------

    private static int RunScan(string[] args, bool baselineRequired)
    {
        var o = Options.Parse(args);
        if (baselineRequired && o.BaselinePath is null)
            throw new ArgumentException("compare requires --baseline FILE");
        if (o.BaselinePath is not null && !File.Exists(o.BaselinePath))
            throw new ArgumentException($"baseline file not found: {o.BaselinePath}");

        SentinelReport? baseline = null;
        if (o.BaselinePath is not null)
            baseline = ReportWriter.FromJson(File.ReadAllText(o.BaselinePath));

        var report = BuildReport(o, baselineForAi: baseline);

        if (baseline is not null)
        {
            var (anomalies, summary) = AnomalyComparer.Compare(baseline, report);
            report.Anomalies = anomalies;
            report.Comparison = summary;
        }

        if (o.SaveBaselinePath is not null)
        {
            // A baseline must be a clean scan, not a comparison report.
            var clean = BuildReportClean(report);
            File.WriteAllText(o.SaveBaselinePath, Finish(ReportWriter.ToJson(clean), o));
            Console.Error.WriteLine($"baseline saved: {o.SaveBaselinePath}");
        }

        if (o.PublishDir is not null)
        {
            string name = $"guest-report-{report.GeneratedUtc:yyyyMMddTHHmmssZ}-{Environment.MachineName}.json";
            string published = ReportWriter.AtomicWriteJson(o.PublishDir, name, Finish(ReportWriter.ToJson(report), o));
            Console.Error.WriteLine($"published to host channel: {published}");
        }

        Emit(report, o);

        if (report.Comparison is not null && report.Comparison.TotalAnomalies > 0)
            return 2;
        return 0;
    }

    private static SentinelReport BuildReportClean(SentinelReport r)
    {
        // Strip comparison artefacts before saving as a new baseline.
        return new SentinelReport
        {
            Tool = r.Tool, ToolVersion = r.ToolVersion, GeneratedUtc = r.GeneratedUtc,
            HostName = r.HostName, OperatingSystem = r.OperatingSystem,
            OsArchitecture = r.OsArchitecture, ProcessArchitecture = r.ProcessArchitecture,
            FrameworkDescription = r.FrameworkDescription, IsAdministrator = r.IsAdministrator,
            Integrity = r.Integrity, Drivers = r.Drivers, Surface = r.Surface,
            Anomalies = new List<Anomaly>(), Comparison = null, Warnings = r.Warnings, Ai = r.Ai,
        };
    }

    private static int RunDrivers(string[] args)
    {
        var o = Options.Parse(args);
        var report = BuildReport(o, driversOnly: true);
        Emit(report, o, textOnlySection: "drivers");
        return 0;
    }

    private static int RunSurface(string[] args)
    {
        var o = Options.Parse(args);
        var report = BuildReport(o, surfaceOnly: true);
        Emit(report, o, textOnlySection: "surface");
        return 0;
    }

    // ---------------- scan core ----------------

    private static SentinelReport BuildReport(Options o, bool driversOnly = false, bool surfaceOnly = false, SentinelReport? baselineForAi = null)
    {
        var report = new SentinelReport
        {
            GeneratedUtc = DateTimeOffset.UtcNow,
            IsAdministrator = IsElevated(),
        };
        void Log(string m) { if (o.Verbose) Console.Error.WriteLine(m); }

        if (!driversOnly && !surfaceOnly)
            report.Integrity = IntegrityChecker.Check(report.Warnings);

        if (!surfaceOnly)
        {
            Log("enumerating loaded drivers...");
            report.Drivers = DriverEnumerator.Enumerate(
                new DriverEnumerator.Options(
                    CheckSignatures: !o.SkipSignatures,
                    ComputeHashes: !o.SkipHashes,
                    Log: o.Verbose ? Log : null),
                report.Warnings);
            Log($"drivers: {report.Drivers.Count}");
        }

        if (!driversOnly)
        {
            Log("dumping ACPI/CPU surface...");
            bool includeAcpi = !o.SkipAcpi;
            bool includeCpuid = !o.SkipCpuid;
            if (driversOnly) { /* unreachable, kept for clarity */ }
            report.Surface = SurfaceDump.Dump(includeAcpi, includeCpuid, Log);
        }

        if (driversOnly)
        {
            report.Integrity = new IntegrityState();
            report.Surface = new SurfaceInfo();
        }
        if (surfaceOnly)
        {
            report.Drivers = new List<DriverInfo>();
            report.Integrity = IntegrityChecker.Check(report.Warnings);
        }
        AiScorer.Apply(report, baselineForAi);
        return report;
    }

    private static void Emit(SentinelReport report, Options o, string? textOnlySection = null)
    {
        // Stdout follows --format (default: text). --output additionally writes a file
        // (JSON unless --format text). Use --format json with a redirect for JSON-only stdout.
        bool wantJsonToStdout = o.Format == "json";
        bool wantTextToStdout = o.Format is "text" or "both";

        if (wantTextToStdout)
        {
            string text = textOnlySection switch
            {
                "drivers" => DriversText(report),
                "surface" => SurfaceText(report),
                _ => ReportWriter.ToText(report),
            };
            Console.Write(Finish(text, o));
        }
        if (wantJsonToStdout)
            Console.Write(Finish(ReportWriter.ToJson(report) + "\n", o));

        if (o.OutputPath is not null)
        {
            // A .json output path always gets JSON; --format text to a .json path is a user error we resolve in favour of JSON.
            bool fileIsJson = o.Format != "text" || o.OutputPath.EndsWith(".json", StringComparison.OrdinalIgnoreCase);
            string content = fileIsJson ? ReportWriter.ToJson(report) : ReportWriter.ToText(report);
            File.WriteAllText(o.OutputPath, Finish(content, o));
            Console.Error.WriteLine($"wrote {o.OutputPath}");
        }
    }

    private static string DriversText(SentinelReport r)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"[Drivers] {r.Drivers.Count} loaded kernel module(s)");
        foreach (var d in r.Drivers)
        {
            string flags = d.Flags.Count > 0 ? $"  FLAGS: {string.Join(",", d.Flags)}" : "";
            sb.AppendLine($"  {d.ImageName,-28} svc={d.ServiceName ?? "<no service>",-28} sig={d.Signature.Status,-20} {d.ImagePath}{flags}");
            if (d.Signature.SignerSubject is not null)
                sb.AppendLine($"      signer: {d.Signature.SignerSubject} (issuer: {d.Signature.SignerIssuer}) sha256={d.Sha256 ?? "<none>"}");
        }
        foreach (var w in r.Warnings) sb.AppendLine($"! {w}");
        return sb.ToString();
    }

    private static string SurfaceText(SentinelReport r)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("[ACPI surface]");
        if (!r.Surface.Acpi.Enumerated) sb.AppendLine($"  enumeration failed: {r.Surface.Acpi.Error}");
        foreach (var t in r.Surface.Acpi.Tables)
            sb.AppendLine($"  {t.Signature,-6} len={t.Length,-8} rev={t.Revision} csum={(t.ChecksumValid ? "ok" : "INVALID")} oem={t.OemId}/{t.OemTableId} sha256={t.Sha256}");
        sb.AppendLine("[CPU surface]");
        sb.AppendLine($"  source: {r.Surface.Cpu.Source}");
        if (r.Surface.Cpu.RegistryProcessorNameString is not null) sb.AppendLine($"  registry name: {r.Surface.Cpu.RegistryProcessorNameString}");
        if (r.Surface.Cpu.RegistryIdentifier is not null) sb.AppendLine($"  registry id:   {r.Surface.Cpu.RegistryIdentifier}");
        if (r.Surface.Cpu.CpuidVendor is not null) sb.AppendLine($"  CPUID vendor:  {r.Surface.Cpu.CpuidVendor}");
        if (r.Surface.Cpu.CpuidBrandString is not null) sb.AppendLine($"  CPUID brand:   {r.Surface.Cpu.CpuidBrandString}");
        if (r.Surface.Cpu.HypervisorPresent is not null)
            sb.AppendLine($"  hypervisor:    present={r.Surface.Cpu.HypervisorPresent} vendor={r.Surface.Cpu.HypervisorVendor ?? "<none>"}");
        foreach (var (leaf, regs) in r.Surface.Cpu.Leaves) sb.AppendLine($"  leaf {leaf}: {regs}");
        if (r.Surface.Cpu.Note is not null) sb.AppendLine($"  note: {r.Surface.Cpu.Note}");
        sb.AppendLine("[MSRs] not readable from user mode (see JSON / README).");
        foreach (var w in r.Warnings) sb.AppendLine($"! {w}");
        return sb.ToString();
    }

    private static string Finish(string rendered, Options o) => o.Redact ? ReportWriter.Redact(rendered) : rendered;

    private static bool IsElevated()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    // ---------------- options ----------------

    private sealed class Options
    {
        public string? OutputPath;
        public string? BaselinePath;
        public string? SaveBaselinePath;
        public string? PublishDir;
        public string Format = "text"; // text | json | both -- only affects stdout/file when combined with --output
        public bool Redact;
        public bool Verbose;
        public bool SkipSignatures;
        public bool SkipHashes;
        public bool SkipAcpi;
        public bool SkipCpuid;

        public static Options Parse(string[] args)
        {
            var o = new Options();
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                string Next(string flag) =>
                    i + 1 < args.Length ? args[++i] : throw new ArgumentException($"{flag} requires a value");
                switch (a)
                {
                    case "--output": case "-o": o.OutputPath = Next(a); break;
                    case "--baseline": o.BaselinePath = Next(a); break;
                    case "--save-baseline": o.SaveBaselinePath = Next(a); break;
                    case "--publish-dir": o.PublishDir = Next(a); break;
                    case "--format":
                        o.Format = Next(a).ToLowerInvariant();
                        if (o.Format is not ("text" or "json" or "both"))
                            throw new ArgumentException($"--format must be text|json|both (got {o.Format})");
                        break;
                    case "--redact": o.Redact = true; break;
                    case "--verbose" or "-v": o.Verbose = true; break;
                    case "--skip-signatures": o.SkipSignatures = true; break;
                    case "--skip-hashes": o.SkipHashes = true; break;
                    case "--skip-acpi": o.SkipAcpi = true; break;
                    case "--skip-cpuid": o.SkipCpuid = true; break;
                    case "--help" or "-h": throw new ArgumentException("help requested");
                    default: throw new ArgumentException($"unknown argument: {a}");
                }
            }
            return o;
        }
    }

    // ---------------- help ----------------

    private static int PrintHelp()
    {
        Console.WriteLine($"""
        Sentinel {SentinelReportVersion.Version} - EL2/Aura integrity monitor (Windows guest, MVP)

        Usage:
          sentinel scan [--output FILE] [--baseline FILE] [--save-baseline FILE]
                        [--format text|json|both] [--redact] [--verbose]
                        [--skip-signatures] [--skip-hashes] [--skip-acpi] [--skip-cpuid]
          sentinel compare --baseline FILE [scan options]
          sentinel drivers [--output FILE] [--skip-signatures] [--skip-hashes] [--redact]
          sentinel surface [--output FILE] [--skip-acpi] [--skip-cpuid] [--redact]
          sentinel self-test
          sentinel --help | --version

        Exit codes: 0 ok | 2 anomalies found (compare) | 1 usage/IO error.
        Run elevated for an authoritative bcdedit testsigning value.
        """);
        return 0;
    }

    private static int PrintVersion() { Console.WriteLine($"Sentinel {SentinelReportVersion.Version}"); return 0; }

    private static int UnknownCommand(string command)
    {
        Console.Error.WriteLine($"unknown command: {command}");
        PrintHelp();
        return 1;
    }
}
