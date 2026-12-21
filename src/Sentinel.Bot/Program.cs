using System.Text.Json;
using Sentinel;

namespace Sentinel.Bot;

/// <summary>
/// Sentinel Bot — the lightweight watch half of Sentinel (the Antivirus exe does
/// scan/compare). The Bot polls the guest-visible USB/HID inventory for new devices
/// and watches key-event timing for BadUSB-style injection bursts, scores what it
/// sees with the local AI model, and appends alerts as JSONL. Alert-only: it never
/// blocks devices, swallows keystrokes, or quarantines files in the MVP.
///
/// Usage:
///   Sentinel.Bot [--duration N] [--interval N] [--log FILE] [--threshold N]
///                [--baseline FILE] [--rescan-on-alert] [--no-keyboard-hook] [--verbose]
///   Sentinel.Bot --once [--baseline FILE]     single inventory snapshot + scores
///   Sentinel.Bot --simulate-badusb            synthetic burst demo (no real keystrokes)
/// Exit: 0 clean/finish · 2 high-risk alert seen · 1 usage/IO error.
/// </summary>
internal static class Program
{
    private static readonly object LogLock = new();
    private static string _logPath = "sentinel-bot-alerts.jsonl";
    private static bool _verbose;
    private static int _alertCount;
    private static int _highRiskCount;

    private static int Main(string[] args)
    {
        var o = Options.Parse(args);
        _logPath = o.LogPath;
        _verbose = o.Verbose;

        try
        {
            if (o.SimulateBadUsb && !o.Watch)
                return RunSimulation(o);
            if (o.SimulateBadUsb)
                RunSimulation(o);
            if (o.Once)
                return RunOnce(o);
            return RunWatch(o);
        }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine($"error: {ex.Message}");
            return 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"error: {ex.GetType().Name}: {ex.Message}");
            return 1;
        }
    }

    // ---------------- once ----------------

    private static int RunOnce(Options o)
    {
        var warnings = new List<string>();
        var devices = DeviceInventory.Enumerate(warnings);
        Console.WriteLine($"[Sentinel Bot] device inventory: {devices.Count} USB/HID instance(s)");
        foreach (var d in devices)
        {
            var feats = FeatureExtractor.DeviceFeatures(d, keysPerSecond: 0, regularBurst: false, sustainedHighRate: false, isNew: false);
            double? score = AiScorer.Score("device", feats, out _);
            string verdict = score is null ? "NoAI" : AiScorer.VerdictFor("device", score.Value);
            string flag = d.IsKeyboardHid && d.UnknownVendor ? "  <-- unknown HID/keyboard vendor" : "";
            Console.WriteLine($"  VID={d.Vid ?? "????"} PID={d.Pid ?? "????"} hid={d.IsKeyboardHid} unknownVendor={d.UnknownVendor} ai={score?.ToString("F2") ?? "-"} ({verdict}) {d.Description ?? d.Service ?? ""}{flag}");
            if (score is not null && AiScorer.VerdictFor("device", score.Value) == "HighRisk") _highRiskCount++;
        }
        foreach (var w in warnings) Console.WriteLine($"! {w}");
        if (o.PublishDir is not null)
        {
            var payload = new { tool = "Sentinel.Bot", generatedUtc = DateTimeOffset.UtcNow, devices = devices };
            string json = JsonSerializer.Serialize(payload, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true });
            string published = ReportWriter.AtomicWriteJson(o.PublishDir, $"bot-inventory-{DateTimeOffset.UtcNow:yyyyMMddTHHmmssZ}.json", json);
            Console.Error.WriteLine($"published inventory to host channel: {published}");
        }
        Emit(new BotEvent
        {
            Kind = "device-inventory",
            Message = $"once: {devices.Count} device(s), {_highRiskCount} high-risk",
        }, o);
        return _highRiskCount > 0 ? 2 : 0;
    }

    // ---------------- simulation ----------------

    private static int RunSimulation(Options o)
    {
        var detector = new KeyboardBurstDetector(o.Threshold, sustainedWindows: 3);
        long t = 1_000_000;
        bool fired = false;
        for (int i = 0; i < 360 && !fired; i++) // 360 keys at ~12 ms intervals ≈ 80 keys/s for ~4.5 s
        {
            fired = detector.Feed(t);
            t += 12;
        }
        var device = new DeviceInfo
        {
            InstanceId = "<simulated>", Vid = "0000", Pid = "0000",
            Description = "SIMULATED injected keyboard", Transport = "USB",
            IsKeyboardHid = true, UnknownVendor = true,
        };
        var feats = FeatureExtractor.DeviceFeatures(device, detector.KeysPerSecond, detector.RegularBurst, detector.SustainedHighRate, isNew: true);
        double? score = AiScorer.Score("device", feats, out _);
        var ev = new BotEvent
        {
            Kind = "simulation",
            IsSimulation = true,
            Message = fired
                ? $"SIMULATED BadUSB burst detected (no real keystrokes were sent): detector fired at ~{detector.KeysPerSecond:F0} keys/s, regular={detector.RegularBurst}, sustained={detector.SustainedHighRate}"
                : "SIMULATED burst did NOT trigger the detector (check threshold)",
            Device = device,
            KeysPerSecond = detector.KeysPerSecond,
            AiRiskScore = score is null ? null : Math.Round(score.Value, 4),
            AiVerdict = score is null ? null : AiScorer.VerdictFor("device", score.Value),
            AiFeatures = feats,
        };
        Emit(ev, o);
        Console.WriteLine(ev.Message);
        Console.WriteLine($"  AI score={ev.AiRiskScore ?? -1:F2} verdict={ev.AiVerdict ?? "NoAI"} (simulation only)");
        return fired ? 2 : 0;
    }

    // ---------------- watch ----------------

    private static int RunWatch(Options o)
    {
        var warnings = new List<string>();
        var initial = DeviceInventory.Enumerate(warnings);
        var seen = initial.Select(d => d.InstanceId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        Console.WriteLine($"[Sentinel Bot] watching: {initial.Count} device(s) at start, poll every {o.IntervalSeconds}s, keyboard hook={(o.NoKeyboardHook ? "off" : "on")}, threshold={o.Threshold}/s");
        Console.WriteLine($"[Sentinel Bot] alerts -> {_logPath}  (Ctrl+C or --duration to stop)");
        foreach (var w in warnings) Console.WriteLine($"! {w}");

        Emit(new BotEvent { Kind = "heartbeat", Message = $"watch started: {initial.Count} device(s) present at start (not alerted as new)" }, o);

        using var cts = new CancellationTokenSource();
        var detector = new KeyboardBurstDetector(o.Threshold);
        DeviceInfo? lastUnknownHid = initial.FirstOrDefault(d => d.IsKeyboardHid && d.UnknownVendor);

        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
            KeyboardHook.Stop();
        };

        if (o.DurationSeconds > 0)
        {
            var timer = new Thread(() =>
            {
                Thread.Sleep((int)(o.DurationSeconds * 1000));
                cts.Cancel();
                KeyboardHook.Stop();
            }) { IsBackground = true };
            timer.Start();
        }

        var poll = new Thread(() =>
        {
            while (!cts.Token.WaitHandle.WaitOne(TimeSpan.FromSeconds(Math.Max(1, o.IntervalSeconds))))
            {
                try
                {
                    var current = DeviceInventory.Enumerate();
                    foreach (var d in current)
                    {
                        if (d.IsKeyboardHid && d.UnknownVendor) lastUnknownHid = d;
                        if (!seen.Add(d.InstanceId)) continue;
                        var feats = FeatureExtractor.DeviceFeatures(d, 0, false, false, isNew: true);
                        double? score = AiScorer.Score("device", feats, out _);
                        var ev = new BotEvent
                        {
                            Kind = "new-device",
                            Message = $"new device appeared: VID={d.Vid ?? "????"} PID={d.Pid ?? "????"} hid={d.IsKeyboardHid} ({d.Description ?? d.Service ?? "?"})",
                            Device = d,
                            AiRiskScore = score is null ? null : Math.Round(score.Value, 4),
                            AiVerdict = score is null ? null : AiScorer.VerdictFor("device", score.Value),
                            AiFeatures = feats,
                        };
                        Emit(ev, o);
                        if (o.PublishDir is not null)
                        {
                            string json = JsonSerializer.Serialize(ev, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = true });
                            ReportWriter.AtomicWriteJson(o.PublishDir, $"bot-event-{DateTimeOffset.UtcNow:yyyyMMddTHHmmssZfff}.json", json);
                        }
                        Console.WriteLine($"[BOT] {ev.Message} ai={ev.AiRiskScore ?? -1:F2} ({ev.AiVerdict ?? "NoAI"})");
                        if (o.RescanOnAlert) Console.WriteLine(RescanSummary(o.BaselinePath));
                    }
                    detector.Tick(Environment.TickCount64);
                }
                catch (Exception ex) { if (_verbose) Console.Error.WriteLine($"poll error: {ex.Message}"); }
            }
        }) { IsBackground = true };
        poll.Start();

        void OnBurst()
        {
            var device = lastUnknownHid ?? new DeviceInfo
            {
                InstanceId = "<unknown source>", Vid = "????", Pid = "????",
                Description = "keyboard burst, source device not identified from user mode",
                Transport = "USB", IsKeyboardHid = true, UnknownVendor = true,
            };
            var feats = FeatureExtractor.DeviceFeatures(device, detector.KeysPerSecond, detector.RegularBurst, detector.SustainedHighRate, isNew: false);
            double? score = AiScorer.Score("device", feats, out _);
            var ev = new BotEvent
            {
                Kind = "keyboard-burst",
                Message = $"keyboard burst: ~{detector.KeysPerSecond:F0} keys/s sustained (threshold {o.Threshold}/s), regular={detector.RegularBurst} — BadUSB-shaped",
                Device = device,
                KeysPerSecond = detector.KeysPerSecond,
                AiRiskScore = score is null ? null : Math.Round(score.Value, 4),
                AiVerdict = score is null ? null : AiScorer.VerdictFor("device", score.Value),
                AiFeatures = feats,
            };
            Emit(ev, o);
            Console.WriteLine($"[BOT ALERT] {ev.Message} ai={ev.AiRiskScore ?? -1:F2} ({ev.AiVerdict})");
            if (o.RescanOnAlert) Console.WriteLine(RescanSummary(o.BaselinePath));
        }

        if (!o.NoKeyboardHook)
        {
            KeyboardHook.BurstDetected += OnBurst;
            if (!KeyboardHook.Install(detector, out string? err))
            {
                Console.Error.WriteLine($"keyboard hook unavailable: {err}; continuing with device polling only");
                cts.Token.WaitHandle.WaitOne();
            }
            else
            {
                KeyboardHook.RunMessageLoop();
            }
            KeyboardHook.BurstDetected -= OnBurst;
        }
        else
        {
            if (o.DurationSeconds > 0) cts.Token.WaitHandle.WaitOne(TimeSpan.FromSeconds(o.DurationSeconds + 1));
            else cts.Token.WaitHandle.WaitOne();
        }

        Emit(new BotEvent { Kind = "heartbeat", Message = $"watch stopped: {_alertCount} alert(s), {_highRiskCount} high-risk" }, o);
        Console.WriteLine($"[Sentinel Bot] stopped. alerts={_alertCount} highRisk={_highRiskCount} log={_logPath}");
        return _highRiskCount > 0 ? 2 : 0;
    }

    private static string RescanSummary(string? baselinePath)
    {
        try
        {
            var warnings = new List<string>();
            var report = new SentinelReport { IsAdministrator = false };
            report.Integrity = IntegrityChecker.Check(warnings);
            report.Drivers = DriverEnumerator.Enumerate(new DriverEnumerator.Options(), warnings);
            report.Surface = SurfaceDump.Dump(includeAcpi: true, includeCpuid: true);
            SentinelReport? baseline = null;
            List<Anomaly> anomalies = new();
            if (baselinePath is not null && File.Exists(baselinePath))
            {
                baseline = ReportWriter.FromJson(File.ReadAllText(baselinePath));
                (anomalies, _) = AnomalyComparer.Compare(baseline, report);
            }
            AiScorer.Apply(report, baseline);
            return $"[BOT rescan] drivers={report.Drivers.Count} aiOverall={report.Ai.OverallRisk ?? -1:F2} anomaliesVsBaseline={anomalies.Count}";
        }
        catch (Exception ex)
        {
            return $"[BOT rescan] failed: {ex.Message}";
        }
    }

    private static void Emit(BotEvent ev, Options o)
    {
        lock (LogLock)
        {
            try
            {
                // True JSONL: exactly one compact JSON object per line.
                string line = JsonSerializer.Serialize(ev, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
                File.AppendAllText(_logPath, line + "\n");
            }
            catch (Exception ex) { Console.Error.WriteLine($"bot log write failed: {ex.Message}"); }
        }
        if (ev.Kind is "new-device" or "keyboard-burst" or "simulation")
        {
            _alertCount++;
            if (ev.AiVerdict == "HighRisk") _highRiskCount++;
        }
    }

    private sealed class Options
    {
        public int DurationSeconds;
        public int IntervalSeconds = 2;
        public string LogPath = "sentinel-bot-alerts.jsonl";
        public int Threshold = 30;
        public string? BaselinePath;
        public string? PublishDir;
        public bool RescanOnAlert;
        public bool NoKeyboardHook;
        public bool Once;
        public bool Watch;
        public bool SimulateBadUsb;
        public bool Verbose;

        public static Options Parse(string[] args)
        {
            var o = new Options();
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                string Next(string flag) => i + 1 < args.Length ? args[++i] : throw new ArgumentException($"{flag} requires a value");
                int NextInt(string flag) => int.TryParse(Next(flag), out int v) ? v : throw new ArgumentException($"{flag} requires an integer");
                switch (a)
                {
                    case "--duration": o.DurationSeconds = NextInt(a); o.Watch = true; break;
                    case "--interval": o.IntervalSeconds = Math.Max(1, NextInt(a)); o.Watch = true; break;
                    case "--log": o.LogPath = Next(a); break;
                    case "--threshold": o.Threshold = Math.Max(1, NextInt(a)); break;
                    case "--baseline": o.BaselinePath = Next(a); break;
                    case "--publish-dir": o.PublishDir = Next(a); break;
                    case "--rescan-on-alert": o.RescanOnAlert = true; o.Watch = true; break;
                    case "--no-keyboard-hook": o.NoKeyboardHook = true; break;
                    case "--once": o.Once = true; break;
                    case "--watch": o.Watch = true; break;
                    case "--simulate-badusb": o.SimulateBadUsb = true; break;
                    case "--verbose" or "-v": o.Verbose = true; break;
                    case "--help" or "-h":
                        Console.WriteLine("""
                        Sentinel.Bot - watch agent (device inventory + BadUSB burst detection, alert-only)
                          Sentinel.Bot [--watch] [--duration N] [--interval N] [--log FILE] [--threshold N]
                                       [--baseline FILE] [--rescan-on-alert] [--no-keyboard-hook] [--verbose]
                          Sentinel.Bot --once              inventory snapshot with AI scores
                          Sentinel.Bot --simulate-badusb   synthetic burst demo (no real keystrokes)
                        Exit: 0 clean · 2 high-risk alert · 1 usage/IO error
                        """);
                        throw new ArgumentException("help");
                    default: throw new ArgumentException($"unknown argument: {a}");
                }
            }
            if (o.LogPath is null) throw new ArgumentException("--log requires a path");
            return o;
        }
    }
}
