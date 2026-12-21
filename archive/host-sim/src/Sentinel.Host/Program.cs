using System.Text.Json;
using Sentinel.Host;

namespace Sentinel.HostApp;

/// <summary>
/// Sentinel.Host — PC build of the host companion (authority side).
///   sentinel-host monitor --dir &lt;shared-folder&gt; [--once] [--interval N] [--pin-baseline FILE] [--out FILE]
///   sentinel-host demo       simulated guest+devices through quarantine/DMA/stage-2 (self-checking)
///   sentinel-host self-test  assertions incl. shared-file channel round-trip
/// The macOS/Apple-Silicon EL2 native backend (host-companion/macos) plugs real
/// hv_vm/VZ events into this same core; it is a later tier, not claimed here.
/// </summary>
internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length == 0) { PrintHelp(); return 1; }
        try
        {
            return args[0].ToLowerInvariant() switch
            {
                "monitor" => RunMonitor(args.Skip(1).ToArray()),
                "demo" => RunDemo(),
                "self-test" => RunSelfTest(),
                "--help" or "-h" or "help" => PrintHelp(),
                "--version" or "version" => Version(),
                _ => Unknown(args[0]),
            };
        }
        catch (ArgumentException ex) { Console.Error.WriteLine($"error: {ex.Message}"); return 1; }
        catch (Exception ex) { Console.Error.WriteLine($"error: {ex.GetType().Name}: {ex.Message}"); return 1; }
    }

    // ---------------- monitor ----------------

    private static int RunMonitor(string[] args)
    {
        string? dir = null, outPath = null, pinPath = null;
        bool once = false; int interval = 2;
        for (int i = 0; i < args.Length; i++)
        {
            string Next(string f) => i + 1 < args.Length ? args[++i] : throw new ArgumentException($"{f} requires a value");
            switch (args[i])
            {
                case "--dir": dir = Next("--dir"); break;
                case "--out": outPath = Next("--out"); break;
                case "--pin-baseline": pinPath = Next("--pin-baseline"); break;
                case "--once": once = true; break;
                case "--interval": interval = Math.Max(1, int.Parse(Next("--interval"))); break;
                default: throw new ArgumentException($"unknown argument: {args[i]}");
            }
        }
        if (dir is null) throw new ArgumentException("monitor requires --dir <shared-folder>");

        var db = new MemoryOwnershipDatabase();
        var stage2 = new Stage2Tracker(db);
        var monitor = new HostMonitor(db, stage2);
        if (pinPath is not null)
        {
            if (!GuestReportCodec.TryParse(File.ReadAllText(pinPath), out var pin, out string err) || pin is null)
                throw new ArgumentException($"pin-baseline parse failed: {err}");
            monitor.PinBaseline(pin);
            Console.Error.WriteLine("pinned baseline from guest report");
        }
        var transport = new SharedFileTransport(dir);
        Console.WriteLine($"[Sentinel.Host] channel={transport.Name} once={once}");
        int consumed = 0;
        while (true)
        {
            foreach (var report in transport.Poll())
            {
                var host = monitor.Consume(report);
                consumed++;
                string json = JsonSerializer.Serialize(host, new JsonSerializerOptions { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
                Console.WriteLine($"[Sentinel.Host] consumed guest report {report.GeneratedUtc:O}: drivers={host.GuestDriverCount} alerts={host.Alerts.Count}");
                foreach (var a in host.Alerts) Console.WriteLine($"  [{a.Severity}] ({a.Category}) {a.Message}");
                if (outPath is not null) File.WriteAllText(outPath, json);
            }
            foreach (var e in transport.Errors) Console.Error.WriteLine($"channel error: {e}");
            transport.Errors.Clear();
            if (once) break;
            Thread.Sleep(TimeSpan.FromSeconds(interval));
        }
        Console.WriteLine($"[Sentinel.Host] done: consumed={consumed} ownership={string.Join(",", db.Summary().Select(kv => $"{kv.Key}={kv.Value}"))}");
        return consumed == 0 ? 2 : 0;
    }

    // ---------------- demo / self-test shared scenario ----------------

    private sealed class Scenario
    {
        public long Tick;
        public readonly MemoryOwnershipDatabase Db = new();
        public readonly Stage2Tracker Stage2;
        public readonly DmaMediator Dma;
        public readonly UsbQuarantine Quarantine;
        public readonly PrivilegedOperationMonitor PrivOps;
        public readonly List<string> Failures = new();
        public readonly List<string> Log = new();

        public Scenario()
        {
            Stage2 = new Stage2Tracker(Db);
            Dma = new DmaMediator(Db, () => Tick);
            Quarantine = new UsbQuarantine(Dma, Db, () => Tick, stagingWindowTicks: 30_000);
            PrivOps = new PrivilegedOperationMonitor(Db, Stage2);
        }

        public void Check(string name, bool condition, string detail = "")
        {
            Log.Add($"  {(condition ? "PASS" : "FAIL")} {name}{(condition ? "" : " :: " + detail)}");
            if (!condition) Failures.Add(name);
        }
        public void Note(string line) => Log.Add(line);
    }

    private static Scenario BuildScenario()
    {
        var s = new Scenario();
        var db = s.Db;

        // --- ownership + stage-2 (SPTM-adapted) ---
        s.Note("[stage-2 / ownership]");
        bool ptOk = s.Stage2.RegisterPtPage(0x2000_0000, "guest-pt:l1");
        s.Check("register guest PT page", ptOk && db.StateOf(0x2000_0000) == PageOwnerState.GuestPt);
        db.TryAllocate(0x3000_0000, 4, PageOwnerState.GuestCode, "driver:ACPI.sys", out _);
        db.TryAllocate(0x4000_0000, 4, PageOwnerState.GuestData, "driver-data:heap", out _);
        db.TryAllocate(0x5000_0000, 2, PageOwnerState.HvPrivate, "host:stage2-tables", out _);
        db.TryAllocate(0x6000_0000, 2, PageOwnerState.AiPrivate, "host:ai-model", out _);

        bool validEntries = s.Stage2.ApplyGuestPtEntries(0x2000_0000, new[]
        {
            new Stage2Entry(0x3000_0000, 0x9000_0000, true, false, true),   // code -> RX ok
            new Stage2Entry(0x4000_0000, 0x9100_0000, true, true, false),    // data -> RW ok
        }, out var errs);
        s.Check("valid PT entries accepted", validEntries, string.Join(";", errs));

        bool execOnData = s.Stage2.ApplyGuestPtEntries(0x2000_0000, new[]
        {
            new Stage2Entry(0x4000_0000, 0x9100_0000, true, true, true),     // data -> X escalation
        }, out errs);
        s.Check("execute-on-data entry rejected", !execOnData && errs.Count > 0);

        bool aliasPrivate = s.Stage2.ApplyGuestPtEntries(0x2000_0000, new[]
        {
            new Stage2Entry(0x5000_0000, 0x9200_0000, true, true, false),    // alias HV_PRIVATE
        }, out errs);
        s.Check("aliasing HV_PRIVATE rejected", !aliasPrivate);

        bool guestWriteCode = db.RegisterGuestWrite(0x3000_0000, "guest:ACPI.sys");
        s.Check("guest write to GuestCode blocked+logged", !guestWriteCode);
        var privDecision = s.PrivOps.OnOperation(PrivilegedOp.DmaAccess, 0x4000_0000, "device:unknown");
        s.Check("unauthorized DMA access denied by privop monitor", privDecision == PrivilegedDecision.Deny);

        // --- guest report reconciliation ---
        s.Note("[guest telemetry reconciliation]");
        var guest = new GuestReport
        {
            Tool = "Sentinel", ToolVersion = "0.1.0", GeneratedUtc = DateTimeOffset.UtcNow,
            Drivers = new List<GuestDriver>
            {
                new() { ImageName = "ACPI.sys", ServiceName = "ACPI", Size = 200_000, Sha256 = new string('a', 64),
                        Signature = new GuestSignature { Status = "Signed" } },
                new() { ImageName = "evil.sys", Size = 50_000,
                        Signature = new GuestSignature { Status = "Unsigned" } },
            },
            Integrity = new GuestIntegrity { SecureBoot = "Enabled", Hvci = "Disabled", TestSigning = "No" },
            Surface = new GuestSurface { Acpi = new GuestAcpi { Tables = new List<GuestAcpiTable>
            {
                new() { Signature = "FACP", Sha256 = new string('b', 64), ChecksumValid = true },
            } } },
        };
        var pin = new GuestReport { Tool = "Sentinel", Drivers = new List<GuestDriver>() };
        var monitor = new HostMonitor(db, s.Stage2);
        monitor.PinBaseline(pin);
        var host = monitor.Consume(guest);
        s.Check("host alerts on HVCI disabled", host.Alerts.Any(a => a.Message.Contains("HVCI")));
        s.Check("host alerts on unsigned driver vs baseline", host.Alerts.Any(a => a.Category == "driver-signature"));

        // --- DMA mediation: default deny ---
        s.Note("[DMA mediation]");
        db.TryAllocate(0x7000_0000, 2, PageOwnerState.GuestData, "guest:buffer", out _);
        var deny = s.Dma.RequestMapping("dev-unknown", "0000:0000:HID", 0x7000_0000, 1, "test");
        s.Check("unknown device DMA default-denied", deny == DmaDecision.DeniedDefaultDeny, deny.ToString());

        // --- USB quarantine: bad device killed ---
        s.Note("[USB quarantine]");
        var bad = s.Quarantine.OnDeviceSeen("usb-badusb", "303a:1001:HID", "Unknown USB HID keyboard (ESP32-class)");
        s.Check("new device enters staging (default-deny)", bad.State == QuarantineState.Staged);
        var badDma = s.Dma.RequestMapping("usb-badusb", "303a:1001:HID", 0x7000_0000, 1, "staging-confined");
        s.Check("staged device cannot DMA into guest buffer", badDma is DmaDecision.DeniedWrongState or DmaDecision.DeniedDefaultDeny, badDma.ToString());
        s.Quarantine.ObserveBehaviour("usb-badusb", new StagingBehaviour(KeysPerSecond: 90, RegularBurst: true, IsKeyboardHid: true, UnknownVendor: true));
        var badState = s.Quarantine.Evaluate("usb-badusb");
        s.Check("BadUSB-shaped device killed (simulate unplug)", badState == QuarantineState.Killed);
        s.Check("killed device trust=Blocked", s.Dma.TrustOf("usb-badusb") == DeviceTrust.Blocked);

        // --- USB quarantine: good device handed off, DMA granted, then fault kills port ---
        var good = s.Quarantine.OnDeviceSeen("usb-kbd", "046d:c31c:HID", "Logitech Keyboard");
        s.Quarantine.ObserveBehaviour("usb-kbd", new StagingBehaviour(KeysPerSecond: 4, RegularBurst: false, IsKeyboardHid: true, UnknownVendor: false));
        var goodState = s.Quarantine.Evaluate("usb-kbd");
        s.Check("clean known keyboard handed off to guest", goodState == QuarantineState.Allowed);
        var grant = s.Dma.RequestMapping("usb-kbd", "046d:c31c:HID", 0x7000_0000, 1, "keyboard reports");
        s.Check("allowed device DMA granted", grant == DmaDecision.Granted, grant.ToString());
        s.Check("grant authorizes its page", s.Dma.IsAuthorized("usb-kbd", 0x7000_0000));
        s.Check("grant does not authorize neighbouring page", !s.Dma.IsAuthorized("usb-kbd", 0x7000_0000 + db.PageSize));
        var faultLines = s.Dma.OnFault("usb-kbd", "port-3", "DMA write outside granted window");
        s.Check("DMA fault disables port", s.Dma.DisabledPorts.Contains("port-3"));
        s.Check("DMA fault revokes grant", !s.Dma.IsAuthorized("usb-kbd", 0x7000_0000));
        s.Note("  fault: " + string.Join(" | ", faultLines));

        // --- staging timeout kills ---
        s.Quarantine.OnDeviceSeen("usb-lazy", "1111:2222:CDC", "Mystery CDC");
        s.Tick += 60_000;
        var lazyState = s.Quarantine.Evaluate("usb-lazy");
        s.Check("staging timeout kills (default-deny)", lazyState == QuarantineState.Killed);
        return s;
    }

    private static int RunDemo()
    {
        var s = BuildScenario();
        Console.WriteLine("Sentinel.Host demo (simulated guest + devices through host authority logic)");
        foreach (string line in s.Log) Console.WriteLine(line);
        Console.WriteLine($"demo: {(s.Failures.Count == 0 ? "ALL CHECKS PASSED" : "FAILURES: " + string.Join(",", s.Failures))}");
        return s.Failures.Count == 0 ? 0 : 1;
    }

    private static int RunSelfTest()
    {
        var s = BuildScenario();
        int failures = s.Failures.Count;
        Console.WriteLine("Sentinel.Host self-test");
        foreach (string line in s.Log.Where(l => l.Contains("PASS") || l.Contains("FAIL"))) Console.WriteLine(line);

        // Channel round-trip: guest publishes report file -> host transport consumes it.
        string tmpDir = Path.Combine(Path.GetTempPath(), "sentinel-host-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmpDir);
        try
        {
            var guestJson = BuildScenarioGuestJson();
            string tmpFile = Path.Combine(tmpDir, "report.tmp");
            string finalFile = Path.Combine(tmpDir, "report-1.json");
            File.WriteAllText(tmpFile, guestJson);
            File.Move(tmpFile, finalFile); // atomic publish pattern used by the guest sensor
            var transport = new SharedFileTransport(tmpDir);
            var reports = transport.Poll();
            bool ok = reports.Count == 1 && reports[0].Drivers.Count == 1;
            Console.WriteLine($"  {(ok ? "PASS" : "FAIL")} shared-file channel round-trip (got {reports.Count} report(s))");
            if (!ok) failures++;
            var again = transport.Poll();
            bool dedup = again.Count == 0;
            Console.WriteLine($"  {(dedup ? "PASS" : "FAIL")} channel does not redeliver processed reports");
            if (!dedup) failures++;

            var badTransport = new SharedFileTransport(Path.Combine(tmpDir, "nope"));
            Console.WriteLine($"  {(badTransport.Poll().Count == 0 ? "PASS" : "FAIL")} missing dir polls empty without throwing");
        }
        finally { Directory.Delete(tmpDir, recursive: true); }

        Console.WriteLine($"self-test: {(failures == 0 ? "ALL PASSED" : failures + " FAILURE(S)")}");
        return failures == 0 ? 0 : 1;
    }

    private static string BuildScenarioGuestJson()
    {
        var guest = new GuestReport
        {
            Tool = "Sentinel", ToolVersion = "0.1.0", GeneratedUtc = DateTimeOffset.UtcNow,
            Drivers = new List<GuestDriver> { new() { ImageName = "ACPI.sys", ServiceName = "ACPI", Size = 100_000 } },
        };
        return JsonSerializer.Serialize(guest, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
    }

    private static int PrintHelp()
    {
        Console.WriteLine("""
        Sentinel.Host (PC build of the host companion - authority side)
          sentinel-host monitor --dir <shared-folder> [--once] [--interval N] [--pin-baseline FILE] [--out FILE]
          sentinel-host demo
          sentinel-host self-test
        Guest publishes report JSON atomically into the shared folder (Sentinel.exe scan --publish-dir DIR).
        The macOS Apple-Silicon EL2 native backend is host-companion/macos (later tier).
        """);
        return 0;
    }

    private static int Version() { Console.WriteLine("Sentinel.Host 0.2.0"); return 0; }
    private static int Unknown(string c) { Console.Error.WriteLine($"unknown command: {c}"); PrintHelp(); return 1; }
}
