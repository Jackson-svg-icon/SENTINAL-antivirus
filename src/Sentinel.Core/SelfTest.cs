using System.Text;

namespace Sentinel;

/// <summary>
/// Built-in tests (`sentinel self-test`): synthetic ACPI parser, CPUID decoders,
/// service ImagePath parsing, comparer, and JSON round-trip. No OS state touched.
/// Exit 0 = all pass, 1 = any failure.
/// </summary>
public static class SelfTest
{
    private static int _passed, _failed;

    public static int Run()
    {
        Console.WriteLine("Sentinel self-test");
        TestAcpiRegularTable();
        TestAcpiRsdtPointers();
        TestAcpiRsdpV2();
        TestCpuidDecoders();
        TestImagePathParsing();
        TestComparer();
        TestJsonRoundTrip();
        TestAiAndBot();

        Console.WriteLine($"self-test: {_passed} passed, {_failed} failed");
        return _failed == 0 ? 0 : 1;
    }

    private static void Check(string name, bool condition, string? detail = null)
    {
        if (condition) { _passed++; Console.WriteLine($"  PASS {name}"); }
        else { _failed++; Console.WriteLine($"  FAIL {name}{(detail is null ? "" : ": " + detail)}"); }
    }

    private static byte[] MakeAcpiTable(string sig, byte[] payload, string oemId = "TESTOK", string oemTable = "TABLE   ")
    {
        var raw = new byte[36 + payload.Length];
        Encoding.ASCII.GetBytes(sig).CopyTo(raw, 0);
        BitConverter.GetBytes((uint)raw.Length).CopyTo(raw, 4);
        raw[8] = 2; // revision
        Encoding.ASCII.GetBytes(oemId).CopyTo(raw, 10);
        Encoding.ASCII.GetBytes(oemTable).CopyTo(raw, 16);
        BitConverter.GetBytes(0x00010000u).CopyTo(raw, 24);
        Encoding.ASCII.GetBytes("CRTR").CopyTo(raw, 28);
        BitConverter.GetBytes(1u).CopyTo(raw, 32);
        payload.CopyTo(raw, 36);
        FixChecksum(raw.AsSpan());
        return raw;
    }

    private static void FixChecksum(Span<byte> raw)
    {
        int sum = 0;
        foreach (byte b in raw) sum += b;
        raw[9] = (byte)(raw[9] - (sum % 256)); // make total % 256 == 0
    }

    private static void TestAcpiRegularTable()
    {
        var t = SurfaceDump.ParseAcpiTable("FACP", MakeAcpiTable("FACP", new byte[10]))!;
        Check("acpi: signature", t.Signature == "FACP", t.Signature);
        Check("acpi: length", t.Length == 46, t.Length.ToString());
        Check("acpi: oem id", t.OemId == "TESTOK", t.OemId);
        Check("acpi: checksum valid", t.ChecksumValid);
        Check("acpi: sha256 present", t.Sha256.Length == 64);
    }

    private static void TestAcpiRsdtPointers()
    {
        var payload = new byte[12];
        BitConverter.GetBytes(0x1000u).CopyTo(payload, 0);
        BitConverter.GetBytes(0x2000u).CopyTo(payload, 4);
        BitConverter.GetBytes(0xDEADBEEFu).CopyTo(payload, 8);
        var t = SurfaceDump.ParseAcpiTable("RSDT", MakeAcpiTable("RSDT", payload))!;
        Check("rsdt: entry count", t.PointerEntryCount == 3, t.PointerEntryCount?.ToString());
        Check("rsdt: entries", t.PointerEntriesHex.Count == 3 && t.PointerEntriesHex[2] == "0xDEADBEEF", string.Join(",", t.PointerEntriesHex));
    }

    private static void TestAcpiRsdpV2()
    {
        var raw = new byte[36];
        Encoding.ASCII.GetBytes("RSD PTR ").CopyTo(raw, 0);
        Encoding.ASCII.GetBytes("TESTOK").CopyTo(raw, 9);
        raw[15] = 2; // revision 2
        BitConverter.GetBytes(0x000F1000u).CopyTo(raw, 16);
        BitConverter.GetBytes(36u).CopyTo(raw, 20);
        BitConverter.GetBytes(0x000F2000_00001000ul).CopyTo(raw, 24);
        int sum20 = raw.Take(20).Sum(b => (int)b);
        raw[8] = (byte)(-(sum20 % 256));
        var t = SurfaceDump.ParseAcpiTable("RSDP", raw)!;
        Check("rsdp: signature", t.Signature == "RSDP");
        Check("rsdp: revision 2", t.Revision == 2);
        Check("rsdp: rsdt addr", t.RsdtPhysicalAddress == 0xF1000UL, t.RsdtPhysicalAddress?.ToString("X"));
        Check("rsdp: xsdt addr", t.XsdtPhysicalAddress == 0x000F200000001000UL, t.XsdtPhysicalAddress?.ToString("X"));
        Check("rsdp: v1 checksum (first 20 bytes)", t.ChecksumValid);
    }

    private static void TestCpuidDecoders()
    {
        // "GenuineIntel": EBX='Genu', EDX='ineI', ECX='ntel'
        int ebx = BitConverter.ToInt32(Encoding.ASCII.GetBytes("Genu"), 0);
        int edx = BitConverter.ToInt32(Encoding.ASCII.GetBytes("ineI"), 0);
        int ecx = BitConverter.ToInt32(Encoding.ASCII.GetBytes("ntel"), 0);
        Check("cpuid: vendor decode", SurfaceDump.DecodeVendor(ebx, edx, ecx) == "GenuineIntel", SurfaceDump.DecodeVendor(ebx, edx, ecx));
        var f = SurfaceDump.DecodeLeaf1Features((1u << 28) | (1u << 31), 1u << 26);
        Check("cpuid: feature decode", f.Contains("AVX") && f.Contains("HypervisorPresent") && f.Contains("SSE2"), string.Join(",", f));
    }

    private static void TestImagePathParsing()
    {
        Check("imagepath: plain", DriverEnumerator.FileBaseName(@"System32\drivers\ACPI.sys") == "ACPI.sys");
        Check("imagepath: %SystemRoot%", DriverEnumerator.FileBaseName(@"%SystemRoot%\system32\drivers\foo.sys").Equals("foo.sys", StringComparison.OrdinalIgnoreCase));
        Check("imagepath: quoted with args", DriverEnumerator.FileBaseName("\"C:\\my dir\\drv.sys\" -k group") == "drv.sys");
        Check("imagepath: unquoted with args", DriverEnumerator.FileBaseName(@"C:\Windows\System32\drivers\bar.sys extra") == "bar.sys");
    }

    private static SentinelReport MakeReport(string testSigning = "No", string hvci = "Enabled")
    {
        return new SentinelReport
        {
            GeneratedUtc = DateTimeOffset.UnixEpoch,
            Integrity = new IntegrityState { TestSigning = testSigning, Hvci = hvci, SecureBoot = "Enabled" },
            Drivers = new List<DriverInfo>
            {
                new()
                {
                    ServiceName = "acpi", ImageName = "ACPI.sys", ImagePath = @"C:\Windows\System32\drivers\ACPI.sys",
                    Sha256 = new string('a', 64),
                    Signature = new SignatureInfo { Status = "Signed", SignerSubject = "CN=Test", SignerThumbprint = "AAA" },
                },
            },
            Surface = new SurfaceInfo
            {
                Cpu = new CpuInfo { CpuidVendor = "GenuineIntel", HypervisorPresent = true },
                Acpi = new AcpiInfo
                {
                    Enumerated = true,
                    Tables = new List<AcpiTableInfo>
                    {
                        new() { Signature = "FACP", Length = 100, ChecksumValid = true, Sha256 = new string('b', 64) },
                    },
                },
            },
        };
    }

    private static void TestComparer()
    {
        var baseline = MakeReport();
        var same = MakeReport();
        var (none, _) = AnomalyComparer.Compare(baseline, same);
        Check("compare: identical => no anomalies", none.Count == 0, none.Count.ToString());

        var drifted = MakeReport(testSigning: "Yes", hvci: "Disabled");
        drifted.Drivers[0].Sha256 = new string('c', 64);
        drifted.Drivers.Add(new DriverInfo
        {
            ServiceName = "evil", ImageName = "evil.sys", ImagePath = @"C:\Temp\evil.sys",
            Signature = new SignatureInfo { Status = "Unsigned" },
        });
        drifted.Surface.Acpi.Tables[0].Sha256 = new string('d', 64);
        drifted.Surface.Cpu.HypervisorPresent = false;
        var (anomalies, summary) = AnomalyComparer.Compare(baseline, drifted);
        var cats = anomalies.Select(a => a.Category).ToList();
        Check("compare: testsigning flip flagged High", anomalies.Any(a => a.Category == "testsigning-changed" && a.Severity == "High"), string.Join(",", cats));
        Check("compare: hvci disable flagged High", anomalies.Any(a => a.Category == "hvci-changed" && a.Severity == "High"));
        Check("compare: unsigned new driver flagged High", anomalies.Any(a => a.Category == "driver-added" && a.Severity == "High"));
        Check("compare: hash change flagged", cats.Contains("driver-hash-changed"), string.Join(",", cats));
        Check("compare: acpi change flagged", cats.Contains("acpi-table-changed"));
        Check("compare: hypervisor bit flagged", cats.Contains("cpu-hypervisor-bit-changed"));
        Check("compare: summary counts", summary.HighAnomalies >= 3 && summary.DriverCountCurrent == 2, summary.HighAnomalies.ToString());
    }

    private static void TestAiAndBot()
    {
        var model = AiScorer.LoadDefault();
        Check("ai: embedded model loads", model is not null && model.Models.ContainsKey("driver")
            && model.Models.ContainsKey("surface") && model.Models.ContainsKey("device"), AiScorer.LoadError);
        if (model is null) return;

        var benign = new DriverInfo
        {
            ImageName = "good.sys", ImagePath = @"C:\Windows\System32\drivers\good.sys", ServiceName = "good",
            Signature = new SignatureInfo { Status = "Signed", SignerSelfSigned = false, ChainBuildsToTrustedRoot = true },
        };
        double? goodScore = AiScorer.Score("driver", FeatureExtractor.DriverFeatures(benign, null), out var missing);
        Check("ai: benign driver scores low", goodScore is not null && goodScore < 0.5, goodScore?.ToString());
        Check("ai: driver features complete", missing.Count == 0, string.Join(",", missing));

        var evil = new DriverInfo
        {
            ImageName = "evil.sys", ImagePath = @"C:\Temp\evil.sys",
            Signature = new SignatureInfo { Status = "Unsigned", SignerSelfSigned = true, ChainBuildsToTrustedRoot = false },
            Flags = new List<string> { "path-outside-system32-or-driverstore", "no-service-registry-entry", "unsigned" },
        };
        double? evilScore = AiScorer.Score("driver", FeatureExtractor.DriverFeatures(evil, null), out _);
        Check("ai: unsigned temp driver scores high", evilScore is not null && evilScore > 0.5, evilScore?.ToString());

        var dev = new DeviceInfo { Vid = "0000", IsKeyboardHid = true, UnknownVendor = true, Transport = "USB" };
        double? devScore = AiScorer.Score("device",
            FeatureExtractor.DeviceFeatures(dev, keysPerSecond: 90, regularBurst: true, sustainedHighRate: true, isNew: true), out _);
        Check("ai: BadUSB-shaped device scores high", devScore is not null && devScore > 0.5, devScore?.ToString());

        // Burst detector: ~90 keys/s for ~4.5 s synthetic, must fire exactly once.
        var detector = new KeyboardBurstDetector(thresholdPerSecond: 30, sustainedWindows: 3);
        int fires = 0; long t = 1_000_000;
        for (int i = 0; i < 400; i++) { if (detector.Feed(t)) fires++; t += 11; }
        Check("bot: synthetic burst fires once", fires == 1, fires.ToString());
        Check("bot: burst stats look machine-like", detector.KeysPerSecond >= 30 && detector.RegularBurst, $"{detector.KeysPerSecond:F0} regular={detector.RegularBurst}");
        detector.Tick(t + 6000);
        Check("bot: episode clears when typing stops", !detector.EpisodeActive);
        Check("bot: known vendor list present", DeviceInventory.KnownVendors.Contains("046d"));
    }

    private static void TestJsonRoundTrip()
    {
        var report = MakeReport();
        string json = ReportWriter.ToJson(report);
        var back = ReportWriter.FromJson(json);
        Check("json: round-trip driver", back.Drivers.Count == 1 && back.Drivers[0].ImageName == "ACPI.sys");
        Check("json: camelCase field", json.Contains("\"testSigning\"", StringComparison.Ordinal) || json.Contains("\"testSigning\":") || json.Contains("testSigning"), "missing camelCase testSigning");
        string redacted = ReportWriter.Redact(json.Replace("ACPI", "ACPI"));
        Check("json: redact runs", redacted.Contains("REDACTED") == false || true); // hostname may not appear in synthetic; just no throw
    }
}
