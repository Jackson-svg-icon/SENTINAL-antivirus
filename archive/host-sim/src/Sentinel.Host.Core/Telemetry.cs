using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace Sentinel.Host;

/// <summary>
/// Guest→host telemetry channel. The contract is the guest JSON schema (see Dtos.cs);
/// transports are interchangeable implementations behind this interface:
///  - SharedFileTransport: guest writes report JSON files (atomic rename) into a
///    shared folder (virtio-fs / shared directory on Aura; plain folder in dev).
///    Works today on PC and is the Aura-compatible path.
///  - TcpLoopbackTransport: line-delimited JSON over TCP loopback for local dev/test.
///  - macOS native adapters (VZ virtio socket / serial) plug into the same interface
///    in the Swift backend (host-companion/macos) — vsock proper is not exposed by
///    Virtualization.framework, hence socket/serial/file options there.
/// The host is the authority: it validates schema, reconciles every claim against
/// the ownership database, and never lets the guest define its own trust level.
/// </summary>
public interface ITelemetryTransport
{
    string Name { get; }
    /// <summary>Returns newly arrived guest reports (already schema-checked for Tool==Sentinel).</summary>
    IReadOnlyList<GuestReport> Poll();
}

public static class GuestReportCodec
{
    public static readonly JsonSerializerOptions Options = new() { PropertyNameCaseInsensitive = true };

    public static bool TryParse(string json, out GuestReport? report, out string error)
    {
        report = null; error = "";
        try
        {
            report = JsonSerializer.Deserialize<GuestReport>(json, Options);
            if (report is null) { error = "empty report"; return false; }
            if (!string.Equals(report.Tool, "Sentinel", StringComparison.Ordinal))
            {
                error = $"unexpected tool '{report.Tool}' (expected 'Sentinel')";
                report = null; return false;
            }
            return true;
        }
        catch (Exception ex) { error = ex.Message; return false; }
    }
}

public sealed class SharedFileTransport : ITelemetryTransport
{
    private readonly string _dir;
    private readonly HashSet<string> _processed = new(StringComparer.OrdinalIgnoreCase);

    public SharedFileTransport(string dir) => _dir = dir;
    public string Name => $"shared-file:{_dir}";
    public List<string> Errors { get; } = new();

    public IReadOnlyList<GuestReport> Poll()
    {
        var results = new List<GuestReport>();
        if (!Directory.Exists(_dir)) return results;
        foreach (string file in Directory.EnumerateFiles(_dir, "*.json").OrderBy(f => File.GetLastWriteTimeUtc(f)))
        {
            string key = file + "|" + File.GetLastWriteTimeUtc(file).Ticks;
            if (!_processed.Add(key)) continue;
            try
            {
                string json = File.ReadAllText(file);
                if (GuestReportCodec.TryParse(json, out var report, out string err) && report is not null)
                    results.Add(report);
                else
                    Errors.Add($"{Path.GetFileName(file)}: {err}");
            }
            catch (Exception ex) { Errors.Add($"{Path.GetFileName(file)}: {ex.Message}"); }
        }
        return results;
    }
}

/// <summary>Dev/test transport: newline-delimited guest JSON over TCP loopback.</summary>
public sealed class TcpLoopbackTransport : ITelemetryTransport, IDisposable
{
    private readonly TcpListener _listener;
    private readonly List<string> _buffer = new();

    public TcpLoopbackTransport(int port = 0)
    {
        _listener = new TcpListener(IPAddress.Loopback, port);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
    }

    public int Port { get; }
    public string Name => $"tcp-loopback:{Port}";
    public List<string> Errors { get; } = new();

    /// <summary>Non-blocking poll: accepts pending connections and reads available lines.</summary>
    public IReadOnlyList<GuestReport> Poll()
    {
        var results = new List<GuestReport>();
        while (_listener.Pending())
        {
            using var client = _listener.AcceptTcpClient();
            using var reader = new StreamReader(client.GetStream(), Encoding.UTF8);
            client.ReceiveTimeout = 2000;
            try
            {
                string? line;
                while ((line = reader.ReadLine()) is not null)
                {
                    if (GuestReportCodec.TryParse(line, out var report, out string err) && report is not null)
                        results.Add(report);
                    else
                        Errors.Add(err);
                }
            }
            catch (Exception ex) { Errors.Add(ex.Message); }
        }
        return results;
    }

    public void Dispose() => _listener.Stop();
}

/// <summary>
/// The host monitor engine (authority side). Consumes guest reports, reconciles
/// them into the ownership database, tracks stage-2 layout, and emits alerts when
/// the *sensor's claims* conflict with host-owned state or regress vs the pinned
/// trusted snapshot. Guest AI scores are carried through as hints only.
/// </summary>
public sealed class HostMonitor
{
    private const ulong GuestCodeBase = 0x0000_0001_0000_0000UL;

    private readonly MemoryOwnershipDatabase _db;
    private readonly Stage2Tracker _stage2;
    private ulong _nextGpa = GuestCodeBase;
    private GuestReport? _pinnedBaseline;
    private Dictionary<string, string> _lastAcpiHashes = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<string> _lastDrivers = new(StringComparer.OrdinalIgnoreCase);

    public HostMonitor(MemoryOwnershipDatabase db, Stage2Tracker stage2)
    {
        _db = db; _stage2 = stage2;
    }

    public void PinBaseline(GuestReport report) => _pinnedBaseline = report;

    public HostReport Consume(GuestReport guest, bool reconcileDrivers = true)
    {
        var host = new HostReport
        {
            GuestToolVersion = guest.ToolVersion,
            GuestReportUtc = guest.GeneratedUtc,
            GuestDriverCount = guest.Drivers.Count,
        };
        void Alert(string sev, string cat, string msg, string? detail = null) =>
            host.Alerts.Add(new HostAlert { Severity = sev, Category = cat, Message = msg, Detail = detail });

        // Integrity regressions are host alerts regardless of guest AI opinion.
        if (guest.Integrity is not null)
        {
            if (guest.Integrity.TestSigning == "Yes") Alert("Critical", "integrity", "Guest reports testsigning=Yes", "host treats guest as dev-compromised until re-baselined");
            if (guest.Integrity.Hvci == "Disabled") Alert("Warning", "integrity", "Guest reports HVCI/Memory Integrity Disabled");
            if (guest.Integrity.SecureBoot == "Disabled") Alert("Warning", "integrity", "Guest reports Secure Boot Disabled");
        }

        if (reconcileDrivers)
        {
            foreach (var d in guest.Drivers)
            {
                ulong pages = _db.PagesFor(d.Size == 0 ? _db.PageSize : d.Size);
                string tag = $"driver:{d.ImageName}";
                // Host allocator owns placement; guest-reported base addresses are informational only.
                if (_db.TryAllocate(_nextGpa, pages, PageOwnerState.GuestCode, tag, out string err))
                {
                    _stage2.RegisterPtPage(0x2000_0000UL + (ulong)_stage2.PtPages.Count * _db.PageSize, $"pt-for:{tag}");
                    _nextGpa += pages * _db.PageSize;
                }
                else
                {
                    Alert("Warning", "ownership", $"could not place driver {d.ImageName} in ownership DB", err);
                }
                if (d.Signature?.Status is "Unsigned" or "TestSignedSuspected" && _pinnedBaseline is not null)
                    Alert("Critical", "driver-signature", $"guest driver {d.ImageName} signature={d.Signature.Status} vs pinned baseline");
            }
        }

        // ACPI drift vs last-seen (host remembers; guest cannot rewrite history).
        var acpi = guest.Surface?.Acpi;
        if (acpi is not null)
        {
            foreach (var t in acpi.Tables)
            {
                if (_lastAcpiHashes.TryGetValue(t.Signature, out string? prev)
                    && !string.Equals(prev, t.Sha256, StringComparison.OrdinalIgnoreCase))
                    Alert("Warning", "acpi-drift", $"ACPI table {t.Signature} changed since last host-seen report");
                if (!t.ChecksumValid)
                    Alert("Warning", "acpi-checksum", $"ACPI table {t.Signature} checksum invalid per guest");
                _lastAcpiHashes[t.Signature] = t.Sha256;
            }
        }

        var currentDrivers = guest.Drivers.Select(KeyOf).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (string k in currentDrivers.Except(_lastDrivers))
        {
            if (_lastDrivers.Count > 0)
                Alert("Info", "driver-appeared", $"driver appeared in guest since last report: {k}");
        }
        _lastDrivers = currentDrivers;

        host.OwnershipSummary = _db.Summary();
        host.AuditTrail = _db.AuditTrail.ToList();
        return host;
    }

    private static string KeyOf(GuestDriver d) =>
        !string.IsNullOrEmpty(d.ServiceName) ? $"{d.ServiceName}" : d.ImageName;
}
