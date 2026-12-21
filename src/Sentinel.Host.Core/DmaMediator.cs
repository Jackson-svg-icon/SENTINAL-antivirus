namespace Sentinel.Host;

public enum DeviceTrust { Unknown, Staging, Allowed, Blocked }
public enum DmaDecision { Granted, DeniedDefaultDeny, DeniedBlocked, DeniedWrongState }

public sealed record DmaGrant(string DeviceId, ulong GpaBase, ulong Pages, long ExpiresAtTick, string Purpose);

/// <summary>
/// IOMMU/DMA mediation policy (host-enforced, default-deny):
///  - A device gets DMA only after quarantine approval (Trust=Allowed via UsbQuarantine)
///    or an explicit allowlist entry, and only into pages the ownership DB transitions
///    to DmaAllowed for the duration of the grant.
///  - Staging devices get a *staging* DMA domain: mappings confined to Staging-tagged
///    GuestData pages, never the guest's main memory regions.
///  - Any DMA fault (access outside granted pages, stolen mapping) revokes all grants
///    for the device, blocks it, and disables its port — the host-side "kill".
/// Real hardware enforcement (SMMU on Apple Silicon, VT-d/AMD-Vi on PC, Aura device
/// assignment) is delegated to the platform backend; this class is the policy brain
/// that backend must consult. Logical clock is injected for testability.
/// </summary>
public sealed class DmaMediator
{
    private readonly MemoryOwnershipDatabase _db;
    private readonly Func<long> _nowTick;
    private readonly Dictionary<string, DeviceTrust> _trust = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<DmaGrant> _grants = new();
    public HashSet<string> Allowlist { get; } = new(StringComparer.OrdinalIgnoreCase); // "VID:PID:CLASS"
    public HashSet<string> DisabledPorts { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<string> Audit { get; } = new();

    public DmaMediator(MemoryOwnershipDatabase db, Func<long> nowTick)
    {
        _db = db; _nowTick = nowTick;
    }

    public DeviceTrust TrustOf(string deviceId) =>
        _trust.TryGetValue(deviceId, out var t) ? t : DeviceTrust.Unknown;

    public void SetTrust(string deviceId, DeviceTrust trust, string reason)
    {
        _trust[deviceId] = trust;
        Audit.Add($"DMA-TRUST {deviceId} -> {trust} ({reason})");
        _db.Audit($"DMA-TRUST {deviceId} -> {trust} ({reason})");
    }

    public DmaDecision RequestMapping(string deviceId, string deviceKey, ulong gpa, ulong pages, string purpose, long ttlTicks = 10_000)
    {
        var trust = TrustOf(deviceId);
        if (trust == DeviceTrust.Blocked)
        {
            Audit.Add($"DMA-DENY {deviceId} blocked device");
            return DmaDecision.DeniedBlocked;
        }
        bool allowlisted = Allowlist.Contains(deviceKey);
        if (trust != DeviceTrust.Allowed && trust != DeviceTrust.Staging && !allowlisted)
        {
            Audit.Add($"DMA-DENY {deviceId} default-deny (trust={trust}, allowlisted={allowlisted})");
            return DmaDecision.DeniedDefaultDeny;
        }
        if (trust == DeviceTrust.Staging && !allowlisted)
        {
            // Staging devices may only map Staging-tagged pages.
            var owner = _db.Query(gpa);
            if (owner is null || !owner.Tag.StartsWith("staging", StringComparison.OrdinalIgnoreCase))
            {
                Audit.Add($"DMA-DENY {deviceId} staging device confined to staging pages (target={owner?.Tag ?? "<unowned>"})");
                return DmaDecision.DeniedWrongState;
            }
        }
        if (!_db.Transition(gpa, pages, PageOwnerState.DmaAllowed, $"dma:{deviceId}", hostInitiated: true, $"grant {purpose}"))
        {
            Audit.Add($"DMA-DENY {deviceId} transition to DmaAllowed failed at 0x{gpa:X}");
            return DmaDecision.DeniedWrongState;
        }
        var grant = new DmaGrant(deviceId, _db.PageBase(gpa), pages, _nowTick() + ttlTicks, purpose);
        _grants.Add(grant);
        Audit.Add($"DMA-GRANT {deviceId} 0x{grant.GpaBase:X} pages={pages} purpose={purpose} expires={grant.ExpiresAtTick}");
        return DmaDecision.Granted;
    }

    /// <summary>True if the device may touch this GPA right now (live, unexpired grant covering it).</summary>
    public bool IsAuthorized(string deviceId, ulong gpa)
    {
        long now = _nowTick();
        ulong page = _db.PageBase(gpa);
        return _grants.Any(g => g.DeviceId.Equals(deviceId, StringComparison.OrdinalIgnoreCase)
            && now <= g.ExpiresAtTick
            && page >= g.GpaBase && page < g.GpaBase + g.Pages * _db.PageSize
            && _db.StateOf(page) == PageOwnerState.DmaAllowed);
    }

    public int RevokeAll(string deviceId, string reason)
    {
        int revoked = 0;
        foreach (var g in _grants.Where(g => g.DeviceId.Equals(deviceId, StringComparison.OrdinalIgnoreCase)).ToList())
        {
            _db.Transition(g.GpaBase, g.Pages, PageOwnerState.GuestData, $"revoked:{deviceId}", hostInitiated: true, reason);
            _grants.Remove(g);
            revoked++;
        }
        Audit.Add($"DMA-REVOKE {deviceId} grants={revoked} ({reason})");
        return revoked;
    }

    /// <summary>DMA fault: revoke, block device, disable port. Returns audit lines.</summary>
    public IReadOnlyList<string> OnFault(string deviceId, string portId, string faultDetail)
    {
        int revoked = RevokeAll(deviceId, $"fault: {faultDetail}");
        SetTrust(deviceId, DeviceTrust.Blocked, $"DMA fault: {faultDetail}");
        DisabledPorts.Add(portId);
        var lines = new List<string>
        {
            $"DMA-FAULT {deviceId} port={portId}: {faultDetail}",
            $"DMA-KILL {deviceId}: revoked={revoked} trust=Blocked portDisabled=true",
        };
        Audit.AddRange(lines);
        _db.Violation("dma-fault", 0, lines[0]);
        return lines;
    }

    public int ExpireGrants()
    {
        long now = _nowTick();
        int n = 0;
        foreach (var g in _grants.Where(g => now > g.ExpiresAtTick).ToList())
        {
            _db.Transition(g.GpaBase, g.Pages, PageOwnerState.GuestData, $"expired:{g.DeviceId}", hostInitiated: true, "grant expiry");
            _grants.Remove(g); n++;
        }
        if (n > 0) Audit.Add($"DMA-EXPIRE grants={n}");
        return n;
    }

    public IReadOnlyList<DmaGrant> Grants => _grants;
}

public enum QuarantineState { New, Staged, Allowed, Killed }

public sealed class QuarantineRecord
{
    public string DeviceId { get; set; } = "";
    public string DeviceKey { get; set; } = ""; // VID:PID:CLASS
    public string Description { get; set; } = "";
    public QuarantineState State { get; set; } = QuarantineState.New;
    public long FirstSeenTick { get; set; }
    public long StagedAtTick { get; set; }
    public string? VerdictDetail { get; set; }
}

/// <summary>Behaviour observed while a device sits in staging (fed by guest Bot + host).</summary>
public sealed record StagingBehaviour(double KeysPerSecond, bool RegularBurst, bool IsKeyboardHid, bool UnknownVendor);

/// <summary>
/// USB quarantine flow (host side; guest Bot is only the detector/reporter):
///   New device ──► Staged in staging DMA domain ──► behaviour window ──► Allowed
///                  (enumerated, behaviour-checked)      │  (handed off to guest)
///                                                        └─► Killed ("simulate unplug":
///                                                            DMA revoked, device treated
///                                                            as removed, port stays usable)
/// Default-deny: staging timeout without a pass verdict kills the device.
/// Kill reasons: unknown-vendor HID/keyboard, machine-regular key burst, timeout,
/// or explicit DMA fault (via DmaMediator.OnFault linkage in Kill()).
/// On a real backend, "Staged" = device assigned to a staging VM/domain or the
/// translation domain with no guest route; "Allowed" = passthrough to the Windows
/// guest; "Killed" = device detached from both (host-visible unplug).
/// </summary>
public sealed class UsbQuarantine
{
    private readonly DmaMediator _dma;
    private readonly MemoryOwnershipDatabase _db;
    private readonly Func<long> _nowTick;
    private readonly long _stagingWindowTicks;
    private readonly Dictionary<string, QuarantineRecord> _records = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, StagingBehaviour> _behaviour = new(StringComparer.OrdinalIgnoreCase);

    public UsbQuarantine(DmaMediator dma, MemoryOwnershipDatabase db, Func<long> nowTick, long stagingWindowTicks = 30_000)
    {
        _dma = dma; _db = db; _nowTick = nowTick; _stagingWindowTicks = stagingWindowTicks;
    }

    public List<string> Audit { get; } = new();
    public IReadOnlyDictionary<string, QuarantineRecord> Records => _records;

    public QuarantineRecord OnDeviceSeen(string deviceId, string deviceKey, string description)
    {
        if (_records.TryGetValue(deviceId, out var existing)) return existing;
        var rec = new QuarantineRecord
        {
            DeviceId = deviceId, DeviceKey = deviceKey, Description = description,
            State = QuarantineState.Staged, FirstSeenTick = _nowTick(), StagedAtTick = _nowTick(),
        };
        _records[deviceId] = rec;
        _dma.SetTrust(deviceId, DeviceTrust.Staging, "entered quarantine staging");
        Audit.Add($"QUARANTINE {deviceId} ({deviceKey}) -> Staged (default-deny, staging DMA domain)");
        return rec;
    }

    public void ObserveBehaviour(string deviceId, StagingBehaviour behaviour) => _behaviour[deviceId] = behaviour;

    /// <summary>Evaluate one staged device. Returns the resulting state.</summary>
    public QuarantineState Evaluate(string deviceId)
    {
        if (!_records.TryGetValue(deviceId, out var rec) || rec.State != QuarantineState.Staged)
            return rec?.State ?? QuarantineState.New;

        _behaviour.TryGetValue(deviceId, out var b);
        if (b is not null && b.IsKeyboardHid && b.UnknownVendor)
            return Kill(deviceId, "unknown-vendor HID/keyboard endpoint in staging");
        if (b is not null && b.KeysPerSecond >= 30 && b.RegularBurst)
            return Kill(deviceId, $"machine-regular keyboard burst {b.KeysPerSecond:F0}/s in staging");
        if (_nowTick() - rec.StagedAtTick > _stagingWindowTicks)
            return Kill(deviceId, "staging timeout without pass verdict (default-deny)");

        // Pass: hand off to the Windows guest.
        rec.State = QuarantineState.Allowed;
        rec.VerdictDetail = "behaviour window clean; handed off to guest";
        _dma.SetTrust(deviceId, DeviceTrust.Allowed, "quarantine pass -> guest handoff");
        Audit.Add($"QUARANTINE {deviceId} -> Allowed (handoff to Windows guest) {rec.VerdictDetail}");
        _db.Audit($"QUARANTINE-HANDOFF {deviceId}");
        return rec.State;
    }

    /// <summary>Simulate-unplug kill: revoke DMA, block trust, treat device as removed.</summary>
    public QuarantineState Kill(string deviceId, string reason)
    {
        if (!_records.TryGetValue(deviceId, out var rec)) return QuarantineState.New;
        rec.State = QuarantineState.Killed;
        rec.VerdictDetail = reason;
        _dma.RevokeAll(deviceId, $"quarantine kill: {reason}");
        _dma.SetTrust(deviceId, DeviceTrust.Blocked, $"quarantine kill: {reason}");
        Audit.Add($"QUARANTINE {deviceId} -> Killed (simulate unplug; DMA revoked) reason={reason}");
        _db.Audit($"QUARANTINE-KILL {deviceId} {reason}");
        return rec.State;
    }

    /// <summary>Guest Bot reports the device vanished (real unplug or our kill took effect).</summary>
    public void OnDeviceRemoved(string deviceId)
    {
        if (_records.TryGetValue(deviceId, out var rec) && rec.State == QuarantineState.Staged)
            Kill(deviceId, "device removed while staged");
        _dma.RevokeAll(deviceId, "device removed");
        Audit.Add($"QUARANTINE {deviceId} removed (cleanup)");
    }

    public QuarantineState StateOf(string deviceId) =>
        _records.TryGetValue(deviceId, out var r) ? r.State : QuarantineState.New;
}
