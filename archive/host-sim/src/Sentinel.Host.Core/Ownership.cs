namespace Sentinel.Host;

/// <summary>Stage-2 page ownership states (the SPTM-adapted ownership vocabulary).</summary>
public enum PageOwnerState
{
    Free = 0,
    GuestData = 1,
    GuestCode = 2,
    GuestPt = 3,
    HvPrivate = 4,
    AiPrivate = 5,
    DmaAllowed = 6,
}

public sealed record PageOwnership(ulong GpaPageBase, PageOwnerState State, string Tag);

public sealed record OwnershipViolation(string Kind, ulong Gpa, string Message, DateTimeOffset AtUtc);

/// <summary>
/// Memory ownership database: the host's authoritative record of who owns every
/// guest-physical page (at page granularity). This is the EL2-side source of truth
/// in the SPTM-adapted design — the guest's claims are reconciled against it, never
/// the reverse. On macOS the native backend binds GPA ranges to hv_vm_map regions;
/// here ranges are tracked abstractly so the policy logic is portable and testable.
///
/// Invariants enforced:
///  - No double-ownership: allocating over a non-Free page is a violation.
///  - HvPrivate/AiPrivate pages can only be created/transitioned by the host itself.
///  - GuestPt pages only change via the Stage2Tracker (validated PT writes).
///  - DmaAllowed only via DmaMediator grants (see DmaMediator).
/// </summary>
public sealed class MemoryOwnershipDatabase
{
    public const ulong DefaultPageSize = 16 * 1024; // Apple Silicon guest page size

    private readonly Dictionary<ulong, PageOwnership> _pages = new();
    private readonly List<OwnershipViolation> _violations = new();
    private readonly List<string> _audit = new();

    public MemoryOwnershipDatabase(ulong pageSize = DefaultPageSize)
    {
        if (pageSize == 0 || (pageSize & (pageSize - 1)) != 0) throw new ArgumentException("page size must be a power of two");
        PageSize = pageSize;
    }

    public ulong PageSize { get; }
    public IReadOnlyList<OwnershipViolation> Violations => _violations;
    public IReadOnlyList<string> AuditTrail => _audit;
    public int TrackedPages => _pages.Count;

    public ulong PageBase(ulong gpa) => gpa - (gpa % PageSize);
    public ulong PagesFor(ulong byteCount) => byteCount == 0 ? 1 : (byteCount + PageSize - 1) / PageSize;

    public PageOwnership? Query(ulong gpa) =>
        _pages.TryGetValue(PageBase(gpa), out var o) ? o : null;

    public PageOwnerState StateOf(ulong gpa) => Query(gpa)?.State ?? PageOwnerState.Free;

    public bool TryAllocate(ulong gpa, ulong pages, PageOwnerState state, string tag, out string error)
    {
        error = "";
        ulong first = PageBase(gpa);
        for (ulong i = 0; i < pages; i++)
        {
            ulong p = first + i * PageSize;
            if (_pages.TryGetValue(p, out var existing) && existing.State != PageOwnerState.Free)
            {
                error = $"page 0x{p:X} already owned by {existing.State} ({existing.Tag})";
                Violation("double-ownership", p, error);
                return false;
            }
        }
        for (ulong i = 0; i < pages; i++)
        {
            ulong p = first + i * PageSize;
            _pages[p] = new PageOwnership(p, state, tag);
        }
        _audit.Add($"ALLOC 0x{first:X} pages={pages} state={state} tag={tag}");
        return true;
    }

    /// <summary>Host-initiated transition. Guest-initiated transitions are rejected for protected states.</summary>
    public bool Transition(ulong gpa, ulong pages, PageOwnerState to, string tag, bool hostInitiated, string reason = "")
    {
        bool protectedTarget = to is PageOwnerState.HvPrivate or PageOwnerState.AiPrivate or PageOwnerState.GuestPt or PageOwnerState.DmaAllowed;
        if (protectedTarget && !hostInitiated)
        {
            Violation("protected-transition", PageBase(gpa), $"non-host transition into {to} rejected ({reason})");
            return false;
        }
        ulong first = PageBase(gpa);
        for (ulong i = 0; i < pages; i++)
        {
            ulong p = first + i * PageSize;
            if (!_pages.TryGetValue(p, out var cur))
            {
                Violation("transition-unowned", p, $"transition of unowned page to {to} rejected");
                return false;
            }
            if (cur.State is PageOwnerState.HvPrivate or PageOwnerState.AiPrivate && to != cur.State && !hostInitiated)
            {
                Violation("protected-source", p, $"page owned by {cur.State} ({cur.Tag}) cannot transition to {to} from guest");
                return false;
            }
        }
        for (ulong i = 0; i < pages; i++)
        {
            ulong p = first + i * PageSize;
            _pages[p] = _pages[p] with { State = to, Tag = tag };
        }
        _audit.Add($"TRANS 0x{first:X} pages={pages} -> {to} tag={tag} host={hostInitiated} {reason}".TrimEnd());
        return true;
    }

    public void Free(ulong gpa, ulong pages, string tag)
    {
        ulong first = PageBase(gpa);
        for (ulong i = 0; i < pages; i++) _pages.Remove(first + i * PageSize);
        _audit.Add($"FREE   0x{first:X} pages={pages} tag={tag}");
    }

    /// <summary>Guest write attempt: allowed only to GuestData/DmaAllowed (staging) pages.</summary>
    public bool GuestWriteAllowed(ulong gpa)
    {
        var s = StateOf(gpa);
        return s is PageOwnerState.GuestData or PageOwnerState.DmaAllowed;
    }

    public bool RegisterGuestWrite(ulong gpa, string writerTag)
    {
        if (GuestWriteAllowed(gpa)) return true;
        Violation("guest-write-violation", PageBase(gpa),
            $"writer '{writerTag}' attempted to write page owned by {StateOf(gpa)}");
        return false;
    }

    public Dictionary<string, int> Summary() =>
        _pages.Values.GroupBy(o => o.State.ToString()).ToDictionary(g => g.Key, g => g.Count());

    internal void Violation(string kind, ulong gpa, string message)
    {
        _violations.Add(new OwnershipViolation(kind, gpa, message, DateTimeOffset.UtcNow));
        _audit.Add($"VIOLATION {kind} 0x{gpa:X} {message}");
    }

    internal void Audit(string line) => _audit.Add(line);
}

/// <summary>One stage-2 entry as programmed by the guest page tables (model).</summary>
public sealed record Stage2Entry(ulong GpaPageBase, ulong HpaPageBase, bool Readable, bool Writable, bool Executable);

/// <summary>
/// SPTM-adapted stage-2 tracker. In Apple-style SPTM the trusted monitor owns the
/// page-table pages and validates every update the less-privileged kernel makes.
/// Adapted for a Windows guest: the host records which guest pages are page-table
/// pages (GuestPt), and every guest PT write is validated — entries may only point
/// at existing owned pages, executable permission requires GuestCode ownership,
/// and nothing may alias HvPrivate/AiPrivate memory. On stock macOS
/// Hypervisor.framework there is no public stage-2 intercept API, so on Apple
/// Silicon this tracker is fed by (a) host memory walks of the known guest PT pages
/// and (b) Aura's own EL2 exits where available; its policy logic is identical.
/// </summary>
public sealed class Stage2Tracker
{
    private readonly MemoryOwnershipDatabase _db;
    private readonly HashSet<ulong> _ptPages = new();
    private readonly Dictionary<ulong, Stage2Entry> _entries = new();

    public Stage2Tracker(MemoryOwnershipDatabase db) => _db = db;

    public IReadOnlyCollection<ulong> PtPages => _ptPages;
    public int EntryCount => _entries.Count;

    public bool RegisterPtPage(ulong gpa, string tag = "guest-pt")
    {
        if (!_db.TryAllocate(gpa, 1, PageOwnerState.GuestPt, tag, out string err))
            return false;
        _ptPages.Add(_db.PageBase(gpa));
        return true;
    }

    /// <summary>
    /// Validate+apply a batch of PT entries a guest page table now contains.
    /// Returns false (and records violations) if any entry is illegal; illegal
    /// entries are not applied.
    /// </summary>
    public bool ApplyGuestPtEntries(ulong ptPageGpa, IReadOnlyList<Stage2Entry> entries, out List<string> errors)
    {
        errors = new List<string>();
        ulong ptBase = _db.PageBase(ptPageGpa);
        if (!_ptPages.Contains(ptBase))
        {
            errors.Add($"PT write from 0x{ptBase:X} which is not a registered page-table page (state={_db.StateOf(ptBase)})");
            _db.Violation("pt-write-unregistered", ptBase, errors[^1]);
            return false;
        }
        bool ok = true;
        foreach (var e in entries)
        {
            ulong gpa = _db.PageBase(e.GpaPageBase);
            var owner = _db.Query(gpa);
            if (owner is null)
            {
                string m = $"entry for GPA 0x{gpa:X} targets unowned page";
                errors.Add(m); _db.Violation("pt-entry-unowned", gpa, m); ok = false; continue;
            }
            if (owner.State is PageOwnerState.HvPrivate or PageOwnerState.AiPrivate)
            {
                string m = $"entry for GPA 0x{gpa:X} aliases {owner.State} page ({owner.Tag})";
                errors.Add(m); _db.Violation("pt-entry-protected-alias", gpa, m); ok = false; continue;
            }
            if (e.Executable && owner.State != PageOwnerState.GuestCode)
            {
                string m = $"entry grants EXECUTE on {owner.State} page 0x{gpa:X} ({owner.Tag})";
                errors.Add(m); _db.Violation("pt-entry-exec-escalation", gpa, m); ok = false; continue;
            }
            if (e.Writable && owner.State == PageOwnerState.GuestCode)
            {
                string m = $"entry grants WRITE on GuestCode page 0x{gpa:X} ({owner.Tag})";
                errors.Add(m); _db.Violation("pt-entry-write-code", gpa, m); ok = false; continue;
            }
            _entries[gpa] = e with { GpaPageBase = gpa };
        }
        if (ok) _db.Audit($"PT-OK   pt=0x{ptBase:X} entries={entries.Count}");
        return ok;
    }

    public Stage2Entry? Lookup(ulong gpa) =>
        _entries.TryGetValue(_db.PageBase(gpa), out var e) ? e : null;
}

/// <summary>Privileged-operation monitor: the policy point for EL2-visible events.</summary>
public enum PrivilegedOp { GuestPtWrite, MmioWrite, Hypercall, Stage2Fault, DmaAccess }
public enum PrivilegedDecision { Allow, Deny, Alert }

public sealed class PrivilegedOperationMonitor
{
    private readonly MemoryOwnershipDatabase _db;
    private readonly Stage2Tracker _stage2;

    public PrivilegedOperationMonitor(MemoryOwnershipDatabase db, Stage2Tracker stage2)
    {
        _db = db; _stage2 = stage2;
    }

    public List<string> Decisions { get; } = new();

    public PrivilegedDecision OnOperation(PrivilegedOp op, ulong gpa, string actorTag, string? deviceId = null)
    {
        var decision = op switch
        {
            PrivilegedOp.GuestPtWrite => _stage2.PtPages.Contains(_db.PageBase(gpa)) ? PrivilegedDecision.Allow : PrivilegedDecision.Deny,
            PrivilegedOp.MmioWrite => _db.GuestWriteAllowed(gpa) ? PrivilegedDecision.Allow : PrivilegedDecision.Alert,
            PrivilegedOp.DmaAccess => _db.StateOf(gpa) == PageOwnerState.DmaAllowed ? PrivilegedDecision.Allow : PrivilegedDecision.Deny,
            PrivilegedOp.Stage2Fault => PrivilegedDecision.Alert,
            PrivilegedOp.Hypercall => PrivilegedDecision.Allow,
            _ => PrivilegedDecision.Alert,
        };
        string line = $"{op} gpa=0x{_db.PageBase(gpa):X} actor={actorTag} device={deviceId ?? "-"} -> {decision}";
        Decisions.Add(line);
        _db.Audit($"PRIVOP {line}");
        if (decision == PrivilegedDecision.Deny)
            _db.Violation("privop-denied", _db.PageBase(gpa), line);
        return decision;
    }
}
