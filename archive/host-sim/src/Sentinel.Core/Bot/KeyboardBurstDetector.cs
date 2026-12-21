namespace Sentinel;

/// <summary>
/// Pure BadUSB-shape detector over key-event timestamps (testable without a hook).
/// Fires once when the last 3 one-second buckets each reach the threshold —
/// a human cannot sustain that, an injecting device/script trivially can.
/// "Regular burst" = many events with low-variation inter-key intervals (machine timing).
/// Alert-only: the detector observes, it never swallows or delays keystrokes.
/// </summary>
public sealed class KeyboardBurstDetector
{
    private readonly int _thresholdPerSecond;
    private readonly int _sustainedWindows;
    private readonly Queue<long> _recent = new();
    private readonly Queue<long> _intervalsMs = new();
    private long _lastTs = -1;
    private bool _episodeActive;
    private readonly object _gate = new(); // Feed (hook thread) vs Tick (poll thread)

    public KeyboardBurstDetector(int thresholdPerSecond = 30, int sustainedWindows = 3)
    {
        _thresholdPerSecond = Math.Max(1, thresholdPerSecond);
        _sustainedWindows = Math.Max(1, sustainedWindows);
    }

    public double KeysPerSecond { get; private set; }
    public bool RegularBurst { get; private set; }
    public bool SustainedHighRate { get; private set; }
    public bool EpisodeActive => _episodeActive;

    /// <summary>Feed one key-down timestamp (ms, monotonic). Returns true exactly once per episode, at trigger.</summary>
    public bool Feed(long timestampMs)
    {
        lock (_gate)
        {
        if (_lastTs >= 0)
        {
            long interval = timestampMs - _lastTs;
            if (interval >= 0)
            {
                _intervalsMs.Enqueue(interval);
                while (_intervalsMs.Count > 60) _intervalsMs.Dequeue();
            }
        }
        _lastTs = timestampMs;
        _recent.Enqueue(timestampMs);
        Prune(timestampMs);
        UpdateStats(timestampMs);
        return Evaluate(timestampMs);
        }
    }

    /// <summary>Periodic re-evaluation (clears episodes when typing stops). Returns true on trigger.</summary>
    public bool Tick(long nowMs)
    {
        lock (_gate)
        {
            Prune(nowMs);
            UpdateStats(nowMs);
            return Evaluate(nowMs);
        }
    }

    private void Prune(long nowMs)
    {
        while (_recent.Count > 0 && _recent.Peek() < nowMs - 5000) _recent.Dequeue();
    }

    private void UpdateStats(long nowMs)
    {
        KeysPerSecond = _recent.Count(t => t > nowMs - 1000);

        if (_intervalsMs.Count >= 20)
        {
            double mean = _intervalsMs.Average();
            double variance = _intervalsMs.Average(i => (i - mean) * (i - mean));
            double stdev = Math.Sqrt(variance);
            RegularBurst = mean < 50 && mean > 0 && stdev / mean < 0.35;
        }
        else RegularBurst = false;

        bool sustained = true;
        for (int w = 0; w < _sustainedWindows; w++)
        {
            long windowStart = nowMs - (w + 1) * 1000;
            long windowEnd = nowMs - w * 1000;
            int count = _recent.Count(t => t >= windowStart && t < windowEnd);
            if (count < _thresholdPerSecond) { sustained = false; break; }
        }
        SustainedHighRate = sustained;
    }

    private bool Evaluate(long nowMs)
    {
        if (SustainedHighRate && !_episodeActive)
        {
            _episodeActive = true;
            return true;
        }
        if (!SustainedHighRate && _episodeActive && KeysPerSecond < Math.Max(1, _thresholdPerSecond / 2))
            _episodeActive = false;
        return false;
    }
}
