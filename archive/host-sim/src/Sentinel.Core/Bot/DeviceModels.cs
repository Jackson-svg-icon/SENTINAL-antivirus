namespace Sentinel;

/// <summary>One guest-visible USB/HID device instance (from the PnP registry Enum tree).</summary>
public sealed class DeviceInfo
{
    public string InstanceId { get; set; } = "";
    public string? Vid { get; set; }
    public string? Pid { get; set; }
    public string? Description { get; set; }
    public string? Service { get; set; }
    public string Transport { get; set; } = "USB";
    public bool IsKeyboardHid { get; set; }
    /// <summary>VID not in the small known-peripherals list (DeviceInventory). "Unknown" is not "malicious".</summary>
    public bool UnknownVendor { get; set; }
}

public sealed class BotEvent
{
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    /// <summary>new-device | keyboard-burst | simulation | heartbeat | device-inventory</summary>
    public string Kind { get; set; } = "";
    public string Message { get; set; } = "";
    public DeviceInfo? Device { get; set; }
    public double? KeysPerSecond { get; set; }
    public double? AiRiskScore { get; set; }
    public string? AiVerdict { get; set; }
    public Dictionary<string, double>? AiFeatures { get; set; }
    public bool IsSimulation { get; set; }
}
