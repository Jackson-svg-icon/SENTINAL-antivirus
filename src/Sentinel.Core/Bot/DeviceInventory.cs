using Microsoft.Win32;
using System.Text.RegularExpressions;

namespace Sentinel;

/// <summary>
/// Guest-visible device inventory from HKLM\SYSTEM\CurrentControlSet\Enum\{USB,HID}.
/// This is the Windows-guest approximation of strict device policy available without
/// kernel/hypervisor support: real IOMMU/DMA-remapping policy is enforced by the
/// hypervisor + Windows kernel (VT-d/AMD-Vi on x86; the host on Apple Silicon), not by
/// a user-mode program. Sentinel Bot therefore *observes and scores* device arrivals
/// (new HID/keyboard-class devices from unknown vendors are the classic BadUSB shape)
/// and alerts; it does not — and from user mode cannot — block DMA or device attach.
/// </summary>
public static partial class DeviceInventory
{
    /// <summary>Small known-peripherals VID list (lowercase hex). Absence only raises the AI score slightly.</summary>
    public static readonly HashSet<string> KnownVendors = new(StringComparer.OrdinalIgnoreCase)
    {
        "046d", "045e", "05ac", "413c", "17ef", "8087", "0b05", "1038", "1532", "258a", "1a2c", "0951", "13d3", "04f2",
    };

    [GeneratedRegex(@"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", RegexOptions.IgnoreCase)]
    private static partial Regex VidPidRegex();

    public static List<DeviceInfo> Enumerate(List<string>? warnings = null)
    {
        var devices = new List<DeviceInfo>();
        foreach (string branch in new[] { "USB", "HID" })
        {
            try
            {
                using RegistryKey? root = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Enum\{branch}", writable: false);
                if (root is null) continue;
                foreach (string vidPidKey in root.GetSubKeyNames())
                {
                    using RegistryKey? vidKey = root.OpenSubKey(vidPidKey, writable: false);
                    if (vidKey is null) continue;
                    foreach (string instance in vidKey.GetSubKeyNames())
                    {
                        using RegistryKey? instKey = vidKey.OpenSubKey(instance, writable: false);
                        if (instKey is null) continue;
                        var m = VidPidRegex().Match(vidPidKey);
                        string? desc = instKey.GetValue("FriendlyName") as string
                            ?? instKey.GetValue("DeviceDesc") as string;
                        string? service = instKey.GetValue("Service") as string;
                        bool hidBranch = branch == "HID";
                        bool isKeyboard = hidBranch
                            || (desc?.Contains("Keyboard", StringComparison.OrdinalIgnoreCase) ?? false)
                            || string.Equals(service, "kbdhid", StringComparison.OrdinalIgnoreCase);
                        devices.Add(new DeviceInfo
                        {
                            InstanceId = $"{branch}\\{vidPidKey}\\{instance}",
                            Vid = m.Success ? m.Groups[1].Value.ToLowerInvariant() : null,
                            Pid = m.Success ? m.Groups[2].Value.ToLowerInvariant() : null,
                            Description = desc,
                            Service = service,
                            Transport = branch == "HID" ? "HID" : "USB",
                            IsKeyboardHid = isKeyboard,
                            UnknownVendor = !(m.Success && KnownVendors.Contains(m.Groups[1].Value)),
                        });
                    }
                }
            }
            catch (Exception ex)
            {
                warnings?.Add($"device inventory branch {branch} failed: {ex.Message}");
            }
        }
        devices.Sort((a, b) => string.Compare(a.InstanceId, b.InstanceId, StringComparison.OrdinalIgnoreCase));
        return devices;
    }
}
