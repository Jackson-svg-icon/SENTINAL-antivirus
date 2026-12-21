using Microsoft.Win32;
using System.Diagnostics;

namespace Sentinel;

/// <summary>
/// OS integrity state from public registry values and `bcdedit`:
///  - Secure Boot:        HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled
///  - VBS:                HKLM\...\Control\DeviceGuard\EnableVirtualizationBasedSecurity
///  - HVCI (Memory Integrity): ...\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity\Enabled
///  - Test signing:       `bcdedit /enum {current}` "testsigning" element. This requires
///                        elevation on most systems; without it Sentinel reports "Unknown"
///                        (with the bcdedit error as evidence) instead of guessing.
/// </summary>
public static class IntegrityChecker
{
    public static IntegrityState Check(List<string> warnings)
    {
        var s = new IntegrityState();

        int? secureBoot = ReadDword(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled", s);
        s.SecureBoot = secureBoot switch { 1 => "Enabled", 0 => "Disabled", _ => "Unknown" };
        s.SecureBootEvidence = secureBoot is null ? "registry value missing/unreadable" :
            $"HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State\\UEFISecureBootEnabled={secureBoot}";

        int? vbs = ReadDword(@"SYSTEM\CurrentControlSet\Control\DeviceGuard", "EnableVirtualizationBasedSecurity", s);
        s.VirtualizationBasedSecurity = vbs switch { 1 => "Enabled", 0 => "Disabled", _ => "Unknown" };
        s.VirtualizationBasedSecurityEvidence = $"DeviceGuard\\EnableVirtualizationBasedSecurity={vbs?.ToString() ?? "<missing>"}";

        int? hvci = ReadDword(@"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled", s);
        s.Hvci = hvci switch { 1 => "Enabled", 0 => "Disabled", _ => "Unknown" };
        s.HvciEvidence = $"DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity\\Enabled={hvci?.ToString() ?? "<missing>"}";

        int? hvciSvcStart = ReadDword(@"SYSTEM\CurrentControlSet\Services\hvci", "Start", s);
        if (hvciSvcStart is not null)
            s.RawRegistryValues["Services\\hvci\\Start"] = hvciSvcStart.Value.ToString();

        (s.TestSigning, s.TestSigningEvidence) = QueryTestSigning();
        if (s.TestSigning == "Unknown")
            warnings.Add("testsigning state unknown: bcdedit requires elevation (re-run elevated for an authoritative value). See Integrity.TestSigningEvidence.");

        return s;
    }

    private static int? ReadDword(string subKey, string valueName, IntegrityState state)
    {
        try
        {
            using RegistryKey? k = Registry.LocalMachine.OpenSubKey(subKey, writable: false);
            object? v = k?.GetValue(valueName);
            if (v is int i) { state.RawRegistryValues[$"{subKey}\\{valueName}"] = i.ToString(); return i; }
        }
        catch { /* missing key/value => Unknown */ }
        return null;
    }

    internal static (string State, string Evidence) QueryTestSigning()
    {
        foreach (string args in new[] { "/enum {current}", "/enum" })
        {
            try
            {
                var psi = new ProcessStartInfo("bcdedit.exe", args)
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                };
                using var p = Process.Start(psi);
                if (p is null) continue;
                string stdout = p.StandardOutput.ReadToEnd();
                string stderr = p.StandardError.ReadToEnd();
                if (!p.WaitForExit(10_000)) { try { p.Kill(); } catch { } return ("Unknown", $"bcdedit {args} timed out"); }
                if (p.ExitCode != 0)
                {
                    string msg = (stderr + stdout).Trim();
                    if (msg.Length > 300) msg = msg.Substring(0, 300);
                    if (args.Contains("{current}")) continue; // try plain /enum before giving up
                    return ("Unknown", $"bcdedit {args} exit={p.ExitCode}: {msg} (elevation required on most systems)");
                }
                foreach (string line in stdout.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    var parts = line.Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length >= 2 && string.Equals(parts[0], "testsigning", StringComparison.OrdinalIgnoreCase))
                    {
                        string val = parts[1];
                        if (string.Equals(val, "Yes", StringComparison.OrdinalIgnoreCase))
                            return ("Yes", $"bcdedit {args}: testsigning Yes");
                        if (string.Equals(val, "No", StringComparison.OrdinalIgnoreCase))
                            return ("No", $"bcdedit {args}: testsigning No");
                        return ("Unknown", $"bcdedit {args}: testsigning value '{val}' not Yes/No");
                    }
                }
                if (args.Contains("{current}")) continue;
                return ("Unknown", $"bcdedit {args} ran but had no testsigning element (default is No on release builds; not treated as proof)");
            }
            catch (Exception ex)
            {
                return ("Unknown", $"bcdedit failed to run: {ex.Message}");
            }
        }
        return ("Unknown", "bcdedit unavailable");
    }
}
