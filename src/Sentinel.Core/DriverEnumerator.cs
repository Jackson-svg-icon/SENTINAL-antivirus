using Microsoft.Win32;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Sentinel;

/// <summary>
/// Enumerates LOADED kernel modules (EnumDeviceDrivers / NtQuerySystemInformation),
/// then joins them to service-registry entries and live SCM state by image file name.
/// </summary>
public static class DriverEnumerator
{
    public sealed record Options(bool CheckSignatures = true, bool ComputeHashes = true, Action<string>? Log = null);

    public static List<DriverInfo> Enumerate(Options opts, List<string> warnings)
    {
        var loaded = EnumerateLoadedModules(warnings);
        var registry = ReadServiceRegistry(warnings);
        var scmState = ReadScmDriverStates(warnings);
        var byFileName = new Dictionary<string, ServiceReg>(StringComparer.OrdinalIgnoreCase);
        foreach (var svcReg in registry)
        {
            var file = FileBaseName(svcReg.ImagePathRaw);
            if (!string.IsNullOrEmpty(file) && !byFileName.ContainsKey(file))
                byFileName[file] = svcReg;
        }

        var result = new List<DriverInfo>();
        foreach (var mod in loaded)
        {
            var d = new DriverInfo
            {
                ImageName = mod.FileName,
                ImagePath = mod.FullPath,
                BaseAddress = mod.Base,
                Size = mod.Size,
            };

            if (byFileName.TryGetValue(mod.FileName, out var svc))
            {
                d.ServiceName = svc.ServiceName;
                d.ServiceType = svc.Type;
                d.ServiceStart = svc.Start;
            }
            else
            {
                d.Flags.Add("no-service-registry-entry");
            }
            if (d.ServiceName is not null && scmState.TryGetValue(d.ServiceName, out var state))
                d.ServiceStateFromScm = state;

            try
            {
                var fvi = FileVersionInfo.GetVersionInfo(d.ImagePath);
                d.CompanyName = string.IsNullOrWhiteSpace(fvi.CompanyName) ? null : fvi.CompanyName;
                d.FileVersion = string.IsNullOrWhiteSpace(fvi.FileVersion) ? null : fvi.FileVersion;
            }
            catch { /* best effort */ }

            if (opts.ComputeHashes && File.Exists(d.ImagePath))
            {
                try
                {
                    using var fs = File.OpenRead(d.ImagePath);
                    using var sha = SHA256.Create();
                    d.Sha256 = Convert.ToHexString(sha.ComputeHash(fs)).ToLowerInvariant();
                }
                catch (Exception ex) { warnings.Add($"hash failed for {d.ImageName}: {ex.Message}"); }
            }

            if (opts.CheckSignatures)
            {
                opts.Log?.Invoke($"checking signature: {d.ImageName}");
                d.Signature = SignatureChecker.Check(d.ImagePath);
                if (d.Signature.Status == "Unsigned") d.Flags.Add("unsigned");
                if (d.Signature.Status == "TestSignedSuspected") d.Flags.Add("test-signed-suspected");
                if (d.Signature.Status == "InvalidSignature" || d.Signature.Status == "Expired") d.Flags.Add("invalid-or-expired-signature");
            }
            else
            {
                d.Signature = new SignatureInfo { Status = "Skipped", Note = "--skip-signatures" };
            }

            if (!IsInStandardDriverLocation(d.ImagePath))
                d.Flags.Add("path-outside-system32-or-driverstore");

            result.Add(d);
        }

        result.Sort((a, b) => string.Compare(a.ImageName, b.ImageName, StringComparison.OrdinalIgnoreCase));
        return result;
    }

    /// <summary>
    /// NtQuerySystemInformation returns NT object paths (\SystemRoot\...), which
    /// File APIs cannot open. Map the well-known prefixes to DOS paths.
    /// </summary>
    internal static string NormalizeNtPath(string path)
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (path.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            return Path.Combine(windows, path.Substring(@"\SystemRoot\".Length));
        if (string.Equals(path, @"\SystemRoot", StringComparison.OrdinalIgnoreCase))
            return windows;
        if (path.StartsWith(@"\??\", StringComparison.Ordinal))
            return NormalizeNtPath(path.Substring(4));
        return path;
    }

    private sealed record LoadedModule(string FileName, string FullPath, ulong Base, ulong Size);
    private sealed record ServiceReg(string ServiceName, string? ImagePathRaw, int? Type, int? Start);

    private static List<LoadedModule> EnumerateLoadedModules(List<string> warnings)
    {
        // Preferred: NtQuerySystemInformation gives base, size and full path in one call.
        try
        {
            uint needed = 0;
            int status = NativeMethods.NtQuerySystemInformation(11, IntPtr.Zero, 0, out needed);
            // STATUS_INFO_LENGTH_MISMATCH = 0xC0000004; buffer-size probe pattern.
            if (needed == 0) needed = 1024 * 1024;
            var buffer = Marshal.AllocHGlobal((int)needed);
            try
            {
                status = NativeMethods.NtQuerySystemInformation(11, buffer, needed, out uint returned);
                if (status != 0)
                {
                    warnings.Add($"NtQuerySystemInformation(SystemModuleInformation) status 0x{status:X8}; falling back to EnumDeviceDrivers");
                }
                else
                {
                    uint count = (uint)Marshal.ReadInt32(buffer);
                    var modules = new List<LoadedModule>();
                    // RTL_PROCESS_MODULES is { ULONG NumberOfModules; Modules[1] }.
                    // Natural alignment pads the header to pointer size (8 on x64/ARM64),
                    // so the first entry starts at IntPtr.Size.
                    int offset = IntPtr.Size;
                    int entrySize = NativeMethods.ModuleEntrySize;
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr entryPtr = IntPtr.Add(buffer, offset + i * entrySize);
                        var entry = Marshal.PtrToStructure<NativeMethods.RtlProcessModuleInformation>(entryPtr);
                        // Kernel writes the path + NUL only; bytes after the first NUL are
                        // stale pool data and must be cut, not trimmed from the end.
                        byte[] pathBytes = entry.FullPathName ?? Array.Empty<byte>();
                        int nul = Array.IndexOf<byte>(pathBytes, 0);
                        string full = Encoding.ASCII.GetString(pathBytes, 0, nul >= 0 ? nul : pathBytes.Length);
                        if (string.IsNullOrEmpty(full)) continue;
                        full = NormalizeNtPath(full);
                        string file = Path.GetFileName(full);
                        modules.Add(new LoadedModule(file, full,
                            (ulong)entry.ImageBaseAddress, entry.ImageSize));
                    }
                    if (modules.Count > 0)
                    {
                        if (modules.All(m => m.Base == 0))
                            warnings.Add("loaded-module base addresses are zeroed by the kernel for this (non-elevated) token; paths/sizes are unaffected. Re-run elevated for base addresses.");
                        return modules;
                    }
                    warnings.Add("NtQuerySystemInformation returned no modules; falling back to EnumDeviceDrivers");
                }
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        catch (Exception ex)
        {
            warnings.Add($"NtQuerySystemInformation failed ({ex.Message}); falling back to EnumDeviceDrivers");
        }

        // Fallback: EnumDeviceDrivers + per-module name/path queries (psapi).
        var list = new List<LoadedModule>();
        if (!NativeMethods.EnumDeviceDrivers(null, 0, out uint bytesNeeded))
        {
            warnings.Add($"EnumDeviceDrivers size probe failed (Win32 {Marshal.GetLastWin32Error()})");
            return list;
        }
        int count2 = (int)(bytesNeeded / (uint)IntPtr.Size);
        var bases = new IntPtr[count2];
        if (!NativeMethods.EnumDeviceDrivers(bases, bytesNeeded, out _))
        {
            warnings.Add($"EnumDeviceDrivers failed (Win32 {Marshal.GetLastWin32Error()})");
            return list;
        }
        foreach (var b in bases)
        {
            if (b == IntPtr.Zero) continue;
            var nameSb = new StringBuilder(1024);
            NativeMethods.GetDeviceDriverBaseName(b, nameSb, (uint)nameSb.Capacity);
            var pathSb = new StringBuilder(1024);
            NativeMethods.GetDeviceDriverFileName(b, pathSb, (uint)pathSb.Capacity);
            string file = nameSb.ToString();
            string path = pathSb.ToString();
            if (string.IsNullOrEmpty(file)) file = Path.GetFileName(path);
            list.Add(new LoadedModule(file, path, (ulong)b, 0));
        }
        return list;
    }

    private static List<ServiceReg> ReadServiceRegistry(List<string> warnings)
    {
        var list = new List<ServiceReg>();
        try
        {
            using RegistryKey? services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", writable: false);
            if (services is null) { warnings.Add("service registry key not readable"); return list; }
            foreach (var name in services.GetSubKeyNames())
            {
                using RegistryKey? sub = services.OpenSubKey(name, writable: false);
                if (sub is null) continue;
                int? type = sub.GetValue("Type") is int t ? t : null;
                // Kernel driver (1), file-system driver (2), recognizer driver (8).
                if (type is not (1 or 2 or 8)) continue;
                string? image = sub.GetValue("ImagePath") as string;
                int? start = sub.GetValue("Start") is int s ? s : null;
                list.Add(new ServiceReg(name, image, type, start));
            }
        }
        catch (Exception ex) { warnings.Add($"service registry read failed: {ex.Message}"); }
        return list;
    }

    private static Dictionary<string, string> ReadScmDriverStates(List<string> warnings)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        IntPtr scm = NativeMethods.OpenSCManager(null, null, NativeMethods.SC_MANAGER_ENUMERATE_SERVICE);
        if (scm == IntPtr.Zero)
        {
            warnings.Add($"OpenSCManager(ENUMERATE) failed (Win32 {Marshal.GetLastWin32Error()}); SCM states unavailable");
            return map;
        }
        IntPtr buffer = IntPtr.Zero;
        try
        {
            uint needed = 0, returned = 0, resume = 0;
            NativeMethods.EnumServicesStatusEx(scm, 0, NativeMethods.SERVICE_DRIVER, NativeMethods.SERVICE_ACTIVE,
                IntPtr.Zero, 0, out needed, out returned, out resume, null);
            if (needed == 0) return map;
            buffer = Marshal.AllocHGlobal((int)needed);
            if (!NativeMethods.EnumServicesStatusEx(scm, 0, NativeMethods.SERVICE_DRIVER, NativeMethods.SERVICE_ACTIVE,
                    buffer, needed, out _, out returned, out resume, null))
            {
                warnings.Add($"EnumServicesStatusEx failed (Win32 {Marshal.GetLastWin32Error()})");
                return map;
            }
            int entrySize = Marshal.SizeOf<NativeMethods.EnumServiceStatusProcess>();
            for (int i = 0; i < returned; i++)
            {
                IntPtr p = IntPtr.Add(buffer, i * entrySize);
                var e = Marshal.PtrToStructure<NativeMethods.EnumServiceStatusProcess>(p);
                string name = Marshal.PtrToStringUni(e.LpServiceName) ?? "";
                if (name.Length == 0) continue;
                map[name] = e.ServiceStatus.DwCurrentState == NativeMethods.SERVICE_STATE_RUNNING ? "Running" : $"State={e.ServiceStatus.DwCurrentState}";
            }
        }
        catch (Exception ex) { warnings.Add($"SCM enumeration failed: {ex.Message}"); }
        finally
        {
            if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            NativeMethods.CloseServiceHandle(scm);
        }
        return map;
    }

    internal static string FileBaseName(string? imagePathRaw)
    {
        if (string.IsNullOrWhiteSpace(imagePathRaw)) return "";
        string expanded = Environment.ExpandEnvironmentVariables(imagePathRaw.Trim());
        // Strip surrounding quotes and trailing arguments (e.g. svchost -k ...).
        if (expanded.StartsWith('"'))
        {
            int end = expanded.IndexOf('"', 1);
            if (end > 0) expanded = expanded.Substring(1, end - 1);
        }
        else
        {
            int space = expanded.IndexOf(' ');
            if (space > 0) expanded = expanded.Substring(0, space);
        }
        expanded = expanded.Replace('\\', '/');
        int slash = expanded.LastIndexOf('/');
        return slash >= 0 ? expanded.Substring(slash + 1) : expanded;
    }

    private static bool IsInStandardDriverLocation(string path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        string norm = path.Replace('\\', '/');
        string sys32 = (Environment.GetFolderPath(Environment.SpecialFolder.System) ?? @"C:\Windows\System32").Replace('\\', '/');
        return norm.StartsWith(sys32, StringComparison.OrdinalIgnoreCase)
            || norm.Contains("/DriverStore/FileRepository/", StringComparison.OrdinalIgnoreCase);
    }
}
