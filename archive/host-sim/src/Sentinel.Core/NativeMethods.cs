using System.Runtime.InteropServices;
using System.Text;

namespace Sentinel;

/// <summary>
/// Public Windows API P/Invokes used by Sentinel. All are documented user-mode APIs;
/// Sentinel loads no kernel driver of its own and does not tamper with any driver.
/// </summary>
public static partial class NativeMethods
{
    // ---- Loaded kernel modules: NtQuerySystemInformation(SystemModuleInformation = 11) ----
    // Layout follows the widely published RTL_PROCESS_MODULE_INFORMATION structure.
    [DllImport("ntdll.dll", SetLastError = true)]
    public static extern int NtQuerySystemInformation(
        int systemInformationClass, IntPtr systemInformation,
        uint systemInformationLength, out uint returnLength);

    [StructLayout(LayoutKind.Sequential)]
    public struct RtlProcessModuleInformation
    {
        public IntPtr Section;
        public IntPtr MappedBase;
        public IntPtr ImageBaseAddress;
        public uint ImageSize;
        public uint Flags;
        public ushort LoadOrderIndex;
        public ushort InitOrderIndex;
        public ushort LoadCount;
        public ushort OffsetToFileName;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 256)]
        public byte[] FullPathName;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RtlProcessModules
    {
        public uint NumberOfModules;
        // Modules follow inline; read via manual stride arithmetic.
    }

    public static readonly int ModuleEntrySize = Marshal.SizeOf<RtlProcessModuleInformation>();

    // ---- Loaded kernel modules (fallback): EnumDeviceDrivers (psapi) ----
    [DllImport("psapi.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool EnumDeviceDrivers(
        [Out] IntPtr[]? lpImageBaseAddresses, uint cb, out uint lpcbNeeded);

    [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetDeviceDriverBaseName(
        IntPtr imageBaseAddress, StringBuilder lpBaseName, uint nSize);

    [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetDeviceDriverFileName(
        IntPtr imageBaseAddress, StringBuilder lpFileName, uint nSize);

    // ---- Services: SCM enumeration (EnumServicesStatusEx, driver services only) ----
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseServiceHandle(IntPtr hSCObject);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct ServiceStatusProcess
    {
        public uint DwServiceType;
        public uint DwCurrentState;
        public uint DwControlsAccepted;
        public uint DwWin32ExitCode;
        public uint DwServiceSpecificExitCode;
        public uint DwCheckPoint;
        public uint DwWaitHint;
        public uint DwProcessId;
        public uint DwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct EnumServiceStatusProcess
    {
        public IntPtr LpServiceName;
        public IntPtr LpDisplayName;
        public ServiceStatusProcess ServiceStatus;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool EnumServicesStatusEx(
        IntPtr hSCManager, int infoLevel, uint dwServiceType, uint dwServiceState,
        IntPtr lpBuffer, uint cbBufSize, out uint pcbBytesNeeded,
        out uint lpServicesReturned, out uint lpResumeHandle, string? lpGroupName);

    public const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004;
    public const uint SERVICE_KERNEL_DRIVER = 0x00000001;
    public const uint SERVICE_FILE_SYSTEM_DRIVER = 0x00000002;
    public const uint SERVICE_RECOGNIZER_DRIVER = 0x00000008;
    public const uint SERVICE_DRIVER = 0x0000000B; // kernel | fs | recognizer
    public const uint SERVICE_ACTIVE = 0x00000001;
    public const uint SERVICE_STATE_RUNNING = 0x00000004;

    // ---- Firmware tables: GetSystemFirmwareTable ('ACPI' / 'FIRM' providers) ----
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint GetSystemFirmwareTable(
        uint firmwareTableProviderSignature, uint firmwareTableId,
        IntPtr firmwareTableBuffer, uint bufferSize);

    /// <summary>
    /// Packs a 4-char signature the way Windows expects in GetSystemFirmwareTable:
    /// as a C multi-char constant, i.e. first char in the most-significant byte
    /// ('ACPI' == 0x41435049). The enumeration buffer, by contrast, contains the
    /// signature bytes in ASCII order, so callers read strings from the buffer and
    /// pass them back through this function.
    /// </summary>
    public static uint FourCc(string s)
    {
        if (s.Length != 4) throw new ArgumentException("FourCC must be 4 chars", nameof(s));
        return (uint)((s[0] << 24) | (s[1] << 16) | (s[2] << 8) | s[3]);
    }

    /// <summary>
    /// Table-ID packing for GetSystemFirmwareTable, empirically opposite to the
    /// provider packing on current Windows: provider 'ACPI' must be 0x41435049
    /// (BE) while table 'FACP' must be 0x50434146 (LE, first char in low byte).
    /// Verified against a live host: BE-provider/LE-id returns real tables,
    /// every other combination returns size 0.
    /// </summary>
    public static uint FourCcTableId(string s)
    {
        if (s.Length != 4) throw new ArgumentException("FourCC must be 4 chars", nameof(s));
        return (uint)(s[0] | (s[1] << 8) | (s[2] << 16) | (s[3] << 24));
    }

    public static string FourCcToString(uint v) =>
        new string(new[] { (char)(v & 0xFF), (char)((v >> 8) & 0xFF), (char)((v >> 16) & 0xFF), (char)((v >> 24) & 0xFF) }).TrimEnd('\0');

    // ---- Authenticode verification: WinVerifyTrust (wintrust.dll) ----
    public static readonly Guid WinTrustActionGenericVerifyV2 = new("00AAC56B-CD44-11D0-8CC2-00C04FC2BD8E");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WinTrustFileInfo
    {
        public uint CbStruct;
        public string? PszFilePath;
        public IntPtr HFile;
        public IntPtr PgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WinTrustData
    {
        public uint CbStruct;
        public IntPtr PPolicyCallbackData;
        public IntPtr PSIPolicyData;
        public uint DwUIChoice;        // WTD_UI_NONE = 2
        public uint FdwRevocationChecks; // WTD_REVOKE_NONE = 0
        public uint DwUnionChoice;     // WTD_CHOICE_FILE = 1
        public IntPtr PFile;
        public uint DwStateAction;     // WTD_STATEACTION_VERIFY = 1, CLOSE = 2
        public IntPtr HWvtStateData;
        public string? PwszUrlReference;
        public uint DwProvFlags;
        public uint DwUIContext;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint WinVerifyTrust(
        IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, IntPtr pWVTData);

    // ---- Authenticode via CryptQueryObject/CryptMsg (crypt32) ----
    // NOTE: WinVerifyTrust was evaluated first and returns TRUST_E_BAD_DIGEST
    // (0x800B0001) for every file (signed, unsigned, even from Microsoft-signed
    // PowerShell) on the Windows 26200 test host, so Sentinel verifies embedded
    // PKCS#7 digests itself following the public Authenticode PE hashing spec.
    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CryptQueryObject(
        uint dwObjectType, string pvObject, uint dwContentFlags, uint dwFormatFlags, uint dwFlags,
        out uint pdwMsgEncodingType, out uint pdwContentType, out uint pdwFormatType,
        out IntPtr phCertStore, out IntPtr phMsg, out IntPtr ppvContext);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CryptMsgGetParam(
        IntPtr hCryptMsg, uint dwParamType, uint dwIndex, byte[]? pvData, ref uint pcbData);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CryptMsgClose(IntPtr hCryptMsg);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CertCloseStore(IntPtr hCertStore, uint dwFlags);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CertFreeCertificateContext(IntPtr pCertContext);

    // ---- Catalog-signed files via CryptCATAdmin (wintrust) ----
    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CryptCATAdminAcquireContext(
        out IntPtr phCatAdmin, [MarshalAs(UnmanagedType.LPStruct)] Guid pgSubsystem, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CryptCATAdminCalcHashFromFileHandle(
        IntPtr hCatAdmin, IntPtr hFile, byte[] pHash, ref uint pcbHash);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CryptCATAdminEnumCatalogFromHash(
        IntPtr hCatAdmin, byte[] pHash, uint cbHash, uint dwFlags, out IntPtr phCatInfo);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct CatalogInfo
    {
        public uint CbStruct;
        public string? PwszCatalogFilePath;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CryptCATCatalogInfoFromContext(
        IntPtr hCatInfo, ref CatalogInfo pCatalogInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);
}
