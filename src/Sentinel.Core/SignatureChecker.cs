using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace Sentinel;

/// <summary>
/// Authenticode verification, implemented in layers (each layer's result is recorded
/// in <see cref="SignatureInfo.VerificationDetail"/>):
///
///  1. Embedded PKCS#7 (CryptQueryObject/CryptMsg): the SpcIndirectDataContent in the
///     message names a digest algorithm and digest. Sentinel recomputes the PE
///     Authenticode hash (public spec: headers through SizeOfHeaders with CheckSum and
///     the security directory entry skipped, then sections sorted by raw offset, then
///     any excess overlay trimmed to an 8-byte boundary) and requires an exact match.
///     This detects tampered files. WinVerifyTrust is deliberately not used: on the
///     Windows 26200 test host it returns TRUST_E_BAD_DIGEST for every input.
///  2. Catalog-signed files (no embedded PKCS#7): CryptCATAdminCalcHashFromFileHandle +
///     CryptCATAdminEnumCatalogFromHash, with the signer read from the .cat file itself.
///     If the catalog context cannot be acquired (commonly needs elevation), the verdict
///     is "Unknown", never "Unsigned" — absence of evidence is not evidence of absence.
///  3. Signer heuristics for test-signing suspicion: self-signed signer, an untrusted
///     test root in the chain, or a TEST token in signer/issuer names.
///
/// The per-driver verdict is still a heuristic; the OS-wide testsigning mode comes from
/// bcdedit (see IntegrityChecker). Both are reported; neither is silently conflated.
/// </summary>
public static partial class SignatureChecker
{
    private static readonly (string Algo, byte[] OidTlv)[] DigestOids =
    {
        ("SHA256", new byte[] { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 }),
        ("SHA384", new byte[] { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 }),
        ("SHA512", new byte[] { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 }),
        ("SHA1", new byte[] { 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A }),
        ("MD5", new byte[] { 0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05 }),
    };

    [GeneratedRegex(@"(?i)(^|[\s_\-])TEST($|[\s_\-])")]
    private static partial Regex TestTokenRegex();

    private static IntPtr _catalogAdmin = IntPtr.Zero;
    private static bool _catalogAdminTried;
    private static string? _catalogAdminError;

    public static SignatureInfo Check(string path)
    {
        var info = new SignatureInfo();
        if (!File.Exists(path))
        {
            info.Status = "FileNotFound";
            info.Note = "File not found on disk at scan time.";
            return info;
        }

        byte[]? pkcs7Content = TryGetEmbeddedContent(path, out string? embeddedError);
        if (pkcs7Content is not null)
        {
            PopulateSigner(path, info);
            bool digestOk = VerifyEmbeddedDigest(path, pkcs7Content, out string digestDetail);
            info.VerificationDetail = $"embedded PKCS7: {digestDetail}";
            if (!digestOk)
            {
                info.Status = "InvalidSignature";
                info.Note = "Embedded Authenticode digest does not match the file (tampered or corrupt).";
                return info;
            }
            info.Status = LooksTestSigned(info) ? "TestSignedSuspected" : "Signed";
            return info;
        }

        // No embedded signature: try the catalog database before calling it unsigned.
        var catalog = TryCatalogVerify(path);
        if (catalog.Outcome == "Verified")
        {
            PopulateSigner(catalog.CatalogPath!, info);
            info.VerificationDetail = $"catalog-signed: {Path.GetFileName(catalog.CatalogPath)} (CryptCATAdmin hash lookup)";
            info.Status = LooksTestSigned(info) ? "TestSignedSuspected" : "Signed";
            return info;
        }
        if (catalog.Outcome == "NotInCatalog")
        {
            info.Status = "Unsigned";
            info.VerificationDetail = "no embedded PKCS7 signature and file hash not present in any catalog";
            info.Note = embeddedError;
            return info;
        }

        info.Status = "Unknown";
        info.VerificationDetail = $"no embedded PKCS7 signature; catalog check unavailable ({catalog.Outcome}: {catalog.Detail})";
        info.Note = embeddedError;
        return info;
    }

    // ---------- embedded PKCS7 ----------

    private static byte[]? TryGetEmbeddedContent(string path, out string? error)
    {
        error = null;
        IntPtr store = IntPtr.Zero, msg = IntPtr.Zero, ctx = IntPtr.Zero;
        try
        {
            // CERT_QUERY_OBJECT_FILE=1, CONTENT_FLAG_PKCS7_SIGNED_EMBED=1<<10, FORMAT_FLAG_BINARY=2
            bool ok = NativeMethods.CryptQueryObject(
                1, path, 0x400, 2, 0, out _, out _, out _, out store, out msg, out ctx);
            if (!ok || msg == IntPtr.Zero)
            {
                error = $"CryptQueryObject found no embedded PKCS7 (Win32 {System.Runtime.InteropServices.Marshal.GetLastWin32Error()})";
                return null;
            }
            uint size = 0;
            if (!NativeMethods.CryptMsgGetParam(msg, 2, 0, null, ref size) || size == 0) // CMSG_CONTENT_PARAM=2
            {
                error = "CryptMsgGetParam(CMSG_CONTENT) returned no content";
                return null;
            }
            var buf = new byte[size];
            if (!NativeMethods.CryptMsgGetParam(msg, 2, 0, buf, ref size)) return null;
            return buf;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return null;
        }
        finally
        {
            if (msg != IntPtr.Zero) NativeMethods.CryptMsgClose(msg);
            if (store != IntPtr.Zero) NativeMethods.CertCloseStore(store, 0);
            if (ctx != IntPtr.Zero) NativeMethods.CertFreeCertificateContext(ctx);
        }
    }

    private static bool VerifyEmbeddedDigest(string path, byte[] content, out string detail)
    {
        foreach (var (algo, oid) in DigestOids)
        {
            if (!Contains(content, oid)) continue;
            byte[]? expected = AuthenticodeHash.Compute(path, algo);
            if (expected is null) { detail = $"digest algorithm {algo} named but file is not a parseable PE"; return false; }
            bool match = Contains(content, expected);
            detail = match ? $"{algo} Authenticode digest matches file" : $"{algo} Authenticode digest MISMATCH";
            return match;
        }
        detail = "PKCS7 content names no recognised digest algorithm (SHA1/SHA256/SHA384/SHA512/MD5)";
        return false;
    }

    internal static bool Contains(byte[] haystack, byte[] needle)
    {
        if (needle.Length == 0 || needle.Length > haystack.Length) return false;
        return haystack.AsSpan().IndexOf(needle) >= 0;
    }

    // ---------- catalog ----------

    private sealed record CatalogResult(string Outcome, string Detail, string? CatalogPath);

    private static CatalogResult TryCatalogVerify(string path)
    {
        try
        {
            if (!_catalogAdminTried)
            {
                _catalogAdminTried = true;
                bool ok = NativeMethods.CryptCATAdminAcquireContext(
                    out _catalogAdmin, NativeMethods.WinTrustActionGenericVerifyV2, 0);
                if (!ok || _catalogAdmin == IntPtr.Zero)
                    _catalogAdminError = $"CryptCATAdminAcquireContext failed Win32 {System.Runtime.InteropServices.Marshal.GetLastWin32Error()} (elevation required on many systems)";
            }
            if (_catalogAdmin == IntPtr.Zero)
                return new CatalogResult("Unavailable", _catalogAdminError ?? "no catalog context", null);

            using var fs = File.OpenRead(path);
            var hash = new byte[64];
            uint hashSize = (uint)hash.Length;
            if (!NativeMethods.CryptCATAdminCalcHashFromFileHandle(_catalogAdmin, fs.SafeFileHandle.DangerousGetHandle(), hash, ref hashSize))
                return new CatalogResult("Unavailable", $"CalcHash failed Win32 {System.Runtime.InteropServices.Marshal.GetLastWin32Error()}", null);
            Array.Resize(ref hash, (int)hashSize);

            if (!NativeMethods.CryptCATAdminEnumCatalogFromHash(_catalogAdmin, hash, hashSize, 0, out IntPtr catInfoCtx))
                return new CatalogResult("NotInCatalog", "hash not in catalog database", null);
            try
            {
                var ci = new NativeMethods.CatalogInfo { CbStruct = (uint)System.Runtime.InteropServices.Marshal.SizeOf<NativeMethods.CatalogInfo>() };
                if (!NativeMethods.CryptCATCatalogInfoFromContext(catInfoCtx, ref ci, 0) || string.IsNullOrEmpty(ci.PwszCatalogFilePath))
                    return new CatalogResult("Unavailable", "catalog found but its path was not readable", null);
                return new CatalogResult("Verified", ci.PwszCatalogFilePath!, ci.PwszCatalogFilePath);
            }
            finally
            {
                NativeMethods.CryptCATAdminReleaseCatalogContext(_catalogAdmin, catInfoCtx, 0);
            }
        }
        catch (Exception ex)
        {
            return new CatalogResult("Unavailable", ex.Message, null);
        }
    }

    // ---------- signer population / heuristics ----------

    private static void PopulateSigner(string signedFile, SignatureInfo info)
    {
        X509Certificate2? cert = null;
        try
        {
#pragma warning disable SYSLIB0057 // signer extraction from a signed file; loader APIs load certs, not Authenticode signers
            var rawCert = X509Certificate.CreateFromSignedFile(signedFile);
            // Runtime type is not always X509Certificate2 on modern .NET; rebuild from raw DER if needed.
            cert = rawCert as X509Certificate2 ?? (rawCert is null ? null : new X509Certificate2(rawCert.GetRawCertData()));
#pragma warning restore SYSLIB0057
        }
        catch { cert = null; }
        if (cert is null) return;
        info.SignerSubject = cert.Subject;
        info.SignerIssuer = cert.Issuer;
        info.SignerThumbprint = cert.Thumbprint;
        info.SignerNotBefore = ToDto(cert.NotBefore);
        info.SignerNotAfter = ToDto(cert.NotAfter);
        info.SignerSelfSigned = string.Equals(cert.Subject, cert.Issuer, StringComparison.OrdinalIgnoreCase);
        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            info.ChainBuildsToTrustedRoot = chain.Build(cert);
        }
        catch { info.ChainBuildsToTrustedRoot = null; }
    }

    private static bool LooksTestSigned(SignatureInfo info)
    {
        if (info.SignerSelfSigned == true) return true;
        if (info.SignerSubject is not null && TestTokenRegex().IsMatch(info.SignerSubject)) return true;
        if (info.SignerIssuer is not null && TestTokenRegex().IsMatch(info.SignerIssuer)) return true;
        return false;
    }

    private static DateTimeOffset ToDto(DateTime dt) =>
        new DateTimeOffset(DateTime.SpecifyKind(dt, DateTimeKind.Local).ToUniversalTime());
}

/// <summary>
/// PE Authenticode hash per the public Microsoft specification
/// ("Windows Authenticode Portable Executable Signature Format"):
/// hash image start to CheckSum (skip it), to the security directory entry
/// (skip it), then through SizeOfHeaders, then each section in ascending
/// PointerToRawData order, then any excess overlay data (file end minus
/// certificate) trimmed down to an 8-byte boundary.
/// Verified against signtool's reported hash on test files.
/// </summary>
internal static class AuthenticodeHash
{
    public static byte[]? Compute(string path, string algorithm)
    {
        byte[] d;
        try { d = File.ReadAllBytes(path); } catch { return null; }
        if (d.Length < 0x40 || d[0] != (byte)'M' || d[1] != (byte)'Z') return null;
        uint peOff = BitConverter.ToUInt32(d, 0x3C);
        if (peOff + 24 > d.Length) return null;
        if (!(d[peOff] == (byte)'P' && d[peOff + 1] == (byte)'E' && d[peOff + 2] == 0 && d[peOff + 3] == 0)) return null;
        uint coff = peOff + 4;
        ushort nSections = BitConverter.ToUInt16(d, (int)coff + 2);
        ushort optSize = BitConverter.ToUInt16(d, (int)coff + 16);
        uint opt = coff + 20;
        if (opt + optSize > d.Length || optSize < 70) return null;
        ushort magic = BitConverter.ToUInt16(d, (int)opt);
        uint checksumOff = opt + 64;
        uint dirOff = opt + (magic == 0x10B ? 96u : 112u);
        uint certEntryOff = dirOff + 4 * 8; // IMAGE_DIRECTORY_ENTRY_SECURITY
        uint dataDirsEnd = dirOff + 16 * 8;
        if (dataDirsEnd > opt + optSize) return null;
        uint certAddr = BitConverter.ToUInt32(d, (int)certEntryOff);
        uint certSize = BitConverter.ToUInt32(d, (int)certEntryOff + 4);
        uint sizeOfHeaders = BitConverter.ToUInt32(d, (int)opt + 60);
        uint sectionTableOff = opt + optSize;
        if (sectionTableOff + nSections * 40 > d.Length) return null;

        using HashAlgorithm h = algorithm switch
        {
            "SHA1" => SHA1.Create(),
            "SHA384" => SHA384.Create(),
            "SHA512" => SHA512.Create(),
            _ => SHA256.Create(),
        };

        void HashSlice(long from, long to)
        {
            if (to <= from) return;
            if (from < 0 || to > d.Length) return;
            h.TransformBlock(d, (int)from, (int)(to - from), null, 0);
        }

        HashSlice(0, checksumOff);
        HashSlice(checksumOff + 4, certEntryOff);
        HashSlice(certEntryOff + 8, sizeOfHeaders);

        var sections = new List<(uint RawPtr, uint RawSize)>();
        for (int i = 0; i < nSections; i++)
        {
            uint o = sectionTableOff + (uint)i * 40;
            uint rawSize = BitConverter.ToUInt32(d, (int)o + 16);
            uint rawPtr = BitConverter.ToUInt32(d, (int)o + 20);
            sections.Add((rawPtr, rawSize));
        }
        sections.Sort((a, b) => a.RawPtr.CompareTo(b.RawPtr));
        ulong sumRaw = 0;
        foreach (var (rawPtr, rawSize) in sections)
        {
            HashSlice(rawPtr, (long)rawPtr + rawSize);
            sumRaw += rawSize;
        }

        long hashed = (long)sizeOfHeaders + (long)sumRaw;
        long fileEndExclCert = certSize == 0 ? d.Length : d.Length - certSize;
        long excess = fileEndExclCert - hashed;
        if (excess > 0)
        {
            long extraStart = hashed; // file offset of overlay when layout is contiguous
            long usable = excess - (excess % 8);
            if (usable > 0) HashSlice(extraStart, extraStart + usable);
        }

        h.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        return h.Hash;
    }
}
