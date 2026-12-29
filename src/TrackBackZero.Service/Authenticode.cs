using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TrackBackZero.Core.Rules;

namespace TrackBackZero.Service;

/// <summary>
/// Embedded and catalog signatures through WinVerifyTrust. No network access is made, so
/// certificate revocation is NOT checked.
/// </summary>
internal static class Authenticode
{
    private static readonly Guid Action = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private const uint NoSignature = 0x800B0100, SubjectUnknown = 0x800B0003, ProviderUnknown = 0x800B0001;

    public static (SignerStatus Status, string? Publisher) Check(FileStream file)
    {
        try
        {
            var fileInfo = new FileTrust { Size = (uint)Marshal.SizeOf<FileTrust>(), Path = file.Name };
            var result = Verify(1, fileInfo);
            if (result == 0) return (SignerStatus.Valid, Publisher(file.Name));
            if (result is not (NoSignature or SubjectUnknown or ProviderUnknown))
                return (SignerStatus.Invalid, Publisher(file.Name));
            return Catalog(file);       // most Windows files are signed this way
        }
        catch (Exception ex) when (ex is ExternalException or EntryPointNotFoundException or DllNotFoundException)
        {
            return (SignerStatus.Error, null);
        }
    }

    private static (SignerStatus, string?) Catalog(FileStream file)
    {
        if (!CryptCATAdminAcquireContext2(out var admin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
            return (SignerStatus.Error, null);
        var catalog = IntPtr.Zero;
        try
        {
            var hash = new byte[64];
            var length = (uint)hash.Length;
            file.Position = 0;
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, file.SafeFileHandle.DangerousGetHandle(), ref length, hash, 0))
                return (SignerStatus.Error, null);
            var previous = IntPtr.Zero;
            catalog = CryptCATAdminEnumCatalogFromHash(admin, hash, length, 0, ref previous);
            if (catalog == IntPtr.Zero) return (SignerStatus.Unsigned, null);
            var info = new CatalogFile { Size = (uint)Marshal.SizeOf<CatalogFile>() };
            if (!CryptCATCatalogInfoFromContext(catalog, ref info, 0)) return (SignerStatus.Error, null);
            var member = new CatalogTrust
            {
                Size = (uint)Marshal.SizeOf<CatalogTrust>(), CatalogPath = info.Path,
                MemberTag = Convert.ToHexString(hash, 0, (int)length), MemberPath = file.Name,
                MemberHandle = file.SafeFileHandle.DangerousGetHandle(), CatAdmin = admin,
            };
            return (Verify(2, member) == 0 ? SignerStatus.Valid : SignerStatus.Invalid, Publisher(info.Path));
        }
        finally
        {
            if (catalog != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
            CryptCATAdminReleaseContext(admin, 0);
        }
    }

    private static uint Verify<T>(uint choice, T subject) where T : struct
    {
        var pointer = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
        Marshal.StructureToPtr(subject, pointer, false);
        var data = new TrustData
        {
            Size = (uint)Marshal.SizeOf<TrustData>(), UiChoice = 2, UnionChoice = choice, Subject = pointer,
            StateAction = 1, ProviderFlags = 0x1000,     // use cached data only
        };
        try
        {
            var action = Action;
            var result = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            data.StateAction = 2;                        // release the state
            WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            return result;
        }
        finally
        {
            Marshal.DestroyStructure<T>(pointer);
            Marshal.FreeHGlobal(pointer);
        }
    }

    // Still the only .NET call that reads the signer from a signed file; the loader class cannot.
#pragma warning disable SYSLIB0057
    private static string? Publisher(string signedFile)
    {
        try
        {
            using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(signedFile));
            return certificate.GetNameInfo(X509NameType.SimpleName, false);
        }
        catch (CryptographicException) { return null; }
    }
#pragma warning restore SYSLIB0057

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FileTrust
    {
        public uint Size;
        public string Path;
        public IntPtr Handle, KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogTrust
    {
        public uint Size, CatalogVersion;
        public string CatalogPath, MemberTag, MemberPath;
        public IntPtr MemberHandle, Hash;
        public uint HashLength;
        public IntPtr CatalogContext, CatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public IntPtr PolicyCallbackData, SipClientData;
        public uint UiChoice, RevocationChecks, UnionChoice;
        public IntPtr Subject;
        public uint StateAction;
        public IntPtr StateData, UrlReference;
        public uint ProviderFlags, UiContext;
        public IntPtr SignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogFile
    {
        public uint Size;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Path;
    }

    [DllImport("wintrust.dll")]
    private static extern uint WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string hashAlgorithm,
        IntPtr policy, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, IntPtr file, ref uint length,
        byte[] hash, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte[] hash, uint length, uint flags,
        ref IntPtr previous);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr catalog, ref CatalogFile info, uint flags);

    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr catalog, uint flags);

    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);
}
