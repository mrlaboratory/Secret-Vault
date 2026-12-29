using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Windows;
using System.Windows.Interop;

namespace SecretVault.App;

/// <summary>
/// Makes it harder for other programs of the same user to spy on the running app. Programs running as
/// administrator can still do it.
/// </summary>
static class Shield
{
    /// <summary>Other non-admin programs may not read this process's memory or inject code into it.</summary>
    public static bool ProtectProcess()
    {
        // Everyone: only "query information", "synchronize" and "terminate", so Task Manager works.
        // Owner rights (S-1-3-4) are listed so that the owner cannot simply rewrite these permissions.
        var sd = new RawSecurityDescriptor("D:P(A;;0x101401;;;S-1-3-4)(A;;0x101401;;;WD)(A;;GA;;;SY)");
        var bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        return SetKernelObjectSecurity(GetCurrentProcess(), 4 /* DACL */, bytes);
    }

    /// <summary>The window is left out of screenshots, screen recordings and screen sharing.</summary>
    public static void HideFromCapture(Window w)
    {
#if !DEBUG
        w.SourceInitialized += (_, _) => SetWindowDisplayAffinity(new WindowInteropHelper(w).Handle, 0x11);
#endif
    }

    [DllImport("kernel32.dll")] static extern nint GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool SetKernelObjectSecurity(nint handle, int info, byte[] descriptor);
    [DllImport("user32.dll")] static extern bool SetWindowDisplayAffinity(nint window, uint affinity);
}
