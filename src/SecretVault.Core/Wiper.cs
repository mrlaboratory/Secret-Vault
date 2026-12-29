using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SecretVault.Core;

/// <summary>
/// Overwrites a file once and deletes it. Good on hard disks; SSDs may keep old copies internally.
/// </summary>
public static class Wiper
{
    public static void Wipe(string path)
    {
        File.SetAttributes(path, FileAttributes.Normal);
        using (var f = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            // A hard link shares its data with another file name; overwriting would destroy that file too.
            if (GetFileInformationByHandle(f.SafeFileHandle, out var info) && info.Links == 1)
            {
                var zero = new byte[1 << 20];
                for (long left = f.Length; left > 0; left -= zero.Length)
                    f.Write(zero, 0, (int)Math.Min(left, zero.Length));
                f.Flush(true);
            }
        }
        File.Delete(path);
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    struct FileInformation
    {
        public uint Attributes;
        public long Created, Accessed, Written; // three FILETIMEs
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInformation info);
}
