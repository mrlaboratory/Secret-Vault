using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace SecretVault.Core;

/// <summary>
/// Windows "deny" rules that stop everyone from deleting, changing or adding files in a vault, locked
/// or unlocked. The app itself lifts the rule on one folder for the moment it creates or removes a file.
/// This stops accidents and ordinary programs. The PC's owner or an administrator (or a program made to
/// do so) can still remove the rule: no software can prevent that, which is why backups matter.
/// </summary>
public static class DeleteGuard
{
    static readonly SecurityIdentifier Everyone = new(WellKnownSidType.WorldSid, null);
    const FileSystemRights Denied = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles
        | FileSystemRights.WriteData | FileSystemRights.AppendData
        | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes;

    // The rule covers the folder itself and the files directly in it. "data" has its own rule, so the
    // two can be lifted separately. When lifted, the rule still applies to files, old and new.
    static FileSystemAccessRule Rule(bool lifted) => new(Everyone, Denied, InheritanceFlags.ObjectInherit,
        PropagationFlags.NoPropagateInherit | (lifted ? PropagationFlags.InheritOnly : 0), AccessControlType.Deny);

    static string[] Folders(string vault) => [vault, Path.Combine(vault, "data")];

    /// <returns>False when the drive does not support it (FAT32/exFAT USB sticks, for example).</returns>
    public static bool Set(string vault, bool on)
    {
        try
        {
            foreach (var f in Folders(vault))
            {
                var dir = new DirectoryInfo(f);
                dir.SetAccessControl(WithRule(dir, on ? false : null));
            }
            return !on || IsOn(vault);
        }
        catch (Exception e) when (IsAclError(e)) { return false; }
    }

    public static bool IsOn(string vault)
    {
        try
        {
            return Folders(vault).All(f => new DirectoryInfo(f).GetAccessControl(AccessControlSections.Access)
                .GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                .Any(r => r.AccessControlType == AccessControlType.Deny && r.IdentityReference == Everyone
                          && r.FileSystemRights.HasFlag(FileSystemRights.Delete)
                          && !r.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)));
        }
        catch (Exception e) when (IsAclError(e)) { return false; }
    }

    /// <summary>Allows creating and removing files in one folder until disposed. Existing files stay unwritable.</summary>
    public static IDisposable Lift(string folder)
    {
        Toggle(folder, true);
        return new Restore(folder);
    }

    sealed class Restore(string folder) : IDisposable { public void Dispose() => Toggle(folder, false); }

    static void Toggle(string folder, bool lifted)
    {
        try
        {
            var sd = WithRule(new DirectoryInfo(folder), lifted).GetSecurityDescriptorBinaryForm();
            // Unlike SetAccessControl this touches only the folder, so it is instant with any number of files.
            SetFileSecurity(folder, 4 /* DACL */, sd);
        }
        catch (Exception e) when (IsAclError(e)) { }
    }

    /// <param name="lifted">Null removes the rule.</param>
    static DirectorySecurity WithRule(DirectoryInfo dir, bool? lifted)
    {
        var acl = dir.GetAccessControl(AccessControlSections.Access);
        acl.RemoveAccessRuleSpecific(Rule(true));
        acl.RemoveAccessRuleSpecific(Rule(false));
        if (lifted is not { } l) return acl;
        acl.AddAccessRule(Rule(l));
        // Many drives give users only "Modify", which lacks the right to remove files from a folder
        // when the files themselves are protected. The app needs it while the rule is lifted.
        acl.AddAccessRule(new(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl, AccessControlType.Allow));
        return acl;
    }

    static bool IsAclError(Exception e) =>
        e is UnauthorizedAccessException or IOException or NotSupportedException or InvalidOperationException or SystemException;

    [DllImport("advapi32.dll", EntryPoint = "SetFileSecurityW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool SetFileSecurity(string file, int info, byte[] descriptor);
}
