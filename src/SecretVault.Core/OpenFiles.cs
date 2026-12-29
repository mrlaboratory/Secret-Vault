namespace SecretVault.Core;

/// <summary>
/// Files opened in other programs. Those programs need a normal file, so a decrypted copy lives in a
/// private temp folder while the vault is unlocked; saved changes are encrypted back into the vault.
/// </summary>
public sealed class OpenFiles(string tempRoot)
{
    sealed class Entry
    {
        public required Guid NodeId;
        public required string Path, VaultFolder;
        public DateTime Stamp;
        public long Size;

        public bool Changed()
        {
            var f = new FileInfo(Path);
            return f.Exists && (f.LastWriteTimeUtc != Stamp || f.Length != Size);
        }

        public void Mark()
        {
            var f = new FileInfo(Path);
            (Stamp, Size) = (f.LastWriteTimeUtc, f.Length);
        }

        public bool InUse()
        {
            if (!File.Exists(Path)) return false;
            try { new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.None).Dispose(); return false; }
            catch (IOException) { return true; }
            catch (UnauthorizedAccessException) { return false; }
        }
    }

    readonly List<Entry> _entries = [];

    /// <summary>Removes copies left behind by a crash. Call once at start.</summary>
    public void CleanLeftovers()
    {
        if (!Directory.Exists(tempRoot)) return;
        foreach (var d in Directory.GetDirectories(tempRoot)) TryRemove(d);
    }

    public string Open(Vault vault, Node node)
    {
        lock (_entries)
        {
            var e = _entries.FirstOrDefault(x => x.NodeId == node.Id && x.VaultFolder == vault.Folder && File.Exists(x.Path));
            if (e is not null) return e.Path;
            var dir = Path.Combine(tempRoot, Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            var path = Path.Combine(dir, node.Name);
            try { vault.ExtractFile(node, path); } catch { TryRemove(dir); throw; }
            e = new Entry { NodeId = node.Id, Path = path, VaultFolder = vault.Folder };
            e.Mark();
            _entries.Add(e);
            return path;
        }
    }

    /// <summary>Encrypts saved changes back into the vault. Returns the names that were updated.</summary>
    public List<string> Sync(Vault vault)
    {
        var updated = new List<string>();
        lock (_entries)
            foreach (var e in _entries.Where(e => e.VaultFolder == vault.Folder && e.Changed()).ToList())
            {
                // Deleted from the vault in the meantime: nothing to write back to.
                if (vault.Find(e.NodeId) is not { } node) { e.Mark(); continue; }
                var f = new FileInfo(e.Path);
                var (stamp, size) = (f.LastWriteTimeUtc, f.Length);
                try { vault.Update(node, e.Path); }
                catch (Exception x) when (x is IOException or UnauthorizedAccessException) { continue; } // busy: retried next time
                (e.Stamp, e.Size) = (stamp, size);
                updated.Add(node.Name);
            }
        return updated;
    }

    public List<string> NamesInUse()
    {
        lock (_entries) return _entries.Where(e => e.InUse()).Select(e => Path.GetFileName(e.Path)).ToList();
    }

    /// <summary>
    /// Wipes decrypted copies. Copies still in use, or holding changes not yet in the vault, are kept
    /// and handled by a later call. Returns the names of those.
    /// </summary>
    public List<string> Clean()
    {
        lock (_entries)
        {
            foreach (var e in _entries.ToList())
                if (!e.Changed() && !e.InUse() && TryRemove(Path.GetDirectoryName(e.Path)!)) _entries.Remove(e);
            return _entries.Select(e => Path.GetFileName(e.Path)).ToList();
        }
    }

    static bool TryRemove(string dir)
    {
        try
        {
            if (!Directory.Exists(dir)) return true;
            foreach (var f in Directory.GetFiles(dir)) Wiper.Wipe(f);
            Directory.Delete(dir, true);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }
}
