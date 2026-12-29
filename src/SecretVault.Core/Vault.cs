using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecretVault.Core;

public class VaultException(string message, Exception? inner = null) : Exception(message, inner);
public sealed class WrongPasswordException(string message) : VaultException(message);

/// <summary>A file or folder inside the vault. Names, dates and keys live only in the encrypted index.</summary>
public sealed class Node
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public Guid ParentId { get; set; }
    public string Name { get; set; } = "";
    public bool IsFolder { get; init; }
    public long Size { get; set; }
    public DateTime Modified { get; set; }
    public Guid BlobId { get; set; }
    public byte[] Key { get; set; } = [];

    [JsonIgnore] public Node? Parent { get; internal set; }
    [JsonIgnore] internal List<Node> Items { get; } = [];
    [JsonIgnore] public string Path => Parent?.Parent is null ? Name : Parent.Path + "\\" + Name;
}

public sealed record Problem(string Path, string Reason);
public sealed record TransferResult(int Files, List<Problem> Problems);
/// <param name="Bytes">Bytes handled so far in the whole operation.</param>
public sealed record Progress(string Name, long Bytes);

/// <summary>
/// An unlocked vault. On disk a vault is a folder with:
///   vault.key   random master key, encrypted by the password (Argon2id) and optionally a recovery key
///   index.enc   encrypted list of names, folders and per-file keys
///   data\*      encrypted file contents under random names
/// vault.key.bak and index.enc.bak are spare copies.
/// </summary>
public sealed class Vault : IDisposable
{
    const string KeyFile = "vault.key", IndexFile = "index.enc", LockFile = "vault.lock", DataDir = "data";
    public const int MinPasswordLength = 8;
    static readonly byte[] IndexAad = "SecretVault/v1/index"u8.ToArray();

    sealed class Header
    {
        public int Version { get; set; } = 1;
        public KdfParams Kdf { get; set; } = new();
        public byte[] Salt { get; set; } = [];
        public byte[] PasswordKey { get; set; } = [];
        public byte[]? RecoveryKey { get; set; }

        public byte[] Aad(string kind) => Encoding.UTF8.GetBytes(
            $"SecretVault/v{Version}/{kind}/{Kdf.MemoryKb}/{Kdf.Iterations}/{Kdf.Parallelism}/{Convert.ToHexString(Salt)}");
    }

    readonly object _sync = new();
    readonly byte[] _master, _indexKey;
    readonly FileStream _lock;
    Header _header;
    bool _open = true;

    public string Folder { get; }
    public Node Root { get; } = new() { Id = Guid.Empty, IsFolder = true };
    /// <summary>True when the main index was damaged and the spare copy was used.</summary>
    public bool OpenedFromBackup { get; private set; }
    public bool HasRecoveryKey => _header.RecoveryKey is not null;

    Vault(string folder, Header header, byte[] master)
    {
        Folder = folder;
        _header = header;
        _master = master;
        _indexKey = Crypto.Hkdf(master, "SecretVault/v1/index");
        try
        {
            using (DeleteGuard.Lift(folder))
                _lock = new FileStream(P(LockFile), FileMode.OpenOrCreate, FileAccess.Read, FileShare.None);
            if (!DeleteGuard.IsOn(folder)) DeleteGuard.Set(folder, true);
        }
        catch (IOException e) { throw new VaultException("This vault is already open in another window.", e); }
        catch (UnauthorizedAccessException e) { throw new VaultException("Windows does not allow writing to this vault folder.", e); }
    }

    string P(string name) => System.IO.Path.Combine(Folder, name);
    string BlobPath(Guid id) => System.IO.Path.Combine(Folder, DataDir, id.ToString("N"));

    // ---------- create / unlock / lock ----------

    public static bool Exists(string folder) =>
        File.Exists(System.IO.Path.Combine(folder, KeyFile)) || File.Exists(System.IO.Path.Combine(folder, KeyFile + ".bak"));

    public static Vault Create(string folder, string password, string? recoveryKey, KdfParams? kdf = null)
    {
        CheckPassword(password);
        folder = System.IO.Path.GetFullPath(folder);
        if (Directory.Exists(folder) && Directory.EnumerateFileSystemEntries(folder).Any())
            throw new VaultException("This folder is not empty. Choose a new or empty folder.");
        Directory.CreateDirectory(System.IO.Path.Combine(folder, DataDir));

        var master = RandomNumberGenerator.GetBytes(Crypto.KeySize);
        var header = new Header { Kdf = kdf ?? new() };
        Wrap(header, master, password);
        if (recoveryKey is not null) WrapRecovery(header, master, recoveryKey);
        var v = new Vault(folder, header, master);
        // The index goes first: a vault.key on disk always means a complete vault.
        v.SaveIndex();
        v.SaveHeader();
        return v;
    }

    public static Vault Unlock(string folder, string password) =>
        Open(folder, h =>
        {
            var kek = Crypto.DeriveFromPassword(password, h.Salt, h.Kdf);
            try { return Crypto.Unseal(kek, h.PasswordKey, h.Aad("password")); }
            finally { CryptographicOperations.ZeroMemory(kek); }
        }, "Wrong password.");

    public static Vault UnlockWithRecoveryKey(string folder, string recoveryKey) =>
        Open(folder, h => h.RecoveryKey is null
            ? throw new CryptographicException("No recovery key.")
            : Crypto.Unseal(RecoveryKey.ToKey(recoveryKey, h.Salt), h.RecoveryKey, h.Aad("recovery")),
            "Wrong recovery key.");

    static Vault Open(string folder, Func<Header, byte[]> unwrap, string wrong)
    {
        folder = System.IO.Path.GetFullPath(folder);
        var headers = new List<(Header H, string Json)>();
        foreach (var name in new[] { KeyFile, KeyFile + ".bak" })
        {
            try
            {
                var json = File.ReadAllText(System.IO.Path.Combine(folder, name));
                var h = JsonSerializer.Deserialize<Header>(json);
                if (h is { Version: 1, Salt.Length: 32 } && h.Kdf.IsSane && headers.All(x => x.Json != json))
                    headers.Add((h, json));
            }
            catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { }
        }
        if (headers.Count == 0) throw new VaultException("No readable vault.key was found in this folder.");

        foreach (var (h, _) in headers)
        {
            byte[] master;
            try { master = unwrap(h); }
            catch (CryptographicException) { continue; }
            var v = new Vault(folder, h, master);
            try
            {
                v.LoadIndex();
                if (h == headers[0].H) v.SaveHeader(); // repairs a missing or outdated spare copy
                return v;
            }
            catch { v.Dispose(); throw; }
        }
        throw new WrongPasswordException(wrong);
    }

    /// <summary>Turns the delete guard on for a vault nobody has open (for example after a crash).</summary>
    public static bool GuardIfLocked(string folder)
    {
        if (DeleteGuard.IsOn(folder)) return true;
        try
        {
            var f = System.IO.Path.Combine(folder, LockFile);
            if (File.Exists(f)) new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.None).Dispose();
        }
        catch (IOException) { return false; }
        return DeleteGuard.Set(folder, true);
    }

    public void ChangePassword(string newPassword)
    {
        CheckPassword(newPassword);
        lock (_sync)
        {
            CheckOpen();
            // The recovery key is tied to the salt, so the salt stays and only the wrapped key changes.
            var h = Clone(_header);
            Wrap(h, _master, newPassword);
            var old = _header;
            _header = h;
            try { SaveHeader(); } catch { _header = old; throw; }
        }
    }

    public bool CheckCurrentPassword(string password)
    {
        lock (_sync)
        {
            CheckOpen();
            var kek = Crypto.DeriveFromPassword(password, _header.Salt, _header.Kdf);
            try { Crypto.Unseal(kek, _header.PasswordKey, _header.Aad("password")); return true; }
            catch (CryptographicException) { return false; }
        }
    }

    /// <summary>Replaces any earlier recovery key.</summary>
    public void SetRecoveryKey(string recoveryKey)
    {
        lock (_sync)
        {
            CheckOpen();
            var h = Clone(_header);
            WrapRecovery(h, _master, recoveryKey);
            var old = _header;
            _header = h;
            try { SaveHeader(); } catch { _header = old; throw; }
        }
    }

    /// <summary>Locks the vault: wipes the keys from memory and makes sure the delete guard is on.</summary>
    public void Dispose()
    {
        lock (_sync)
        {
            if (!_open) return;
            _open = false;
            foreach (var n in All(Root)) CryptographicOperations.ZeroMemory(n.Key);
            Root.Items.Clear();
            CryptographicOperations.ZeroMemory(_master);
            CryptographicOperations.ZeroMemory(_indexKey);
            if (!DeleteGuard.IsOn(Folder)) DeleteGuard.Set(Folder, true);
            _lock.Dispose();
        }
    }

    static void CheckPassword(string p)
    {
        if (p.Length < MinPasswordLength) throw new VaultException($"Use at least {MinPasswordLength} characters.");
    }

    static Header Clone(Header h) => new()
        { Version = h.Version, Kdf = h.Kdf, Salt = h.Salt, PasswordKey = h.PasswordKey, RecoveryKey = h.RecoveryKey };

    static void Wrap(Header h, byte[] master, string password)
    {
        if (h.Salt.Length == 0) h.Salt = RandomNumberGenerator.GetBytes(32);
        var kek = Crypto.DeriveFromPassword(password, h.Salt, h.Kdf);
        h.PasswordKey = Crypto.Seal(kek, master, h.Aad("password"));
        CryptographicOperations.ZeroMemory(kek);
    }

    static void WrapRecovery(Header h, byte[] master, string recovery) =>
        h.RecoveryKey = Crypto.Seal(RecoveryKey.ToKey(recovery, h.Salt), master, h.Aad("recovery"));

    void CheckOpen()
    {
        if (!_open) throw new VaultException("The vault is locked.");
    }

    // ---------- index ----------

    void SaveHeader()
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(_header);
        WriteAtomic(P(KeyFile), json);
        WriteAtomic(P(KeyFile + ".bak"), json); // otherwise an old password would keep working on the spare
    }

    void SaveIndex()
    {
        var plain = JsonSerializer.SerializeToUtf8Bytes(All(Root).ToList());
        var data = Crypto.Seal(_indexKey, plain, IndexAad);
        CryptographicOperations.ZeroMemory(plain);
        // Never overwrite a good spare with a damaged main index.
        if (File.Exists(P(IndexFile)) && !OpenedFromBackup) WriteAtomic(P(IndexFile + ".bak"), File.ReadAllBytes(P(IndexFile)));
        WriteAtomic(P(IndexFile), data);
        OpenedFromBackup = false;
    }

    void WriteAtomic(string path, byte[] data)
    {
        var tmp = path + ".tmp";
        using var _ = DeleteGuard.Lift(Folder);
        File.Delete(tmp); // a leftover of a crash would be write-protected
        using (var f = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            f.Write(data);
            f.Flush(true);
        }
        File.Move(tmp, path, true);
    }

    void LoadIndex()
    {
        List<Node>? nodes = null;
        foreach (var name in new[] { IndexFile, IndexFile + ".bak" })
        {
            try
            {
                var plain = Crypto.Unseal(_indexKey, File.ReadAllBytes(P(name)), IndexAad);
                nodes = JsonSerializer.Deserialize<List<Node>>(plain)!;
                CryptographicOperations.ZeroMemory(plain);
                OpenedFromBackup = name != IndexFile;
                break;
            }
            catch (Exception e) when (e is IOException or CryptographicException or JsonException) { }
        }
        if (nodes is null) throw new VaultException("The vault's index is damaged and so is its spare copy. Restore the vault from a backup.");

        var byId = nodes.ToDictionary(n => n.Id);
        byId[Guid.Empty] = Root;
        foreach (var n in nodes) Attach(n, byId.GetValueOrDefault(n.ParentId, Root));

        // Leftovers of an interrupted import. Kept when running from the spare index: they may be newer files.
        if (OpenedFromBackup) return;
        var used = nodes.Where(n => !n.IsFolder).Select(n => n.BlobId.ToString("N")).ToHashSet();
        foreach (var f in Directory.EnumerateFiles(P(DataDir)))
            if (!used.Contains(System.IO.Path.GetFileName(f)))
                DeleteBlob(f);
    }

    void DeleteBlob(string f)
    {
        using var _ = DeleteGuard.Lift(P(DataDir));
        TryDelete(f);
    }

    static void TryDelete(string f)
    {
        try { File.Delete(f); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    static void Attach(Node n, Node parent)
    {
        n.Parent = parent;
        n.ParentId = parent.Id;
        parent.Items.Add(n);
    }

    static void Detach(Node n)
    {
        n.Parent?.Items.Remove(n);
        n.Parent = null;
    }

    static IEnumerable<Node> All(Node folder)
    {
        var stack = new Stack<Node>(folder.Items);
        while (stack.TryPop(out var n))
        {
            yield return n;
            foreach (var c in n.Items) stack.Push(c);
        }
    }

    // ---------- browsing and organising ----------

    public List<Node> List(Node folder)
    {
        lock (_sync)
        {
            CheckOpen();
            return folder.Items.OrderBy(n => !n.IsFolder).ThenBy(n => n.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
        }
    }

    public List<Node> Search(string text)
    {
        lock (_sync)
        {
            CheckOpen();
            return All(Root).Where(n => n.Name.Contains(text, StringComparison.CurrentCultureIgnoreCase))
                .OrderBy(n => !n.IsFolder).ThenBy(n => n.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
        }
    }

    public (int Files, long Bytes) Totals(IEnumerable<Node>? of = null)
    {
        lock (_sync)
        {
            CheckOpen();
            var files = Expand(of ?? Root.Items).Where(n => !n.IsFolder).ToList();
            return (files.Count, files.Sum(f => f.Size));
        }
    }

    static IEnumerable<Node> Expand(IEnumerable<Node> nodes) => nodes.SelectMany(n => All(n).Prepend(n)).Distinct();

    public Node NewFolder(Node parent, string name)
    {
        lock (_sync)
        {
            CheckOpen();
            name = CheckName(name, parent, null);
            var n = new Node { Name = name, IsFolder = true, Modified = DateTime.UtcNow };
            Attach(n, parent);
            SaveOr(() => Detach(n));
            return n;
        }
    }

    public void Rename(Node n, string name)
    {
        lock (_sync)
        {
            CheckOpen();
            var old = n.Name;
            n.Name = CheckName(name, n.Parent!, n);
            SaveOr(() => n.Name = old);
        }
    }

    public void Move(IEnumerable<Node> nodes, Node dest)
    {
        lock (_sync)
        {
            CheckOpen();
            var undo = new List<(Node N, Node Parent, string Name)>();
            foreach (var n in nodes.Where(n => n.Parent != dest).ToList())
            {
                for (var p = dest; p is not null; p = p.Parent)
                    if (p == n)
                    {
                        Undo();
                        throw new VaultException($"\"{n.Name}\" cannot be moved into itself.");
                    }
                undo.Add((n, n.Parent!, n.Name));
                var name = UniqueName(dest, n.Name);
                Detach(n);
                n.Name = name;
                Attach(n, dest);
            }
            SaveOr(Undo);

            void Undo()
            {
                foreach (var (n, parent, name) in Enumerable.Reverse(undo)) { Detach(n); n.Name = name; Attach(n, parent); }
            }
        }
    }

    public void Delete(IEnumerable<Node> nodes)
    {
        lock (_sync)
        {
            CheckOpen();
            var top = nodes.Select(n => (N: n, Parent: n.Parent!)).ToList();
            var blobs = Expand(top.Select(t => t.N)).Where(n => !n.IsFolder).Select(n => n.BlobId).ToList();
            foreach (var (n, _) in top) Detach(n);
            SaveOr(() => { foreach (var (n, parent) in top) Attach(n, parent); });
            foreach (var b in blobs) DeleteBlob(BlobPath(b));
        }
    }

    void SaveOr(Action undo)
    {
        try { SaveIndex(); } catch { undo(); throw; }
    }

    static readonly char[] BadChars = System.IO.Path.GetInvalidFileNameChars();
    static readonly HashSet<string> Reserved = new(
        new[] { "CON", "PRN", "AUX", "NUL" }.Concat(Enumerable.Range(1, 9).SelectMany(i => new[] { "COM" + i, "LPT" + i })),
        StringComparer.OrdinalIgnoreCase);

    static string CheckName(string name, Node parent, Node? self)
    {
        name = name.Trim();
        if (name.Length is 0 or > 240 || name.IndexOfAny(BadChars) >= 0 || name.EndsWith('.')
            || Reserved.Contains(name.Split('.')[0]))
            throw new VaultException("Windows does not allow that name.");
        if (parent.Items.Any(c => c != self && c.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
            throw new VaultException($"\"{name}\" already exists here.");
        return name;
    }

    static string UniqueName(Node folder, string name) =>
        Unique(name, s => folder.Items.Any(c => c.Name.Equals(s, StringComparison.OrdinalIgnoreCase)));

    static string Unique(string name, Func<string, bool> taken)
    {
        var result = name;
        string stem = System.IO.Path.GetFileNameWithoutExtension(name), ext = System.IO.Path.GetExtension(name);
        for (int i = 2; taken(result); i++) result = $"{stem} ({i}){ext}";
        return result;
    }

    // ---------- moving content in and out ----------

    (Guid Blob, byte[] Key, long Size, byte[] Sha) WriteBlob(Stream input, Action<long>? progress, CancellationToken ct)
    {
        var id = Guid.NewGuid();
        var key = RandomNumberGenerator.GetBytes(Crypto.KeySize);
        try
        {
            FileStream output;
            using (DeleteGuard.Lift(P(DataDir)))
                output = new FileStream(BlobPath(id), FileMode.CreateNew, FileAccess.Write, FileShare.None);
            long size;
            byte[] sha;
            using (output)
            {
                (size, sha) = BlobCrypto.Encrypt(input, output, key, id, progress, ct);
                output.Flush(true);
            }
            return (id, key, size, sha);
        }
        catch
        {
            DeleteBlob(BlobPath(id));
            throw;
        }
    }

    static FileStream OpenSource(string path, FileShare share) =>
        new(path, FileMode.Open, FileAccess.Read, share, 1 << 16, FileOptions.SequentialScan);

    byte[] ReadBlob(Node n, Stream output, Action<long>? progress = null, CancellationToken ct = default)
    {
        using var input = new FileStream(BlobPath(n.BlobId), FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, FileOptions.SequentialScan);
        return BlobCrypto.Decrypt(input, output, n.Key, n.BlobId, n.Size, progress, ct);
    }

    static bool IsFileError(Exception e) => e is IOException or UnauthorizedAccessException or CryptographicException;
    static string Reason(Exception e) => e is CryptographicException ? "Damaged or changed by someone" : e.Message;

    /// <summary>
    /// Encrypts files and folders into the vault. Originals are removed only when asked, and only after
    /// the encrypted copy was read back from disk and matched. Cancelling leaves everything as it was.
    /// </summary>
    public TransferResult Import(IEnumerable<string> paths, Node dest, bool removeOriginals,
        IProgress<Progress>? progress = null, CancellationToken ct = default)
    {
        lock (_sync)
        {
            CheckOpen();
            var problems = new List<Problem>();
            var added = new List<Node>();
            var files = new List<(string Path, Node Node, byte[] Sha, DateTime Stamp)>();
            var dirs = new List<string>();
            long done = 0;
            var vaultDir = Folder.TrimEnd('\\') + "\\";
            try
            {
                foreach (var raw in paths)
                {
                    var path = System.IO.Path.GetFullPath(raw).TrimEnd('\\');
                    if (System.IO.Path.GetFileName(path).Length == 0) { problems.Add(new(raw, "A whole drive cannot be added")); continue; }
                    var slash = path + "\\";
                    if (slash.StartsWith(vaultDir, StringComparison.OrdinalIgnoreCase) || vaultDir.StartsWith(slash, StringComparison.OrdinalIgnoreCase))
                    { problems.Add(new(raw, "This is the vault itself, or contains it")); continue; }
                    Add(path, dest, true);
                }
                ct.ThrowIfCancellationRequested();
                SaveIndex();
            }
            catch
            {
                foreach (var n in added) Detach(n);
                foreach (var f in files) DeleteBlob(BlobPath(f.Node.BlobId));
                throw;
            }

            if (removeOriginals) RemoveOriginals();
            return new(files.Count, problems);

            void Add(string path, Node parent, bool top)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    FileSystemInfo info = Directory.Exists(path) ? new DirectoryInfo(path) : new FileInfo(path);
                    if (info.LinkTarget is not null) { problems.Add(new(path, "Shortcut link to another place, skipped")); return; }
                    var name = UniqueName(parent, info.Name);
                    if (info is DirectoryInfo dir)
                    {
                        var children = dir.GetFileSystemInfos(); // read first, so an unreadable folder adds nothing
                        var node = new Node { Name = name, IsFolder = true, Modified = dir.LastWriteTimeUtc };
                        Attach(node, parent);
                        if (top) added.Add(node);
                        dirs.Add(path);
                        foreach (var c in children) Add(c.FullName, node, false);
                    }
                    else
                    {
                        var stamp = info.LastWriteTimeUtc;
                        progress?.Report(new(info.Name, done));
                        long before = done;
                        try
                        {
                            using var input = OpenSource(path, FileShare.Read);
                            var (blob, key, size, sha) = WriteBlob(input, n => { done += n; progress?.Report(new(info.Name, done)); }, ct);
                            var node = new Node { Name = name, BlobId = blob, Key = key, Size = size, Modified = stamp };
                            Attach(node, parent);
                            if (top) added.Add(node);
                            files.Add((path, node, sha, stamp));
                        }
                        catch { done = before; throw; }
                    }
                }
                catch (Exception e) when (IsFileError(e)) { problems.Add(new(path, Reason(e))); }
            }

            void RemoveOriginals()
            {
                foreach (var (path, node, sha, stamp) in files)
                {
                    progress?.Report(new("Checking " + node.Name, done));
                    try
                    {
                        if (!ReadBlob(node, Stream.Null).AsSpan().SequenceEqual(sha))
                            throw new CryptographicException("Check failed.");
                        var info = new FileInfo(path);
                        if (info.LastWriteTimeUtc != stamp || info.Length != node.Size)
                        { problems.Add(new(path, "Changed while being added, so the original was kept")); continue; }
                        Wiper.Wipe(path);
                    }
                    catch (Exception e) when (IsFileError(e)) { problems.Add(new(path, "Original not removed: " + Reason(e))); }
                }
                foreach (var d in Enumerable.Reverse(dirs))
                    try { if (!Directory.EnumerateFileSystemEntries(d).Any()) Directory.Delete(d); }
                    catch (Exception e) when (IsFileError(e)) { problems.Add(new(d, "Empty folder not removed: " + e.Message)); }
            }
        }
    }

    /// <summary>Decrypts items into a normal folder. Existing files are never overwritten.</summary>
    public TransferResult Extract(IEnumerable<Node> nodes, string targetFolder,
        IProgress<Progress>? progress = null, CancellationToken ct = default)
    {
        lock (_sync)
        {
            CheckOpen();
            var problems = new List<Problem>();
            int count = 0;
            long done = 0;
            foreach (var n in nodes) Out(n, targetFolder);
            return new(count, problems);

            void Out(Node n, string folder)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    var target = System.IO.Path.Combine(folder, Unique(n.Name, s => System.IO.Path.Exists(System.IO.Path.Combine(folder, s))));
                    if (n.IsFolder)
                    {
                        Directory.CreateDirectory(target);
                        foreach (var c in n.Items) Out(c, target);
                    }
                    else
                    {
                        ExtractFile(n, target, b => { done += b; progress?.Report(new(n.Name, done)); }, ct);
                        count++;
                    }
                }
                catch (Exception e) when (IsFileError(e)) { problems.Add(new(n.Path, Reason(e))); }
            }
        }
    }

    /// <summary>Decrypts one file. The final name appears only once every byte has been verified.</summary>
    public void ExtractFile(Node n, string target, Action<long>? progress = null, CancellationToken ct = default)
    {
        lock (_sync)
        {
            CheckOpen();
            var part = target + ".part";
            try
            {
                using (var f = new FileStream(part, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    ReadBlob(n, f, progress, ct);
                File.SetLastWriteTimeUtc(part, n.Modified);
                File.Move(part, target);
            }
            catch
            {
                TryDelete(part);
                throw;
            }
        }
    }

    /// <summary>Replaces a file's content with the content of <paramref name="source"/>.</summary>
    public void Update(Node n, string source)
    {
        lock (_sync)
        {
            CheckOpen();
            var stamp = File.GetLastWriteTimeUtc(source);
            using var input = OpenSource(source, FileShare.ReadWrite | FileShare.Delete);
            Update(n, input, stamp);
        }
    }

    public void Update(Node n, Stream content, DateTime modifiedUtc)
    {
        lock (_sync)
        {
            CheckOpen();
            var (blob, key, size, _) = WriteBlob(content, null, default);
            var old = (n.BlobId, n.Key, n.Size, n.Modified);
            (n.BlobId, n.Key, n.Size, n.Modified) = (blob, key, size, modifiedUtc);
            SaveOr(() => { (n.BlobId, n.Key, n.Size, n.Modified) = old; DeleteBlob(BlobPath(blob)); });
            DeleteBlob(BlobPath(old.BlobId));
        }
    }

    /// <summary>Decrypts a small file into memory only; nothing readable touches the disk.</summary>
    public byte[] ReadAll(Node n)
    {
        lock (_sync)
        {
            CheckOpen();
            using var m = new MemoryStream(new byte[n.Size]);
            ReadBlob(n, m);
            return m.ToArray();
        }
    }

    public Node? Find(Guid id)
    {
        lock (_sync) { CheckOpen(); return All(Root).FirstOrDefault(n => n.Id == id); }
    }

    /// <summary>Reads every file in full and lists the damaged or missing ones.</summary>
    public TransferResult Verify(IProgress<Progress>? progress = null, CancellationToken ct = default)
    {
        lock (_sync)
        {
            CheckOpen();
            var problems = new List<Problem>();
            int good = 0;
            long done = 0;
            foreach (var n in All(Root).Where(n => !n.IsFolder))
            {
                try { ReadBlob(n, Stream.Null, b => { done += b; progress?.Report(new(n.Name, done)); }, ct); good++; }
                catch (Exception e) when (IsFileError(e)) { problems.Add(new(n.Path, Reason(e))); }
            }
            return new(good, problems);
        }
    }
}
