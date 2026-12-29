using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using SecretVault.Core;

// Plain console tests: exit code 0 means everything passed.
int failed = 0, passed = 0;
var work = Path.Combine(args.Length > 0 ? args[0] : Path.GetTempPath(), "sv-tests-" + Guid.NewGuid().ToString("N")[..8]);
Directory.CreateDirectory(work);
var fast = new KdfParams(8 * 1024, 1, 1);
const string Pw = "Amar-Password-গোপন-1", Secret = "TOP-SECRET-MARKER-12345";

void Check(bool ok, string what) { if (ok) passed++; else { failed++; Console.WriteLine("    FAIL: " + what); } }
bool Throws<T>(Action a) where T : Exception { try { a(); return false; } catch (T) { return true; } }
void Test(string name, Action<string> body)
{
    var dir = Path.Combine(work, Guid.NewGuid().ToString("N")[..6]);
    Directory.CreateDirectory(dir);
    Console.WriteLine(name);
    try { body(dir); } catch (Exception e) { failed++; Console.WriteLine("    ERROR: " + e); }
}
string Write(string dir, string name, byte[] data)
{
    var p = Path.Combine(dir, name);
    Directory.CreateDirectory(Path.GetDirectoryName(p)!);
    File.WriteAllBytes(p, data);
    return p;
}
string[] VaultFiles(string v) => Directory.GetFiles(v, "*", SearchOption.AllDirectories);

Test("Round trip for all sizes, including chunk edges", d =>
{
    var v = Path.Combine(d, "v");
    int[] sizes = [0, 1, 1000, BlobCrypto.ChunkSize - 1, BlobCrypto.ChunkSize, BlobCrypto.ChunkSize + 1, 3 * BlobCrypto.ChunkSize];
    foreach (var s in sizes) Write(d, $"src/sub/{s}.bin", RandomNumberGenerator.GetBytes(s));
    using (var x = Vault.Create(v, Pw, null, fast))
    {
        var r = x.Import([Path.Combine(d, "src")], x.Root, false);
        Check(r.Files == sizes.Length && r.Problems.Count == 0, "import");
    }
    using var y = Vault.Unlock(v, Pw);
    var o = y.Extract(y.List(y.Root), Directory.CreateDirectory(Path.Combine(d, "out")).FullName);
    Check(o.Files == sizes.Length && o.Problems.Count == 0, "extract");
    foreach (var s in sizes)
        Check(File.ReadAllBytes(Path.Combine(d, $"src/sub/{s}.bin")).SequenceEqual(File.ReadAllBytes(Path.Combine(d, $"out/src/sub/{s}.bin"))), "same " + s);
    Check(y.Verify().Files == sizes.Length, "verify");
});

Test("Nothing readable on disk; wrong password refused", d =>
{
    var v = Path.Combine(d, "v");
    var f = Write(d, "secret-name.txt", Encoding.UTF8.GetBytes(Secret));
    using (var x = Vault.Create(v, Pw, null, fast)) x.Import([f], x.Root, false);
    foreach (var p in VaultFiles(v))
    {
        var text = Encoding.Latin1.GetString(File.ReadAllBytes(p));
        Check(!text.Contains(Secret) && !text.Contains("secret-name") && !p.Contains("secret-name"), "leak in " + p);
    }
    Check(Throws<WrongPasswordException>(() => Vault.Unlock(v, Pw + "x")), "wrong password");
    Check(Throws<WrongPasswordException>(() => Vault.Unlock(v, "")), "empty password");
    Check(Throws<WrongPasswordException>(() => Vault.UnlockWithRecoveryKey(v, RecoveryKey.Generate())), "no recovery key set");
    Check(Throws<VaultException>(() => Vault.Create(Path.Combine(d, "w"), "short", null, fast)), "short password");
});

Test("Delete, change, add and rename are blocked by Windows, locked AND unlocked", d =>
{
    var v = Path.Combine(d, "v");
    void Attack(string state)
    {
        Check(DeleteGuard.IsOn(v), state + ": guard on");
        var before = VaultFiles(v);
        foreach (var p in before)
        {
            var n = $"{state}: {Path.GetFileName(p)} ";
            Check(Blocked(() => File.Delete(p)), n + "delete");
            Check(Blocked(() => new FileStream(p, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete).Dispose()), n + "write");
            Check(Blocked(() => File.Move(p, p + "2")), n + "rename");
        }
        Check(Blocked(() => File.WriteAllText(Path.Combine(v, "new.txt"), "x")), state + ": add");
        Check(Blocked(() => File.WriteAllText(Path.Combine(v, "data", "new"), "x")), state + ": add in data");
        Check(Blocked(() => Directory.Move(Path.Combine(v, "data"), Path.Combine(d, "stolen"))), state + ": move data");
        Process.Start(new ProcessStartInfo("cmd.exe", $"/c rd /s /q \"{v}\"") { CreateNoWindow = true })!.WaitForExit();
        Check(VaultFiles(v).SequenceEqual(before), state + ": rd /s /q");
    }
    static bool Blocked(Action a) { try { a(); return false; } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return true; } }

    using (var x = Vault.Create(v, Pw, null, fast))
    {
        Attack("new");
        x.Import([Write(d, "a.txt", [1, 2, 3]), Write(d, "b.txt", [4])], x.Root, false);
        Attack("unlocked after import");
        x.Update(x.List(x.Root)[0], new MemoryStream([9, 9]), DateTime.UtcNow);
        x.Delete([x.List(x.Root)[1]]);
        x.ChangePassword(Pw + "2");
        Attack("unlocked after edits");
        Check(x.ReadAll(x.List(x.Root)[0]).SequenceEqual(new byte[] { 9, 9 }), "read into memory");
    }
    Attack("locked");
    using (var y = Vault.Unlock(v, Pw + "2"))
    {
        Attack("unlocked again");
        y.Delete(y.List(y.Root));
        Check(Directory.GetFiles(Path.Combine(v, "data")).Length == 0, "owner can delete inside the app");
    }
    Check(DeleteGuard.Set(v, false), "guard removable by the owner");
    Directory.Delete(v, true);
    Check(!Directory.Exists(v), "unguarded vault is an ordinary folder again");
});

Test("Speed with many files", d =>
{
    using var x = Vault.Create(Path.Combine(d, "v"), Pw, null, fast);
    for (int i = 0; i < 1500; i++) Write(d, $"src/{i}.txt", [1]);
    var sw = Stopwatch.StartNew();
    Check(x.Import([Path.Combine(d, "src")], x.Root, false).Files == 1500, "import");
    Console.WriteLine($"    1500 small files: {sw.ElapsedMilliseconds} ms");
    sw.Restart();
    x.NewFolder(x.Root, "n");
    Console.WriteLine($"    one change afterwards: {sw.ElapsedMilliseconds} ms");
    Check(sw.ElapsedMilliseconds < 1000, "slow");
});

Test("Tampering is detected and never produces a file", d =>
{
    var v = Path.Combine(d, "v");
    using var x = Vault.Create(v, Pw, null, fast);
    x.Import([Write(d, "a.bin", new byte[2 * BlobCrypto.ChunkSize + 5])], x.Root, false);
    var node = x.List(x.Root)[0];
    var blob = Directory.GetFiles(Path.Combine(v, "data"))[0];
    var good = File.ReadAllBytes(blob);
    DeleteGuard.Set(v, false); // an attacker with full control of the PC
    var o = Directory.CreateDirectory(Path.Combine(d, "out")).FullName;
    int c = BlobCrypto.ChunkSize + 16;
    var flipped = (byte[])good.Clone(); flipped[c + 9] ^= 1;
    var swapped = (byte[])good.Clone(); good.AsSpan(0, c).CopyTo(swapped.AsSpan(c)); good.AsSpan(c, c).CopyTo(swapped);
    foreach (var (bad, what) in new[] { (flipped, "bit flip"), (swapped, "swapped chunks"), (good[..(2 * c)], "cut"), ([.. good, 0], "longer") })
    {
        File.WriteAllBytes(blob, bad);
        var r = x.Extract([node], o);
        Check(r.Files == 0 && r.Problems.Count == 1 && Directory.GetFiles(o).Length == 0, what);
        Check(x.Verify().Problems.Count == 1, what + " in verify");
    }
    File.WriteAllBytes(blob, good);
    Check(x.Extract([node], o).Files == 1, "original is fine again");
});

Test("Password change and recovery key", d =>
{
    var v = Path.Combine(d, "v");
    var key = RecoveryKey.Generate();
    using (var x = Vault.Create(v, Pw, key, fast)) x.NewFolder(x.Root, "keep");
    using (var x = Vault.UnlockWithRecoveryKey(v, " " + key.ToLowerInvariant().Replace("-", " "))) x.ChangePassword("Notun-Password-2");
    Check(Throws<WrongPasswordException>(() => Vault.Unlock(v, Pw)), "old password dead, also on the spare copy");
    Check(Throws<WrongPasswordException>(() => Vault.UnlockWithRecoveryKey(v, RecoveryKey.Generate())), "wrong recovery key");
    var key2 = RecoveryKey.Generate();
    using (var x = Vault.Unlock(v, "Notun-Password-2"))
    {
        Check(x.List(x.Root).Single().Name == "keep", "content kept");
        Check(x.CheckCurrentPassword("Notun-Password-2") && !x.CheckCurrentPassword(Pw), "check current");
        x.SetRecoveryKey(key2);
    }
    Check(Throws<WrongPasswordException>(() => Vault.UnlockWithRecoveryKey(v, key)), "old recovery key dead");
    using (Vault.UnlockWithRecoveryKey(v, key2)) { }
});

Test("Damaged key or index falls back to the spare copy", d =>
{
    var v = Path.Combine(d, "v");
    using (var x = Vault.Create(v, Pw, null, fast)) { x.NewFolder(x.Root, "one"); x.NewFolder(x.Root, "two"); x.Import([Write(d, "n.txt", [7])], x.Root, false); }
    DeleteGuard.Set(v, false);
    File.WriteAllText(Path.Combine(v, "index.enc"), "garbage");
    File.WriteAllText(Path.Combine(v, "vault.key"), "garbage");
    using (var x = Vault.Unlock(v, Pw))
    {
        Check(x.OpenedFromBackup, "flag");
        Check(x.List(x.Root).Count >= 2, "folders back");
        Check(Directory.GetFiles(Path.Combine(v, "data")).Length == 1, "newer file not thrown away");
        x.NewFolder(x.Root, "three");
    }
    using (var x = Vault.Unlock(v, Pw)) Check(!x.OpenedFromBackup && x.List(x.Root).Any(n => n.Name == "three"), "healed");
    DeleteGuard.Set(v, false);
    File.WriteAllText(Path.Combine(v, "index.enc"), "x"); File.WriteAllText(Path.Combine(v, "index.enc.bak"), "x");
    Check(Throws<VaultException>(() => Vault.Unlock(v, Pw)), "both damaged gives a clear error");
});

Test("Originals removed only when safely stored; busy files and links kept", d =>
{
    var v = Path.Combine(d, "v");
    var src = Path.Combine(d, "src");
    Write(src, "ok.txt", [1]); Write(src, "in/ro.txt", [2]);
    File.SetAttributes(Path.Combine(src, "in/ro.txt"), FileAttributes.ReadOnly);
    var busy = Write(src, "busy.txt", [3]);
    var linked = Write(d, "outside/precious.txt", [4]);
    Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{Path.Combine(src, "junction")}\" \"{Path.GetDirectoryName(linked)}\" & mklink /H \"{Path.Combine(src, "hard.txt")}\" \"{linked}\"") { CreateNoWindow = true })!.WaitForExit();
    using var x = Vault.Create(v, Pw, null, fast);
    using (new FileStream(busy, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
    {
        var r = x.Import([src], x.Root, true);
        Check(r.Files == 3 && r.Problems.Count == 2, $"files {r.Files}, problems {r.Problems.Count}");
    }
    Check(File.Exists(busy) && !File.Exists(Path.Combine(src, "ok.txt")) && !Directory.Exists(Path.Combine(src, "in")), "originals");
    Check(File.ReadAllBytes(linked).SequenceEqual(new byte[] { 4 }), "file behind links untouched");
    Check(x.Import([v], x.Root, true).Problems.Count == 1 && x.Import([d], x.Root, true).Files == 0, "vault cannot swallow itself");
});

Test("Cancel leaves everything as it was", d =>
{
    var v = Path.Combine(d, "v");
    for (int i = 0; i < 5; i++) Write(d, $"src/{i}.bin", new byte[100]);
    using var x = Vault.Create(v, Pw, null, fast);
    var cts = new CancellationTokenSource();
    int seen = 0;
    var p = new Sync(_ => { if (++seen == 5) cts.Cancel(); });
    Check(Throws<OperationCanceledException>(() => x.Import([Path.Combine(d, "src")], x.Root, true, p, cts.Token)), "cancelled");
    Check(x.List(x.Root).Count == 0 && Directory.GetFiles(Path.Combine(v, "data")).Length == 0, "vault empty");
    Check(Directory.GetFiles(Path.Combine(d, "src")).Length == 5, "originals there");
});

Test("Organising: rename, move, search, bad names, duplicates", d =>
{
    using var x = Vault.Create(Path.Combine(d, "v"), Pw, null, fast);
    var a = x.NewFolder(x.Root, "A"); var b = x.NewFolder(a, "B");
    var f = Write(d, "x.txt", [1]);
    x.Import([f], a, false); x.Import([f], a, false);
    Check(x.List(a).Any(n => n.Name == "x (2).txt"), "duplicate name");
    Check(Throws<VaultException>(() => x.Move([a], b)), "into itself");
    Check(a.Parent == x.Root, "unchanged after refused move");
    foreach (var n in new[] { "..", "a/b", "a\\b", "CON", "nul.txt", "", "a:b" }) Check(Throws<VaultException>(() => x.NewFolder(x.Root, n)), "name " + n);
    x.Move([x.List(a).First(n => n.Name == "x.txt")], b);
    x.Rename(b, "Boi");
    Check(x.Search("x.TXT").Single().Path == @"A\Boi\x.txt", "search and path");
    var deep = x.Root; for (int i = 0; i < 200; i++) deep = x.NewFolder(deep, "d");
    x.Dispose();
    Check(Throws<VaultException>(() => x.List(x.Root)), "locked object refuses use");
    using var y = Vault.Unlock(Path.Combine(d, "v"), Pw);
    Check(y.Search("d").Count == 200, "very deep folders survive");
});

Test("Second opener refused; leftovers of a crash cleaned", d =>
{
    var v = Path.Combine(d, "v");
    using (var x = Vault.Create(v, Pw, null, fast))
    {
        Check(Throws<VaultException>(() => Vault.Unlock(v, Pw)), "second opener");
        Check(Vault.GuardIfLocked(v), "guard on");
        x.NewFolder(x.Root, "still works");
        DeleteGuard.Set(v, false);
        Write(Path.Combine(v, "data"), Guid.NewGuid().ToString("N"), [1]);
    }
    using (Vault.Unlock(v, Pw)) Check(Directory.GetFiles(Path.Combine(v, "data")).Length == 0, "orphan removed");
    DeleteGuard.Set(v, false);
    Check(Vault.GuardIfLocked(v) && DeleteGuard.IsOn(v), "guard restored");
});

Test("Opened files: edits saved back, copies wiped, unsaved edits survive a lock", d =>
{
    var v = Path.Combine(d, "v"); var t = Path.Combine(d, "tmp");
    var open = new OpenFiles(t);
    string path;
    using (var x = Vault.Create(v, Pw, null, fast))
    {
        x.Import([Write(d, "n.txt", Encoding.UTF8.GetBytes("old"))], x.Root, false);
        var n = x.List(x.Root)[0];
        path = open.Open(x, n);
        Check(open.Open(x, n) == path, "same copy reused");
        File.WriteAllText(path, "new text");
        Check(open.Sync(x).Single() == "n.txt" && open.Sync(x).Count == 0, "synced once");
        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            Check(open.NamesInUse().Count == 1 && open.Clean().Count == 1, "in use is kept");
        File.WriteAllText(path, "saved after lock");
    }
    Check(open.Clean().Count == 1 && File.Exists(path), "unsaved edit kept while locked");
    using (var x = Vault.Unlock(v, Pw))
    {
        Check(open.Sync(x).Count == 1, "synced after unlock");
        Check(open.Clean().Count == 0 && !File.Exists(path) && Directory.GetDirectories(t).Length == 0, "wiped");
        var o = Directory.CreateDirectory(Path.Combine(d, "out")).FullName;
        x.Extract(x.List(x.Root), o);
        Check(File.ReadAllText(Path.Combine(o, "n.txt")) == "saved after lock", "content");
        Check(Directory.GetFiles(Path.Combine(v, "data")).Length == 1, "old version removed");
    }
});

Test("Password guessing is expensive", d =>
{
    var sw = Stopwatch.StartNew();
    Crypto.DeriveFromPassword(Pw, new byte[32], new KdfParams());
    Console.WriteLine($"    one password guess: {sw.ElapsedMilliseconds} ms, 256 MB RAM");
    Check(sw.ElapsedMilliseconds > 150, "too cheap");
    Check(!new KdfParams(int.MaxValue, 1, 1).IsSane, "absurd cost refused");
});

foreach (var g in Directory.GetDirectories(work, "*", SearchOption.TopDirectoryOnly))
    foreach (var v in Directory.GetDirectories(g).Where(v => Directory.Exists(Path.Combine(v, "data")))) DeleteGuard.Set(v, false);
// "rd" removes a junction itself and never the folder it points to.
Process.Start(new ProcessStartInfo("cmd.exe", $"/c rd /s /q \"{work}\"") { CreateNoWindow = true })!.WaitForExit();
if (Directory.Exists(work)) Console.WriteLine("cleanup: could not remove " + work);
Console.WriteLine($"\n{passed} checks passed, {failed} failed");
return failed == 0 ? 0 : 1;

sealed class Sync(Action<Progress> a) : IProgress<Progress> { public void Report(Progress p) => a(p); }
