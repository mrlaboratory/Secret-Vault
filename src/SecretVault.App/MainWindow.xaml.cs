using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using SecretVault.Core;
using Progress = SecretVault.Core.Progress;

namespace SecretVault.App;

public sealed class Row(Node node, bool showPath)
{
    public Node Node => node;
    public string Icon => Kind.Glyph;
    public Brush Color => Kind.Color;
    (string Glyph, Brush Color) Kind => node.IsFolder ? Folder
        : Kinds.GetValueOrDefault(Path.GetExtension(node.Name).ToLowerInvariant(), Other);
    public string Name => showPath ? node.Path : node.Name;
    public string Size => node.IsFolder ? "" : MainWindow.FormatSize(node.Size);
    public string Modified => node.Modified.ToLocalTime().ToString("dd MMM yyyy, HH:mm");
    public override string ToString() => Name; // read by screen readers

    static readonly (string, Brush) Folder = ("\uE8B7", Paint("#FBBF24")), Other = ("\uE7C3", Paint("#A3ADB2"));
    static readonly Dictionary<string, (string, Brush)> Kinds = new (string Glyph, string Color, string Exts)[]
    {
        ("\uEB9F", "#4ADE80", ".jpg .jpeg .png .bmp .gif .tif .tiff .webp .heic .svg .ico .psd"),
        ("\uE714", "#C084FC", ".mp4 .mkv .avi .mov .wmv .webm .m4v .3gp"),
        ("\uE8D6", "#F472B6", ".mp3 .wav .m4a .flac .ogg .aac .opus"),
        ("\uEA90", "#F87171", ".pdf"),
        ("\uE8A5", "#60A5FA", ".doc .docx .odt .rtf .ppt .pptx"),
        ("\uE80A", "#34D399", ".xls .xlsx .csv .ods"),
        ("\uE70B", "#E2E8F0", ".txt .md .log"),
        ("\uF012", "#FBBF24", ".zip .rar .7z .tar .gz .iso"),
        ("\uE943", "#22D3EE", ".cs .py .js .ts .html .css .json .xml .sql .php .java .cpp .c .h .sh .ps1 .bat .yml .yaml"),
        ("\uE8D7", "#FDE047", ".key .pem .pfx .p12 .kdbx .env"),
        ("\uECAA", "#94A3B8", ".exe .msi .apk .dll"),
    }.SelectMany(k => k.Exts.Split(' ').Select(x => (x, (k.Glyph, Paint(k.Color))))).ToDictionary(t => t.x, t => t.Item2);

    static Brush Paint(string hex)
    {
        var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        b.Freeze();
        return b;
    }
}

public partial class MainWindow : Window
{
    static readonly int[] AutoLockChoices = [1, 5, 15, 30, 0];

    readonly Settings _settings = Settings.Load();
    readonly OpenFiles _openFiles = new(Path.Combine(Path.GetTempPath(), "SecretVault"));
    readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(2) };
    Vault? _vault;
    Node _folder = null!;
    List<Node> _cut = [];
    CancellationTokenSource? _cancel;
    bool _busy, _lockWhenDone, _closeNow, _warnedOutside;

    public MainWindow()
    {
        InitializeComponent();
        Shield.HideFromCapture(this);
        _openFiles.CleanLeftovers();
        CreateFolder.Text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "My Secret Vault");
        foreach (var m in AutoLockChoices)
        {
            var item = new MenuItem { Header = m == 0 ? "Never (not recommended)" : m == 1 ? "After 1 minute" : $"After {m} minutes", Tag = m, IsChecked = m == _settings.AutoLockMinutes };
            item.Click += (_, _) =>
            {
                _settings.AutoLockMinutes = m;
                _settings.Save();
                foreach (MenuItem i in AutoLockMenu.Items) i.IsChecked = (int)i.Tag == m;
            };
            AutoLockMenu.Items.Add(item);
        }
        _timer.Tick += OnTick;
        _timer.Start();
        SystemEvents.SessionSwitch += OnSessionSwitch;
        SystemEvents.PowerModeChanged += OnPowerMode;
        Closed += (_, _) => { SystemEvents.SessionSwitch -= OnSessionSwitch; SystemEvents.PowerModeChanged -= OnPowerMode; };

        if (_settings.VaultFolder is { } f && Vault.Exists(f)) ShowLocked();
        else ShowOnly(CreateView);
    }

    // ---------- screens ----------

    void ShowOnly(UIElement view)
    {
        foreach (var v in new UIElement[] { CreateView, LockView, MainView })
            v.Visibility = v == view ? Visibility.Visible : Visibility.Collapsed;
    }

    void ShowLocked(string note = "")
    {
        var folder = _settings.VaultFolder!;
        bool guarded = Vault.GuardIfLocked(folder);
        LockPath.Text = folder;
        LockError.Text = "";
        LockNote.Text = note.Length > 0 ? note
            : guarded ? "" : "This drive does not support delete protection. The files are still encrypted, but someone could delete them. Keep a backup.";
        LockPass.Clear();
        ShowOnly(LockView);
        Dispatcher.BeginInvoke(() => LockPass.Focus(), DispatcherPriority.Input);
    }

    void ShowVault(Vault v)
    {
        _vault = v;
        _folder = v.Root;
        _cut = [];
        _warnedOutside = false;
        SearchBox.Text = "";
        ShowOnly(MainView);
        Refresh();
        Status.Text = v.OpenedFromBackup
            ? "The main index was damaged, so the spare copy was used. The latest changes may be missing."
            : Status.Text;
        Items.Focus();
    }

    void Refresh()
    {
        if (_vault is null) return;
        var q = SearchBox.Text.Trim();
        var nodes = q.Length > 0 ? _vault.Search(q) : _vault.List(_folder);
        Items.ItemsSource = nodes.Select(n => new Row(n, q.Length > 0)).ToList();
        PathText.Text = q.Length > 0 ? $"Results for \"{q}\"" : _folder == _vault.Root ? "Vault" : "Vault\\" + _folder.Path;
        UpButton.IsEnabled = q.Length > 0 || _folder != _vault.Root;
        EmptyView.Visibility = nodes.Count > 0 ? Visibility.Collapsed : Visibility.Visible;
        EmptyText.Text = q.Length > 0 ? "Nothing found." : "Drop files or folders here, or use Add files.";
        OnSelection(this, null);
    }

    List<Node> Selected => Items.SelectedItems.Cast<Row>().Select(r => r.Node).ToList();

    void OnSelection(object s, SelectionChangedEventArgs? e)
    {
        if (_vault is null) return;
        var sel = Selected;
        TakeOutButton.IsEnabled = DeleteButton.IsEnabled = sel.Count > 0;
        var (files, bytes) = _vault.Totals(sel.Count > 0 ? sel : null);
        Status.Text = sel.Count > 0 ? $"{sel.Count} selected: {files} file(s), {FormatSize(bytes)}" : $"{files} file(s) in the vault, {FormatSize(bytes)}";
    }

    public static string FormatSize(long b) =>
        b < 1024 ? $"{b} B" : b < 1 << 20 ? $"{b / 1024.0:0.#} KB" : b < 1 << 30 ? $"{b / 1048576.0:0.#} MB" : $"{b / 1073741824.0:0.##} GB";

    // ---------- background work ----------

    /// <summary>Runs work off the UI thread behind an overlay. Returns false after a failure or cancel.</summary>
    async Task<bool> Run(string title, Action<IProgress<Progress>, CancellationToken> work, long total = 0, bool canCancel = false,
        Action<string>? onError = null, bool quiet = false)
    {
        if (_busy) return false;
        _busy = true;
        _cancel = new CancellationTokenSource();
        var focus = Keyboard.FocusedElement;
        if (!quiet)
        {
            BusyTitle.Text = title;
            BusyText.Text = "";
            BusyBar.IsIndeterminate = total <= 0;
            BusyBar.Value = 0;
            BusyBar.Maximum = Math.Max(1, total);
            BusyCancel.IsEnabled = true;
            BusyCancel.Visibility = canCancel ? Visibility.Visible : Visibility.Collapsed;
            BusyView.Visibility = Visibility.Visible;
            CreateView.IsEnabled = LockView.IsEnabled = MainView.IsEnabled = false;
        }
        long lastTick = 0;
        var progress = new Direct(p =>
        {
            // Reported for every chunk; the screen needs only a few updates a second.
            var now = Environment.TickCount64;
            if (now - Interlocked.Read(ref lastTick) < 100) return;
            Interlocked.Exchange(ref lastTick, now);
            Dispatcher.BeginInvoke(() => { BusyText.Text = p.Name; BusyBar.Value = p.Bytes; });
        });
        var token = _cancel.Token;
        try
        {
            await Task.Run(() => work(progress, token));
            return true;
        }
        catch (OperationCanceledException) { return false; }
        catch (Exception e) when (e is VaultException or IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            if (onError is not null) onError(e.Message);
            else if (!quiet) MessageBox.Show(this, e.Message, "Secret Vault", MessageBoxButton.OK, MessageBoxImage.Warning);
            return false;
        }
        finally
        {
            _busy = false;
            _cancel = null;
            if (!quiet)
            {
                BusyView.Visibility = Visibility.Collapsed;
                CreateView.IsEnabled = LockView.IsEnabled = MainView.IsEnabled = true;
                focus?.Focus();
            }
            if (_lockWhenDone) _ = Dispatcher.BeginInvoke(() => LockNow(false));
        }
    }

    sealed class Direct(Action<Progress> a) : IProgress<Progress> { public void Report(Progress p) => a(p); }

    void OnBusyCancel(object s, RoutedEventArgs e)
    {
        BusyCancel.IsEnabled = false;
        BusyText.Text = "Stopping…";
        _cancel?.Cancel();
    }

    // ---------- create / open ----------

    static string? PickFolder(string title)
    {
        var d = new OpenFolderDialog { Title = title };
        return d.ShowDialog() == true ? d.FolderName : null;
    }

    void OnPickCreateFolder(object s, RoutedEventArgs e)
    {
        if (PickFolder("Choose where to keep the vault") is not { } f) return;
        CreateFolder.Text = Directory.EnumerateFileSystemEntries(f).Any() ? Path.Combine(f, "My Secret Vault") : f;
    }

    void OnCreatePassChanged(object s, RoutedEventArgs e)
    {
        var p = CreatePass.Password;
        int kinds = new Func<char, bool>[] { char.IsLower, char.IsUpper, char.IsDigit, c => !char.IsLetterOrDigit(c) }.Count(p.Any);
        double bits = p.Distinct().Count() < 5 ? 0 : p.Length * (kinds switch { 1 => 3.3, 2 => 4.0, 3 => 4.6, _ => 5.0 });
        (Strength.Text, var color) = p.Length == 0 ? ("Tip: four or five unrelated words are strong and easy to remember.", "Muted")
            : p.Length < Vault.MinPasswordLength ? ("Too short", "Danger")
            : bits < 50 ? ("Weak: make it longer", "Danger")
            : bits < 75 ? ("Good, longer is even better", "Accent") : ("Strong", "Accent");
        Strength.Foreground = (Brush)FindResource(color);
    }

    async void OnCreate(object s, RoutedEventArgs e)
    {
        CreateError.Text = Dialogs.PasswordProblem(CreatePass.Password, CreatePass2.Password) ?? "";
        if (CreateError.Text.Length > 0) return;
        string folder = CreateFolder.Text.Trim(), pass = CreatePass.Password;
        if (!Path.IsPathFullyQualified(folder)) { CreateError.Text = "Choose a folder for the vault."; return; }
        var key = CreateRecovery.IsChecked == true ? RecoveryKey.Generate() : null;
        Vault? v = null;
        if (!await Run("Creating vault", (_, _) => v = Vault.Create(folder, pass, key), onError: m => CreateError.Text = m)) return;
        CreatePass.Clear();
        CreatePass2.Clear();
        _settings.VaultFolder = v!.Folder;
        _settings.Save();
        if (_lockWhenDone) { _vault = v; return; }
        ShowVault(v);
        if (key is not null && !Dialogs.ShowRecoveryKey(this, key) && _vault is not null)
            MessageBox.Show(this, "You did not confirm the recovery key. You can make a new one any time under Settings.", "Secret Vault", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    void OnOpenExisting(object s, RoutedEventArgs e)
    {
        if (PickFolder("Choose your vault folder") is not { } f) return;
        if (!Vault.Exists(f))
        {
            MessageBox.Show(this, "That folder is not a vault. Choose the folder that contains vault.key.", "Secret Vault", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        _settings.VaultFolder = f;
        _settings.Save();
        ShowLocked();
    }

    void OnOtherVault(object s, RoutedEventArgs e) => ShowOnly(CreateView);

    // ---------- unlock / lock ----------

    void OnLockPassKey(object s, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) OnUnlock(s, e);
    }

    async void OnUnlock(object s, RoutedEventArgs e)
    {
        var pass = LockPass.Password;
        LockError.Text = "";
        if (pass.Length == 0) { LockError.Text = "Type your password."; return; }
        var folder = _settings.VaultFolder!;
        Vault? v = null;
        bool ok = await Run("Unlocking", (_, _) =>
        {
            v = Vault.Unlock(folder, pass);
            _openFiles.Sync(v);
            _openFiles.Clean();
        }, onError: m => LockError.Text = m);
        LockPass.Clear();
        if (!ok) { v?.Dispose(); LockPass.Focus(); return; }
        if (_lockWhenDone) { _vault = v; return; }
        ShowVault(v!);
    }

    async void OnForgot(object s, RoutedEventArgs e)
    {
        if (Dialogs.AskText(this, "Forgot password", "Recovery key", "", "Continue") is not { } key) return;
        var folder = _settings.VaultFolder!;
        Vault? v = null;
        if (!await Run("Checking recovery key", (_, _) => v = Vault.UnlockWithRecoveryKey(folder, key), onError: m => LockError.Text = m)) return;
        if (_lockWhenDone) { _vault = v; return; }
        // The vault stays closed to the user until a new password is set.
        if (Dialogs.AskNewPassword(this, false) is not { } p
            || !await Run("Saving password", (_, _) => v!.ChangePassword(p.New)))
        {
            v!.Dispose();
            ShowLocked();
            return;
        }
        if (_lockWhenDone) { _vault = v; return; }
        ShowVault(v!);
    }

    void OnLock(object s, RoutedEventArgs e) => LockNow(true);

    /// <returns>False when the user chose to stay unlocked.</returns>
    bool LockNow(bool ask)
    {
        if (_vault is null) { if (!_busy) _lockWhenDone = false; return true; }
        if (_busy)
        {
            _lockWhenDone = true;
            _cancel?.Cancel();
            return true;
        }
        if (ask && _openFiles.NamesInUse() is { Count: > 0 } names
            && MessageBox.Show(this, "These files are still open in another program:\n\n" + string.Join("\n", names)
                + "\n\nSave and close them first, otherwise a readable copy stays on this PC until they are closed.\n\nLock anyway?",
                "Secret Vault", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
            return false;
        _lockWhenDone = false;
        var vault = _vault;
        _vault = null; // closing windows must not refresh or use the vault again
        foreach (var w in OwnedWindows.Cast<Window>().ToList())
            if (w is Viewer viewer) viewer.SaveAndClose(); else w.Close();
        try { _openFiles.Sync(vault); } catch (VaultException) { }
        var left = _openFiles.Clean();
        vault.Dispose();
        _cut = [];
        Items.ItemsSource = null; // names must not stay on screen or in the list
        PathText.Text = Status.Text = SearchBox.Text = "";
        ShowLocked(left.Count == 0 ? "" : "Still open in another program: " + string.Join(", ", left) + ". Close it. Unsaved changes are stored the next time you unlock.");
        return true;
    }

    async void OnTick(object? s, EventArgs e)
    {
        if (_busy) return;
        if (_vault is null) { _openFiles.Clean(); return; }
        if (_settings.AutoLockMinutes > 0 && IdleTime() >= TimeSpan.FromMinutes(_settings.AutoLockMinutes)) { LockNow(false); return; }
        var v = _vault;
        List<string> updated = [];
        if (await Run("", (_, _) => updated = _openFiles.Sync(v), quiet: true) && updated.Count > 0 && _vault == v)
        {
            var keep = Selected;
            Refresh();
            foreach (Row r in Items.Items) if (keep.Contains(r.Node)) Items.SelectedItems.Add(r);
            Status.Text = "Saved into the vault: " + string.Join(", ", updated);
        }
    }

    void OnSessionSwitch(object s, SessionSwitchEventArgs e)
    {
        if (e.Reason is SessionSwitchReason.SessionLock or SessionSwitchReason.ConsoleDisconnect or SessionSwitchReason.SessionLogoff)
            Dispatcher.BeginInvoke(() => LockNow(false));
    }

    void OnPowerMode(object s, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Suspend) Dispatcher.Invoke(() => LockNow(false));
    }

    void OnClosing(object? s, CancelEventArgs e)
    {
        if (_closeNow) return;
        if (_busy && BusyView.Visibility == Visibility.Visible)
        {
            e.Cancel = true;
            MessageBox.Show(this, "Please wait until the current work is finished, or cancel it first.", "Secret Vault", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (_busy)
        {
            // A quick background save is running: close right after it.
            e.Cancel = true;
            Dispatcher.BeginInvoke(async () => { while (_busy) await Task.Delay(50); Close(); });
            return;
        }
        if (!LockNow(true)) { e.Cancel = true; return; }
        _closeNow = true;
    }

    // ---------- adding ----------

    async void OnAddFiles(object s, RoutedEventArgs e)
    {
        var d = new OpenFileDialog { Title = "Choose files to put in the vault", Multiselect = true, DereferenceLinks = false };
        if (d.ShowDialog(this) == true) await Add(d.FileNames);
    }

    async void OnAddFolder(object s, RoutedEventArgs e)
    {
        var d = new OpenFolderDialog { Title = "Choose folders to put in the vault", Multiselect = true };
        if (d.ShowDialog(this) == true) await Add(d.FolderNames);
    }

    void OnDragOver(object s, DragEventArgs e)
    {
        e.Effects = _vault is not null && !_busy && e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    void OnDrop(object s, DragEventArgs e)
    {
        if (_vault is null || e.Data.GetData(DataFormats.FileDrop) is not string[] paths) return;
        // Let the drag finish first, otherwise Explorer hangs while the question is open.
        Dispatcher.BeginInvoke(async () => { Activate(); await Add(paths); });
    }

    async Task Add(string[] paths)
    {
        if (_vault is null) return;
        var answer = MessageBox.Show(this,
            "Remove the originals after they are safely in the vault?\n\n"
            + "Yes: only the encrypted copy stays. The originals are deleted for good, not moved to the Recycle Bin.\n"
            + "No: the originals stay where they are and anyone can still open them.",
            "Add to vault", MessageBoxButton.YesNoCancel, MessageBoxImage.Question, MessageBoxResult.No);
        if (answer == MessageBoxResult.Cancel || _vault is not { } v) return;
        var dest = _folder;
        TransferResult? r = null;
        bool ok = await Run("Encrypting", (p, ct) => r = v.Import(paths, dest, answer == MessageBoxResult.Yes, p, ct), await SizeOf(paths), true);
        if (_vault != v) return;
        SearchBox.Text = "";
        Refresh();
        Status.Text = ok ? $"{r!.Files} file(s) added." : "Nothing was added.";
        if (ok && r!.Problems.Count > 0) Dialogs.ShowProblems(this, "Added, with exceptions", r.Problems);
    }

    static Task<long> SizeOf(string[] paths) => Task.Run(() =>
    {
        var o = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 };
        try { return paths.Sum(p => Directory.Exists(p) ? new DirectoryInfo(p).EnumerateFiles("*", o).Sum(f => f.Length) : new FileInfo(p).Length); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return 0; }
    });

    // ---------- working with items ----------

    void OnItemDoubleClick(object s, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Left && ItemsControl.ContainerFromElement(Items, (DependencyObject)e.OriginalSource) is ListViewItem) OnOpenItem(s, e);
    }

    async void OnOpenItem(object s, RoutedEventArgs e)
    {
        if (_vault is not { } v || Selected is not [var n]) return;
        if (n.IsFolder)
        {
            _folder = n;
            if (SearchBox.Text.Length > 0) SearchBox.Text = ""; else Refresh();
            return;
        }
        if (OwnedWindows.OfType<Viewer>().FirstOrDefault(w => w.Node == n) is { } open) { open.Activate(); return; }
        if (Viewer.CanShow(n))
        {
            byte[] data = [];
            if (!await Run("Opening " + n.Name, (_, _) => data = v.ReadAll(n)) || _vault != v) return;
            if (Viewer.TryCreate(this, v, n, data, Refresh) is { } viewer) { viewer.Show(); return; }
        }
        await OpenOutside(v, n);
    }

    async void OnOpenOutside(object s, RoutedEventArgs e)
    {
        if (_vault is { } v && Selected is [{ IsFolder: false } n]) await OpenOutside(v, n);
    }

    async Task OpenOutside(Vault v, Node n)
    {
        if (!_warnedOutside)
        {
            if (MessageBox.Show(this, $"\"{n.Name}\" will open in another program.\n\nThat program needs a readable copy, so one stays on this PC "
                    + "until you lock the vault. Changes you save go back into the vault.\n\nOpen it?", "Secret Vault",
                    MessageBoxButton.YesNo, MessageBoxImage.Information) != MessageBoxResult.Yes || _vault != v) return;
            _warnedOutside = true;
        }
        string? path = null;
        if (!await Run("Opening " + n.Name, (_, _) => path = _openFiles.Open(v, n)) || _vault != v) return;
        try
        {
            Process.Start(new ProcessStartInfo(path!) { UseShellExecute = true });
            Status.Text = $"{n.Name} is open. When you save it, the change goes back into the vault.";
        }
        catch (Win32Exception x)
        {
            MessageBox.Show(this, "Windows could not open this file: " + x.Message, "Secret Vault", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    void OnUp(object s, RoutedEventArgs e)
    {
        if (SearchBox.Text.Length > 0) { SearchBox.Text = ""; return; }
        if (_folder.Parent is not { } p) return;
        _folder = p;
        Refresh();
    }

    void OnSearch(object s, TextChangedEventArgs e) => Refresh();

    void Try(Action a)
    {
        if (_vault is null || _busy) return;
        try { a(); }
        catch (Exception x) when (x is VaultException or IOException or UnauthorizedAccessException)
        { MessageBox.Show(this, x.Message, "Secret Vault", MessageBoxButton.OK, MessageBoxImage.Warning); }
        Refresh();
    }

    void OnNewFolder(object s, RoutedEventArgs e)
    {
        if (Dialogs.AskText(this, "New folder", "Folder name", "New folder", "Create") is { } name) Try(() => _vault!.NewFolder(_folder, name));
    }

    void OnRename(object s, RoutedEventArgs e)
    {
        if (Selected is [var n] && Dialogs.AskText(this, "Rename", "New name", n.Name, "Rename") is { } name) Try(() => _vault!.Rename(n, name));
    }

    void OnCut(object s, RoutedEventArgs e)
    {
        _cut = Selected;
        if (_cut.Count > 0) Status.Text = $"{_cut.Count} item(s) ready to move. Open the destination folder and paste.";
    }

    void OnPaste(object s, RoutedEventArgs e)
    {
        if (_cut.Count == 0) return;
        Try(() => _vault!.Move(_cut.Where(n => _vault.Find(n.Id) is not null), _folder));
        _cut = [];
    }

    void OnDelete(object s, RoutedEventArgs e)
    {
        var sel = Selected;
        if (sel.Count == 0 || _vault is null) return;
        var (files, _) = _vault.Totals(sel);
        var what = sel.Count == 1 ? $"\"{sel[0].Name}\"" : $"{sel.Count} items";
        if (MessageBox.Show(this, $"Delete {what} from the vault ({files} file(s))?\n\nThis cannot be undone.", "Delete",
                MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes)
            Try(() => _vault!.Delete(sel));
    }

    async void OnExtract(object s, RoutedEventArgs e)
    {
        var sel = Selected;
        if (sel.Count == 0 || _vault is not { } v || PickFolder("Choose where to save the normal copy") is not { } target || _vault != v) return;
        TransferResult? r = null;
        bool ok = await Run("Decrypting", (p, ct) => r = v.Extract(sel, target, p, ct), v.Totals(sel).Bytes, true);
        if (_vault != v) return;
        Status.Text = ok ? $"{r!.Files} file(s) saved to {target}. They are also still in the vault." : "Stopped. Files already saved were kept.";
        if (ok && r!.Problems.Count > 0) Dialogs.ShowProblems(this, "Some files could not be taken out", r.Problems);
    }

    void OnContextOpened(object s, RoutedEventArgs e)
    {
        int n = Items.SelectedItems.Count;
        CtxOpen.IsEnabled = CtxRename.IsEnabled = n == 1;
        CtxOutside.IsEnabled = Selected is [{ IsFolder: false }];
        CtxExtract.IsEnabled = CtxCut.IsEnabled = CtxDelete.IsEnabled = n > 0;
        CtxPaste.IsEnabled = _cut.Count > 0;
    }

    void OnItemsKey(object s, KeyEventArgs e)
    {
        bool ctrl = Keyboard.Modifiers == ModifierKeys.Control;
        Action<object, RoutedEventArgs>? a = e.Key switch
        {
            Key.Enter => OnOpenItem, Key.Back => OnUp, Key.Delete => OnDelete, Key.F2 => OnRename,
            Key.X when ctrl => OnCut, Key.V when ctrl => OnPaste, _ => null
        };
        if (a is null) return;
        e.Handled = true;
        a(s, e);
    }

    protected override void OnPreviewKeyDown(KeyEventArgs e)
    {
        if (e.Key == Key.L && Keyboard.Modifiers == ModifierKeys.Control && _vault is not null) { e.Handled = true; LockNow(true); }
        base.OnPreviewKeyDown(e);
    }

    // ---------- settings menu ----------

    void OnMenuButton(object s, RoutedEventArgs e)
    {
        var b = (Button)s;
        b.ContextMenu!.PlacementTarget = b;
        b.ContextMenu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom;
        b.ContextMenu.IsOpen = true;
    }

    async void OnChangePassword(object s, RoutedEventArgs e)
    {
        if (Dialogs.AskNewPassword(this, true) is not { } p || _vault is not { } v) return;
        if (await Run("Changing password", (_, _) =>
            {
                if (!v.CheckCurrentPassword(p.Current)) throw new VaultException("The current password is wrong. Nothing was changed.");
                v.ChangePassword(p.New);
            })) Status.Text = "Password changed.";
    }

    async void OnNewRecovery(object s, RoutedEventArgs e)
    {
        if (Dialogs.AskCurrentPassword(this, "New recovery key") is not { } pass || _vault is not { } v) return;
        bool right = false;
        await Run("Checking password", (_, _) => right = v.CheckCurrentPassword(pass)
            ? true : throw new VaultException("Wrong password."));
        if (!right || _vault != v) return;
        var key = RecoveryKey.Generate();
        // The old key keeps working until the new one is confirmed as saved.
        if (Dialogs.ShowRecoveryKey(this, key) && _vault == v) { Try(() => v.SetRecoveryKey(key)); Status.Text = "New recovery key is active. The old one no longer works."; }
    }

    async void OnVerify(object s, RoutedEventArgs e)
    {
        if (_vault is not { } v) return;
        TransferResult? r = null;
        if (!await Run("Checking files", (p, ct) => r = v.Verify(p, ct), v.Totals().Bytes, true) || _vault != v) return;
        Status.Text = $"{r!.Files} file(s) checked and fine.";
        if (r.Problems.Count > 0) Dialogs.ShowProblems(this, "Damaged files", r.Problems);
    }

    void OnShowFolder(object s, RoutedEventArgs e) =>
        Process.Start(new ProcessStartInfo("explorer.exe") { ArgumentList = { _vault!.Folder } });

    // ---------- idle time ----------

    [StructLayout(LayoutKind.Sequential)]
    struct LastInput { public uint Size, Time; }

    [DllImport("user32.dll")]
    static extern bool GetLastInputInfo(ref LastInput info);

    static TimeSpan IdleTime()
    {
        var i = new LastInput { Size = 8 };
        return GetLastInputInfo(ref i) ? TimeSpan.FromMilliseconds(unchecked((uint)Environment.TickCount - i.Time)) : TimeSpan.Zero;
    }
}
