using System.ComponentModel;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using SecretVault.Core;

namespace SecretVault.App;

/// <summary>
/// Shows pictures and edits text straight from memory, so no readable copy is ever written to disk.
/// </summary>
sealed class Viewer : Window
{
    const long MaxText = 5 << 20, MaxImage = 100 << 20;
    static readonly string[] Images = [".jpg", ".jpeg", ".png", ".bmp", ".gif", ".tif", ".tiff", ".ico"];
    static readonly string[] Texts = [".txt", ".md", ".csv", ".log", ".json", ".xml", ".ini", ".yml", ".yaml", ".env", ".key", ".pem", ".sql", ".cs", ".py", ".js", ".ts", ".css", ".html", ".bat", ".ps1", ".sh"];

    readonly Vault _vault;
    readonly Node _node;
    readonly TextBox? _text;
    readonly Button? _save;
    readonly bool _bom;
    bool _dirty;

    public static bool CanShow(Node n)
    {
        var ext = Path.GetExtension(n.Name).ToLowerInvariant();
        return Images.Contains(ext) && n.Size <= MaxImage || Texts.Contains(ext) && n.Size <= MaxText;
    }

    /// <summary>Null when the content is not what the name says; it can still be opened another way.</summary>
    public static Viewer? TryCreate(Window owner, Vault vault, Node node, byte[] data, Action saved)
    {
        try { return new Viewer(owner, vault, node, data, saved); }
        catch (Exception e) when (e is NotSupportedException or FileFormatException or DecoderFallbackException or ArgumentException
                                      or IOException or OverflowException or System.Runtime.InteropServices.COMException) { return null; }
    }

    Viewer(Window owner, Vault vault, Node node, byte[] data, Action saved)
    {
        (_vault, _node) = (vault, node);
        FrameworkElement content;
        var bar = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        var note = new TextBlock
        {
            Text = "Private view: no readable copy is written to the disk.", VerticalAlignment = VerticalAlignment.Center,
            Foreground = (Brush)Application.Current.Resources["Muted"]
        };
        if (Images.Contains(Path.GetExtension(node.Name).ToLowerInvariant()))
        {
            var bmp = new BitmapImage();
            bmp.BeginInit();
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.StreamSource = new MemoryStream(data);
            bmp.EndInit();
            bmp.Freeze();
            content = new Image { Source = bmp, StretchDirection = StretchDirection.DownOnly };
            System.Windows.Automation.AutomationProperties.SetName(content, node.Name);
        }
        else
        {
            _bom = data.AsSpan().StartsWith(Encoding.UTF8.Preamble);
            // Strict: a file in another encoding must not be shown wrongly and then saved broken.
            var text = new UTF8Encoding(false, true).GetString(data, _bom ? 3 : 0, data.Length - (_bom ? 3 : 0));
            if (text.Contains('\0')) throw new NotSupportedException();
            _text = new TextBox
            {
                Text = text, AcceptsReturn = true, AcceptsTab = true, TextWrapping = TextWrapping.Wrap, FontSize = 15,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalContentAlignment = VerticalAlignment.Top
            };
            System.Windows.Automation.AutomationProperties.SetName(_text, node.Name);
            _save = new Button { Content = "Save", Tag = "\uE74E", IsEnabled = false, ToolTip = "Ctrl+S" };
            _save.SetResourceReference(StyleProperty, "AccentButtonStyle");
            _save.ContentTemplate = (DataTemplate)Application.Current.Resources["IconText"];
            _save.Click += (_, _) => { if (Save(true)) saved(); };
            _text.TextChanged += (_, _) => { _dirty = true; _save.IsEnabled = true; };
            DockPanel.SetDock(_save, Dock.Right);
            bar.Children.Add(_save);
            content = _text;
        }
        bar.Children.Add(note);
        var root = new DockPanel { Margin = new Thickness(16) };
        DockPanel.SetDock(bar, Dock.Top);
        root.Children.Add(bar);
        root.Children.Add(content);

        Title = node.Name;
        Icon = owner.Icon;
        Owner = owner;
        (Width, Height) = (860, 620);
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Background = (Brush)Application.Current.Resources["Page"];
        Content = root;
        Shield.HideFromCapture(this);
        PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.S && Keyboard.Modifiers == ModifierKeys.Control && _dirty) { e.Handled = true; if (Save(true)) saved(); }
            else if (e.Key == Key.Escape) { e.Handled = true; Close(); }
        };
        Closing += OnClosing;
        Closed += (_, _) => { if (_text is not null) _text.Text = ""; Content = null; saved(); };
    }

    public Node Node => _node;

    /// <summary>Writes unsaved text into the vault.</summary>
    public bool Save(bool report)
    {
        if (!_dirty) return true;
        try
        {
            if (_vault.Find(_node.Id) is null) throw new VaultException("This file was deleted from the vault. Copy the text if you still need it.");
            var bytes = new UTF8Encoding(_bom).GetBytes(_text!.Text);
            var all = _bom ? [.. Encoding.UTF8.Preamble, .. bytes] : bytes;
            _vault.Update(_node, new MemoryStream(all), DateTime.UtcNow);
            _dirty = _save!.IsEnabled = false;
            return true;
        }
        catch (Exception e) when (e is VaultException or IOException or UnauthorizedAccessException)
        {
            if (report) MessageBox.Show(this, "Not saved: " + e.Message, Title, MessageBoxButton.OK, MessageBoxImage.Warning);
            return false;
        }
    }

    /// <summary>Used when the vault locks: saves the text and closes without questions.</summary>
    public void SaveAndClose()
    {
        Save(false);
        _dirty = false;
        Close();
    }

    void OnClosing(object? s, CancelEventArgs e)
    {
        if (!_dirty) return;
        var a = MessageBox.Show(this, "Save your changes?", Title, MessageBoxButton.YesNoCancel, MessageBoxImage.Question);
        e.Cancel = a == MessageBoxResult.Cancel || a == MessageBoxResult.Yes && !Save(true);
    }
}
