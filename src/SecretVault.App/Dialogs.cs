using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using SecretVault.Core;

namespace SecretVault.App;

/// <summary>Small dialogs built in code: they are only a few stacked controls each.</summary>
static class Dialogs
{
    public static string? AskText(Window owner, string title, string label, string value, string ok)
    {
        var box = new TextBox { Text = value };
        System.Windows.Automation.AutomationProperties.SetName(box, label);
        int dot = value.LastIndexOf('.');
        box.Loaded += (_, _) => { box.Focus(); box.Select(0, dot > 0 ? dot : value.Length); };
        return Show(owner, title, ok, null, Label(label), box) ? box.Text : null;
    }

    /// <returns>Current and new password, or null when cancelled.</returns>
    public static (string Current, string New)? AskNewPassword(Window owner, bool needCurrent)
    {
        PasswordBox cur = Pass("Current password"), a = Pass("New password"), b = Pass("Repeat new password");
        var parts = new List<UIElement>();
        if (needCurrent) { parts.Add(Label("Current password")); parts.Add(cur); }
        parts.AddRange([Label("New password (at least 8 characters, longer is stronger)"), a, Label("Repeat new password"), b]);
        (needCurrent ? cur : a).Loaded += (s, _) => ((UIElement)s).Focus();
        return Show(owner, needCurrent ? "Change password" : "Set a new password", "Save password",
            () => PasswordProblem(a.Password, b.Password), [.. parts]) ? (cur.Password, a.Password) : null;
    }

    public static string? AskCurrentPassword(Window owner, string title)
    {
        var p = Pass("Current password");
        p.Loaded += (_, _) => p.Focus();
        return Show(owner, title, "Continue", null, Label("Current password"), p) ? p.Password : null;
    }

    public static string? PasswordProblem(string a, string b) =>
        a.Length < Vault.MinPasswordLength ? $"Use at least {Vault.MinPasswordLength} characters."
        : a != b ? "The two passwords are not the same." : null;

    /// <returns>True when the user confirmed that the key is saved.</returns>
    public static bool ShowRecoveryKey(Window owner, string key)
    {
        var box = new TextBox { Text = key, IsReadOnly = true, FontFamily = new FontFamily("Consolas"), FontSize = 17, TextAlignment = TextAlignment.Center };
        System.Windows.Automation.AutomationProperties.SetName(box, "Recovery key");
        var copy = new Button { Content = "Copy key", Margin = new Thickness(0, 8, 0, 12) };
        copy.Click += (_, _) => { try { Clipboard.SetText(key); copy.Content = "Copied"; } catch (System.Runtime.InteropServices.ExternalException) { copy.Content = "Could not copy, please write it down"; } };
        var saved = new CheckBox { Content = "I wrote this key down or saved it somewhere safe" };
        return Show(owner, "Your recovery key", "Continue", () => saved.IsChecked == true ? null : "Save the key first, then tick the box.",
            Text("If you forget your password, this key is the only other way in. It is shown only this once. Anyone who has it can open the vault, so do not keep it on this PC."),
            box, copy, saved);
    }

    public static void ShowProblems(Window owner, string title, IReadOnlyList<Problem> problems)
    {
        var list = new TextBox
        {
            IsReadOnly = true, TextWrapping = TextWrapping.Wrap, MaxHeight = 280, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Text = string.Join("\n\n", problems.Take(200).Select(p => p.Path + "\n" + p.Reason))
                   + (problems.Count > 200 ? $"\n\n…and {problems.Count - 200} more" : "")
        };
        Show(owner, title, "OK", null, Text($"{problems.Count} item(s) need your attention:"), list);
    }

    static PasswordBox Pass(string name)
    {
        var p = new PasswordBox();
        System.Windows.Automation.AutomationProperties.SetName(p, name);
        return p;
    }

    static TextBlock Label(string s) => new() { Text = s, Margin = new Thickness(0, 10, 0, 4), Foreground = (Brush)Application.Current.Resources["Muted"] };
    static TextBlock Text(string s) => new() { Text = s, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12) };

    static bool Show(Window owner, string title, string ok, Func<string?>? problem, params UIElement[] parts)
    {
        var w = new Window
        {
            Title = title, Owner = owner, Width = 480, SizeToContent = SizeToContent.Height, ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, ShowInTaskbar = false,
            Background = (Brush)Application.Current.Resources["Panel"]
        };
        Shield.HideFromCapture(w);
        var stack = new StackPanel { Margin = new Thickness(24, 20, 24, 20) };
        foreach (var p in parts) stack.Children.Add(p);
        var error = new TextBlock { Foreground = (Brush)Application.Current.Resources["Danger"], Margin = new Thickness(0, 10, 0, 0), TextWrapping = TextWrapping.Wrap };
        stack.Children.Add(error);
        var yes = new Button { Content = ok, IsDefault = true, MinWidth = 110 };
        yes.SetResourceReference(FrameworkElement.StyleProperty, "AccentButtonStyle");
        yes.Click += (_, _) => { if (problem?.Invoke() is { } m) error.Text = m; else w.DialogResult = true; };
        var no = new Button { Content = "Cancel", IsCancel = true, MinWidth = 90, Margin = new Thickness(0, 0, 8, 0) };
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 14, 0, 0) };
        if (ok != "OK") row.Children.Add(no);
        row.Children.Add(yes);
        stack.Children.Add(row);
        w.Content = stack;
        return w.ShowDialog() == true;
    }
}
