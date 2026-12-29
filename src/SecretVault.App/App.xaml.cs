using System.Windows;

namespace SecretVault.App;

public partial class App : Application
{
    Mutex? _single;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        Shield.ProtectProcess();
        _single = new Mutex(true, @"Local\SecretVault.App", out bool first);
        if (!first)
        {
            MessageBox.Show("Secret Vault is already open.", "Secret Vault", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }
        DispatcherUnhandledException += (_, a) =>
        {
            MessageBox.Show(a.Exception.Message, "Secret Vault", MessageBoxButton.OK, MessageBoxImage.Error);
            a.Handled = true;
        };
        new MainWindow().Show();
    }
}
