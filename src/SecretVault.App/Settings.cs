using System.IO;
using System.Text.Json;

namespace SecretVault.App;

/// <summary>Only the vault's location and the auto-lock time. Nothing secret.</summary>
public sealed class Settings
{
    public string? VaultFolder { get; set; }
    public int AutoLockMinutes { get; set; } = 5;

    static readonly string Dir = Environment.GetEnvironmentVariable("SECRETVAULT_SETTINGS")
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecretVault");
    static string FileName => Path.Combine(Dir, "settings.json");

    public static Settings Load()
    {
        try { return JsonSerializer.Deserialize<Settings>(File.ReadAllText(FileName)) ?? new(); }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { return new(); }
    }

    public void Save()
    {
        try
        {
            Directory.CreateDirectory(Dir);
            File.WriteAllText(FileName, JsonSerializer.Serialize(this));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }
}
