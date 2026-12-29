using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using SiteLens.Setup;

[assembly: SupportedOSPlatform("windows")]

namespace SiteLens.Uninstall;

internal static class Program
{
    // /S 静默卸载：供命令行与桌面自动更新清理使用，不弹界面。
    internal static bool Silent => Environment.GetCommandLineArgs()
        .Any(a => a.Equals("/S", StringComparison.OrdinalIgnoreCase) || a.Equals("/silent", StringComparison.OrdinalIgnoreCase));

    [STAThread]
    public static int Main(string[] args)
    {
        if (Silent) return RemoveSilently(args);
        return AppBuilder.Configure<UninstallApplication>()
            .UsePlatformDetect().StartWithClassicDesktopLifetime(args);
    }

    internal static string? ArgumentDirectory(string[] args)
    {
        foreach (var arg in args)
        {
            if (arg.StartsWith("/", StringComparison.Ordinal) || arg.StartsWith("-", StringComparison.Ordinal)) continue;
            if (Path.IsPathFullyQualified(arg)) return arg;
        }
        return null;
    }

    private static int RemoveSilently(string[] args)
    {
        try
        {
            DesktopSession.StopClients();
            var directory = ArgumentDirectory(args) ??
                Path.GetDirectoryName(Environment.ProcessPath ?? "") ?? "";
            var parent = Directory.Exists(ReceiptStore.PathOf(directory))
                ? Path.GetDirectoryName(directory)!
                : Path.GetDirectoryName(WindowsRegistration.FindInstallDirectory() ?? directory)!;
            var self = Environment.ProcessPath ?? "";
            var result = Removal.Remove(parent!, new Progress<Step>(_ => { }), CancellationToken.None, self);
            WindowsRegistration.Unregister();
            if (result.SelfPending) SelfDelete.Schedule(result.Directory, self, out _);
            return 0;
        }
        catch (Exception error)
        {
            try
            {
                var log = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "SiteLens", "Setup", "silent-uninstall.log");
                Directory.CreateDirectory(Path.GetDirectoryName(log)!);
                File.WriteAllText(log, $"{DateTimeOffset.Now:O}\r\n{error}\r\n");
            }
            catch (Exception) { }
            return 1;
        }
    }
}

public sealed class UninstallApplication : Application
{
    public override void Initialize()
    {
        RequestedThemeVariant = Avalonia.Styling.ThemeVariant.Light;
        Styles.Add(new FluentTheme());
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime lifetime)
            lifetime.MainWindow = new UninstallWindow(Program.ArgumentDirectory(Environment.GetCommandLineArgs()));
        base.OnFrameworkInitializationCompleted();
    }
}
