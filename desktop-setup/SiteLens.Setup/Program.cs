using System.Runtime.CompilerServices;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;
using Avalonia.Styling;
using System.Diagnostics;

[assembly: InternalsVisibleTo("SiteLens.Setup.Tests")]

namespace SiteLens.Setup;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Any(a => a.Equals("/S", StringComparison.OrdinalIgnoreCase) ||
                          a.Equals("/silent", StringComparison.OrdinalIgnoreCase)))
            return InstallSilently();
        return AppBuilder.Configure<SetupApplication>()
            .UsePlatformDetect().StartWithClassicDesktopLifetime(args);
    }

    private static int InstallSilently()
    {
        try
        {
            foreach (var name in new[] { "sitelens", "sitelens-engine" })
                foreach (var process in Process.GetProcessesByName(name))
                {
                    try { process.Kill(entireProcessTree: true); process.WaitForExit(10000); }
                    catch (InvalidOperationException) { }
                    catch (System.ComponentModel.Win32Exception) { }
                    finally { process.Dispose(); }
                }
            var bundle = ReviewBundle.Embedded();
            var parent = WindowsRegistration.FindInstallDirectory() ??
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var result = new Installation(bundle).Install(parent, new Progress<Step>(_ => { }), CancellationToken.None);
            WindowsRegistration.Register(result.Directory, Product.Version);
            Process.Start(new ProcessStartInfo(Path.Combine(result.Directory, Product.Entry)) { UseShellExecute = true });
            return 0;
        }
        catch (Exception error)
        {
            try
            {
                var log = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "SiteLens", "Setup", "silent-install.log");
                Directory.CreateDirectory(Path.GetDirectoryName(log)!);
                File.WriteAllText(log, $"{DateTimeOffset.Now:O}\r\n{error}\r\n");
            }
            catch (Exception) { }
            return 1;
        }
    }
}

public sealed class SetupApplication : Application
{
    public override void Initialize()
    {
        RequestedThemeVariant = ThemeVariant.Light;
        Styles.Add(new FluentTheme());
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime lifetime)
            lifetime.MainWindow = new SetupWindow();
        base.OnFrameworkInitializationCompleted();
    }
}
