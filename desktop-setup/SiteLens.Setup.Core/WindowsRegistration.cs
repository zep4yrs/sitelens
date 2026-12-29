using Microsoft.Win32;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.Versioning;

namespace SiteLens.Setup;

// 机器级注册与卸载登记（HKLM + 开始菜单/桌面快捷方式）。
// 只在 Windows 上真正写入；其它平台（单元测试/预览渲染）走空实现。
public static class WindowsRegistration
{
    private const string AppKey = @"Software\SiteLens";
    private const string UninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\SiteLens";

    private static string MenuFolder => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "SiteLens");
    private static string DesktopShortcut => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "SiteLens 站点透视.lnk");

    public static bool ClientRunning()
    {
        var app = Process.GetProcessesByName("sitelens");
        var engine = Process.GetProcessesByName("sitelens-engine");
        try { return app.Length > 0 || engine.Length > 0; }
        finally
        {
            foreach (var process in app) process.Dispose();
            foreach (var process in engine) process.Dispose();
        }
    }

    public static string? FindInstallDirectory() =>
        OperatingSystem.IsWindows() ? ReadInstallDirectory() : null;

    [SupportedOSPlatform("windows")]
    private static string? ReadInstallDirectory()
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var product = hive.OpenSubKey(AppKey);
            var install = product?.GetValue("InstallDir") as string;
            if (IsLocalPath(install)) return Path.GetFullPath(install!);
            using var uninstall = hive.OpenSubKey(UninstallKey);
            install = uninstall?.GetValue("InstallLocation") as string;
            if (IsLocalPath(install)) return Path.GetFullPath(install!);
            var command = uninstall?.GetValue("UninstallString") as string;
            if (!string.IsNullOrWhiteSpace(command))
            {
                var candidate = command.Trim().Trim('"');
                if (Path.IsPathFullyQualified(candidate) && File.Exists(candidate))
                    return Path.GetDirectoryName(candidate);
            }
        }
        return null;
    }

    public static void Register(string directory, string version)
    {
        if (!OperatingSystem.IsWindows()) return;
        RegisterWindows(directory, version);
    }

    [SupportedOSPlatform("windows")]
    private static void RegisterWindows(string directory, string version)
    {
        directory = Path.GetFullPath(directory);
        var exe = Path.Combine(directory, Product.Entry);
        var uninstall = Path.Combine(directory, Product.UninstallerName);
        RegisterKeys(directory, exe, uninstall, version);
        Directory.CreateDirectory(MenuFolder);
        CreateShortcut(Path.Combine(MenuFolder, "SiteLens 站点透视.lnk"), exe, directory);
        CreateShortcut(Path.Combine(MenuFolder, "卸载 SiteLens.lnk"), uninstall, directory);
        CreateShortcut(DesktopShortcut, exe, directory);
    }

    [SupportedOSPlatform("windows")]
    private static void RegisterKeys(string directory, string exe, string uninstall, string version)
    {
        using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var product = hive.CreateSubKey(AppKey, writable: true)
            ?? throw new IOException("无法写入 SiteLens 安装位置记录。");
        product.SetValue("InstallDir", directory, RegistryValueKind.String);
        using var entry = hive.CreateSubKey(UninstallKey, writable: true)
            ?? throw new IOException("无法创建 Windows 应用卸载记录。");
        entry.SetValue("DisplayName", $"SiteLens 站点透视 {version}", RegistryValueKind.String);
        entry.SetValue("DisplayVersion", version, RegistryValueKind.String);
        entry.SetValue("Publisher", "fengqiao", RegistryValueKind.String);
        entry.SetValue("InstallLocation", directory, RegistryValueKind.String);
        entry.SetValue("DisplayIcon", exe, RegistryValueKind.String);
        entry.SetValue("UninstallString", $"\"{uninstall}\"", RegistryValueKind.String);
        entry.SetValue("NoModify", 1, RegistryValueKind.DWord);
        entry.SetValue("NoRepair", 1, RegistryValueKind.DWord);
    }

    public static void Unregister()
    {
        if (!OperatingSystem.IsWindows()) return;
        UnregisterWindows();
    }

    [SupportedOSPlatform("windows")]
    private static void UnregisterWindows()
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            try { hive.DeleteSubKeyTree(UninstallKey, throwOnMissingSubKey: false); }
            catch (UnauthorizedAccessException) { }
            try { hive.DeleteSubKeyTree(AppKey, throwOnMissingSubKey: false); }
            catch (UnauthorizedAccessException) { }
        }
        TryDelete(DesktopShortcut);
        TryDelete(Path.Combine(MenuFolder, "SiteLens 站点透视.lnk"));
        TryDelete(Path.Combine(MenuFolder, "卸载 SiteLens.lnk"));
        try { Directory.Delete(MenuFolder, recursive: false); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private static bool IsLocalPath(string? path) => !string.IsNullOrWhiteSpace(path) &&
        Path.IsPathFullyQualified(path) && !path.StartsWith(@"\\", StringComparison.Ordinal);

    // WScript.Shell 走 COM 动态调用（dynamic），裁剪工具无法静态分析，故显式豁免：
    // 卸载器只在 Windows 上跑，且这条路径在裁剪后仍需要完整保留动态绑定。
    [UnconditionalSuppressMessage("Trimming", "IL2026",
        Justification = "WScript.Shell COM 快捷方式调用，只在 Windows 执行且依赖动态绑定。")]
    [UnconditionalSuppressMessage("Trimming", "IL2072",
        Justification = "Type.GetTypeFromProgID 返回的 COM 类型由系统注册，裁剪无法分析。")]
    [SupportedOSPlatform("windows")]
    private static void CreateShortcut(string path, string target, string workingDirectory)
    {
        var type = Type.GetTypeFromProgID("WScript.Shell")
            ?? throw new InvalidOperationException("Windows 快捷方式服务不可用。");
        object shell = Activator.CreateInstance(type)
            ?? throw new InvalidOperationException("无法创建 Windows 快捷方式。");
        object? shortcut = null;
        try
        {
            dynamic shellObject = shell;
            shortcut = shellObject.CreateShortcut(path);
            dynamic shortcutObject = shortcut;
            shortcutObject.TargetPath = target;
            shortcutObject.WorkingDirectory = workingDirectory;
            shortcutObject.IconLocation = Path.Combine(workingDirectory, Product.Entry) + ",0";
            shortcutObject.Description = "SiteLens 站点透视";
            shortcutObject.Save();
        }
        finally
        {
            if (shortcut is not null && Marshal.IsComObject(shortcut)) Marshal.FinalReleaseComObject(shortcut);
            if (Marshal.IsComObject(shell)) Marshal.FinalReleaseComObject(shell);
        }
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
