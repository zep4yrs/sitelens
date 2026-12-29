using System.Diagnostics;
using System.Text;

namespace SiteLens.Setup;

// 卸载器自身也在安装目录里，无法在运行中删除自己：
// 退出时把清理交给一个短命的系统进程，等本进程结束后再删 exe 并回收空目录。
public static class SelfDelete
{
    public static string Script(string root, string executable)
    {
        static string Quote(string value) => value.Replace("'", "''");
        return "Start-Sleep -Seconds 2; " +
               $"Remove-Item -LiteralPath '{Quote(executable)}' -Force -ErrorAction SilentlyContinue; " +
               $"$root='{Quote(root)}'; " +
               "Get-ChildItem -LiteralPath $root -Directory -Recurse -ErrorAction SilentlyContinue " +
               "| Sort-Object { $_.FullName.Length } -Descending " +
               "| ForEach-Object { if (-not (Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue | Select-Object -First 1)) { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue } }; " +
               "if (-not (Get-ChildItem -LiteralPath $root -Force -ErrorAction SilentlyContinue | Select-Object -First 1)) { Remove-Item -LiteralPath $root -Force -ErrorAction SilentlyContinue }";
    }

    private static string Encoded(string script)
    {
        var bytes = Encoding.Unicode.GetBytes(script);
        return Convert.ToBase64String(bytes);
    }

    public static bool Schedule(string root, string executable, out string error)
    {
        error = "";
        if (!OperatingSystem.IsWindows()) return true;
        try
        {
            var start = new ProcessStartInfo("powershell.exe")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            foreach (var argument in new[]
                     { "-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", Encoded(Script(root, executable)) })
                start.ArgumentList.Add(argument);
            Process.Start(start)?.Dispose();
            return true;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or InvalidOperationException)
        {
            error = ex.Message;
            return false;
        }
    }
}

// 关闭正在运行的产品进程：卸载前必须先把它们结束，否则文件被占用。
public static class DesktopSession
{
    private static readonly string[] Names = ["sitelens", "sitelens-engine"];

    public static void StopClients()
    {
        foreach (var name in Names)
        {
            foreach (var process in Process.GetProcessesByName(name))
            {
                try { process.Kill(entireProcessTree: true); process.WaitForExit(10000); }
                catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) { }
                catch (NotSupportedException) { }
                finally { process.Dispose(); }
            }
        }
    }
}
