using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Media.Imaging;
using Avalonia.Styling;
using Avalonia.Themes.Fluent;
using Avalonia.Threading;
using SiteLens.Setup;
using SiteLens.Uninstall;

namespace SiteLens.Setup.Preview;

// 在无头环境（CI / 无桌面 Linux）渲染删除器的各界面状态，导出 PNG 供 PR 与 Issue 预览。
public sealed class PreviewApp : Application
{
    public override void Initialize()
    {
        RequestedThemeVariant = ThemeVariant.Light;
        Styles.Add(new FluentTheme());
    }
}

public static class Program
{
    private static readonly (string Name, Action<UninstallWindow> Setup)[] States =
    [
        ("1-confirm", _ => { }),
        ("2-removing", window => window.PreviewProgress(new(38, "正在移除程序文件", "engine/data/rules.txt"))),
        ("3-removed", window => window.PreviewProgress(new(100, "已移除", ""))),
        ("4-error", window => window.PreviewError("这个位置没有可移除的安装。\n原安装目录不存在。")),
    ];

    public static int Main(string[] args)
    {
        var output = args.Length > 0 ? args[0] : "docs/setup-preview";
        Directory.CreateDirectory(output);
        var fixture = new TempInstall();
        try
        {
            AppBuilder.Configure<PreviewApp>()
                .UseSkia()
                .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
                .SetupWithoutStarting();
            foreach (var (name, setup) in States)
            {
                var window = new UninstallWindow(fixture.Parent);
                window.PreviewPath(@"D:\Program Files\SiteLens");
                setup(window);
                window.Show();
                Dispatcher.UIThread.RunJobs();
                using (var frame = window.CaptureRenderedFrame())
                {
                    if (frame is not null)
                        frame.Save(Path.Combine(output, "uninstall-" + name + ".png"));
                }
                window.Close();
                Dispatcher.UIThread.RunJobs();
            }
            Console.WriteLine("preview written to " + Path.GetFullPath(output));
            return 0;
        }
        finally { fixture.Dispose(); }
    }
}

// 造一个真实的安装目录（含清单与文件摘要），供删除器读取。
internal sealed class TempInstall : IDisposable
{
    public string Parent { get; }
    private readonly string root;

    public TempInstall()
    {
        Parent = Path.Combine(Path.GetTempPath(), "sitelens-preview-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Parent);
        var zip = Path.Combine(Parent, "client.zip");
        using (var buffer = new FileStream(zip, FileMode.CreateNew, FileAccess.Write))
        {
            using var archive = new System.IO.Compression.ZipArchive(buffer, System.IO.Compression.ZipArchiveMode.Create);
            foreach (var (name, content) in new[]
                     {
                         ("sitelens.exe", "launcher"), ("engine/sitelens-engine.exe", "engine"),
                         ("engine/data/rules.txt", "rules"), ("assets/icon.png", "png"),
                     })
            {
                using var stream = archive.CreateEntry(name).Open();
                stream.Write(System.Text.Encoding.UTF8.GetBytes(content));
            }
        }
        var bundle = new ReviewBundle(
            () => new FileStream(zip, FileMode.Open, FileAccess.Read),
            Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(zip))));
        root = new Installation(bundle).Install(Parent, new Progress<Step>(_ => { }), CancellationToken.None).Directory;
        File.Delete(zip);
    }

    public void Dispose()
    {
        try { Directory.Delete(Parent, recursive: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
