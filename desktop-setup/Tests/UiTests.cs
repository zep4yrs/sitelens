using Avalonia;
using Avalonia.Headless;
using Avalonia.Styling;
using Avalonia.Themes.Fluent;
using Avalonia.Threading;
using SiteLens.Uninstall;
using Xunit;

namespace SiteLens.Setup.Tests;

// UI 状态机与按钮可见性回归：真跑 Avalonia（无头），不是看代码猜。
// Avalonia 的 dispatcher 绑定到创建它的那个线程，所以所有界面操作都要在同一个专用线程上做。
public class UiTests
{
    private static readonly Lazy<Dispatcher> Ui = new(Start, LazyThreadSafetyMode.ExecutionAndPublication);

    private static Dispatcher Start()
    {
        Dispatcher? dispatcher = null;
        using var ready = new ManualResetEventSlim();
        var thread = new Thread(() =>
        {
            AppBuilder.Configure<UiApp>().UseSkia()
                .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
                .SetupWithoutStarting();
            dispatcher = Dispatcher.UIThread;
            ready.Set();
            Dispatcher.UIThread.MainLoop(CancellationToken.None);
        });
        thread.IsBackground = true;
        thread.Start();
        ready.Wait();
        return dispatcher!;
    }

    // 把界面操作排队到 UI 线程执行，并把结果带回当前测试。
    private static void OnUi(Action action)
    {
        Exception? failure = null;
        using var done = new ManualResetEventSlim();
        Ui.Value.Post(() =>
        {
            try { action(); }
            catch (Exception ex) { failure = ex; }
            finally { done.Set(); }
        }, DispatcherPriority.Normal);
        Assert.True(done.Wait(TimeSpan.FromSeconds(30)), "界面操作超时");
        if (failure is not null)
            Assert.Fail("界面操作失败：" + failure);
    }

    // 在 UI 线程里等异步操作完成：continuation 要回到 UI 线程，
    // 所以一边 RunJobs 一边等，不能直接 GetAwaiter().GetResult()（会死锁）。
    private static void Pump(Task task)
    {
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (!task.IsCompleted && DateTime.UtcNow < deadline)
        {
            Dispatcher.UIThread.RunJobs();
            Thread.Sleep(5);
        }
        Assert.True(task.IsCompleted, "界面操作超时未完成");
        task.GetAwaiter().GetResult();
    }

    public sealed class UiApp : Application
    {
        public override void Initialize()
        {
            RequestedThemeVariant = ThemeVariant.Light;
            Styles.Add(new FluentTheme());
        }
    }

    [Fact]
    public void 打开删除器时停在确认页()
    {
        using var fixture = new Fixture();
        var installer = new Installation(fixture.Bundle);
        var root = fixture.Install(installer);

        OnUi(() =>
        {
            var window = new UninstallWindow(Path.GetDirectoryName(root));
            Assert.Equal(Screen.Confirm, window.CurrentScreen);
            window.Close();
        });
    }

    [Fact]
    public void 目录里没有安装记录时停在错误页()
    {
        using var fixture = new Fixture();
        var empty = Path.Combine(fixture.Root, "empty");

        OnUi(() =>
        {
            var window = new UninstallWindow(empty);
            Assert.Equal(Screen.Error, window.CurrentScreen);
            window.Close();
        });
    }

    [Fact]
    public void 确认移除后进入已移除页并真的清掉文件()
    {
        using var fixture = new Fixture();
        var installer = new Installation(fixture.Bundle);
        var root = fixture.Install(installer);

        OnUi(() =>
        {
            var window = new UninstallWindow(Path.GetDirectoryName(root));
            Assert.Equal(Screen.Confirm, window.CurrentScreen);
            Pump(window.Change());
            Assert.Equal(Screen.Removed, window.CurrentScreen);
            window.Close();
        });
        Assert.False(File.Exists(Path.Combine(root, "sitelens.exe")));
    }

    [Fact]
    public void 有被修改的文件时移除成功并保留它()
    {
        using var fixture = new Fixture();
        var installer = new Installation(fixture.Bundle);
        var root = fixture.Install(installer);
        var edited = Path.Combine(root, "engine", "data", "rules.txt");
        File.WriteAllText(edited, "我自己改的");

        OnUi(() =>
        {
            var window = new UninstallWindow(Path.GetDirectoryName(root));
            Assert.Equal(Screen.Confirm, window.CurrentScreen);
            Pump(window.Change());
            Assert.Equal(Screen.Removed, window.CurrentScreen);
            window.Close();
        });
        Assert.True(File.Exists(edited));
    }

    [Fact]
    public void 进度到达一百时切到已移除页()
    {
        using var fixture = new Fixture();
        var installer = new Installation(fixture.Bundle);
        var root = fixture.Install(installer);

        OnUi(() =>
        {
            var window = new UninstallWindow(Path.GetDirectoryName(root));
            window.PreviewProgress(new(38, "正在移除程序文件", "engine/data/rules.txt"));
            Assert.Equal(Screen.Removing, window.CurrentScreen);
            window.PreviewProgress(new(100, "已移除", root));
            Assert.Equal(Screen.Removed, window.CurrentScreen);
            window.Close();
        });
    }

    [Fact]
    public void 错误页可以展示原因()
    {
        using var fixture = new Fixture();
        var installer = new Installation(fixture.Bundle);
        var root = fixture.Install(installer);

        OnUi(() =>
        {
            var window = new UninstallWindow(Path.GetDirectoryName(root));
            window.PreviewError("这是一次测试错误");
            Assert.Equal(Screen.Error, window.CurrentScreen);
            window.Close();
        });
    }
}
