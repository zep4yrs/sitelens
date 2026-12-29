using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using SiteLens.Setup;
using Location = SiteLens.Setup.Location;

namespace SiteLens.Uninstall;

internal enum Screen { Confirm, Removing, Removed, Error }

public partial class UninstallWindow : Window
{
    private readonly bool testMode;
    private readonly string executable;
    private readonly Bitmap originalLogo;
    private Screen screen;
    internal Screen CurrentScreen => screen;
    private CancellationTokenSource? cancel;
    private string parent = "";
    private Location location = null!;
    private bool committing;

    public UninstallWindow() : this(null) { }

    internal UninstallWindow(string? fixtureParent)
    {
        InitializeComponent();
        testMode = fixtureParent != null;
        executable = Environment.ProcessPath ?? "";
        using (var logo = Product.Asset("SiteLens.png")) originalLogo = new Bitmap(logo);
        Logo.Source = originalLogo;
        using (var icon = Product.Asset("SiteLens.ico")) Icon = new WindowIcon(icon);
        VersionLabel.Text = "v" + Product.Version;
        CloseBtn.Click += (_, _) => Close();
        MinBtn.Click += (_, _) => WindowState = WindowState.Minimized;
        Caption.PointerPressed += (_, e) =>
        {
            if (e.GetCurrentPoint(this).Properties.IsLeftButtonPressed && e.Source is Grid or StackPanel or Image or TextBlock)
                BeginMoveDrag(e);
        };
        KeyDown += (_, e) => { if (e.Key == Key.Escape) Close(); };
        Closing += (_, e) =>
        {
            if (cancel == null) return;
            if (!committing) cancel.Cancel();
            e.Cancel = true;
        };
        Closed += (_, _) => originalLogo.Dispose();
        Primary.Click += async (_, _) => await ApplyPrimary();
        Secondary.Click += (_, _) => Close();
        Artwork.MotionAllowed = false;
        parent = fixtureParent ?? Locate();
        Inspect();
    }

    // 安装位置来源：命令行参数 > 本程序所在目录（卸载器就装在安装目录里）> 注册表记录。
    private static string Locate()
    {
        var directory = Path.GetDirectoryName(Environment.ProcessPath ?? "") ?? "";
        if (File.Exists(ReceiptStore.PathOf(directory))) return Path.GetDirectoryName(directory) ?? "";
        return Path.GetDirectoryName(WindowsRegistration.FindInstallDirectory() ?? "") ?? "";
    }

    internal void Inspect()
    {
        try
        {
            location = Removal.Inspect(parent);
            Folder.Text = location.Directory;
            ToolTip.SetTip(Folder, location.Directory);
            CountLabel.Text = location.Version is null ? "" : "已安装版本 v" + location.Version;
            if (location.State is Existing.New or Existing.Other or Existing.Newer)
            { Present(Screen.Error, location.Explanation); return; }
            Present(Screen.Confirm);
        }
        catch (Exception e)
        {
            location = new(parent, Existing.Other);
            Folder.Text = parent;
            Present(Screen.Error, Message(e));
        }
    }

    private static string Message(Exception e) => e switch
    {
        UnauthorizedAccessException => "当前账户不能改动这个文件夹。请用管理员身份运行卸载程序。",
        InvalidDataException => e.Message,
        InvalidOperationException => e.Message,
        PathTooLongException => "路径过长。请手动清理该文件夹。",
        IOException io when io.Message.Any(c => c > 127) => io.Message,
        IOException => "文件可能被占用，请关闭正在使用的文件后重试。",
        _ => "无法完成本次移除。请检查安装目录后重试。"
    };

    internal void Present(Screen next, string? hint = null)
    {
        screen = next;
        var busy = next == Screen.Removing;
        ProgressPanel.IsVisible = busy;
        FolderPanel.IsVisible = !busy;
        Primary.IsVisible = !busy;
        Secondary.IsVisible = !busy;
        Arrow.IsVisible = next is Screen.Confirm or Screen.Removed;
        Artwork.SetState(busy, next == Screen.Removed);
        FolderHeading.Text = next switch
        {
            Screen.Removed or Screen.Error => "原安装位置",
            _ => "将要移除的程序位置",
        };
        CountLabel.IsVisible = next == Screen.Confirm;
        BottomHint.Text = hint ?? "移除只删除安装清单内未被修改的程序文件。";
        Footnote.Text = "个人设置与扫描记录位于 %APPDATA%\\SiteLens-Wails，不会被移除。";
        Secondary.Content = next == Screen.Removed ? "关闭" : "取消";
        switch (next)
        {
            case Screen.Confirm:
                Heading.Text = "移除 SiteLens";
                Intro.Text = "将移除程序文件并清理快捷方式。\n被修改过的文件会原样保留。";
                PrimaryText.Text = "确认移除";
                if (location.State == Existing.Modified)
                    Footnote.Text = "这份安装里的文件被修改过，修改过的文件不会被删除。";
                break;
            case Screen.Removing:
                Heading.Text = "正在移除";
                Intro.Text = "正在核对文件内容，未修改的程序文件会被移除。\n你另存的内容会留在原处。";
                BottomHint.Text = "操作完成前，请保持卸载程序打开。";
                SetProgress(new(0, "正在准备", location.Directory));
                break;
            case Screen.Removed:
                Heading.Text = "SiteLens 已移除";
                Intro.Text = "已清理安装清单内的程序文件。\n个人设置与扫描记录仍然保留。";
                PrimaryText.Text = "完成";
                BottomHint.Text = hint ?? "相关用户数据未被移除。";
                break;
            case Screen.Error:
                Heading.Text = "无法继续移除";
                Intro.Text = hint ?? "请确认安装位置是否可用。";
                PrimaryText.Text = "重新检查";
                Secondary.IsVisible = true;
                Secondary.Content = "关闭";
                Footnote.Text = "没有文件被移除。";
                BottomHint.Text = "操作未完成";
                break;
        }
        UpdatePrimary();
    }

    private void UpdatePrimary() => Primary.IsEnabled = screen is Screen.Confirm or Screen.Removed or Screen.Error;

    // 预览/测试用：直接把界面切到某个状态，不触发真实文件操作。
    internal void PreviewProgress(Step step)
    {
        if (step.Percent >= 100) Present(Screen.Removed, null);
        else { Present(Screen.Removing); SetProgress(step); }
    }

    internal void PreviewError(string hint) => Present(Screen.Error, hint);

    // 预览用：Windows 截图里显示真实的安装路径（无头环境跑在 Linux 上，目录是临时路径）。
    internal void PreviewPath(string display) => Folder.Text = display;

    internal void SetProgress(Step step)
    {
        committing = step.Percent >= 88;
        Secondary.IsEnabled = !committing;
        StepLabel.Text = step.Title;
        StepDetail.Text = step.Detail;
        Percent.Text = step.Percent + "%";
        Meter.Value = step.Percent;
    }

    private async Task ApplyPrimary()
    {
        switch (screen)
        {
            case Screen.Confirm: await Change(); break;
            case Screen.Removed: Close(); break;
            case Screen.Error: Inspect(); break;
        }
    }

    internal async Task Change()
    {
        if (cancel != null) return;
        if (location.State is Existing.New or Existing.Other or Existing.Newer)
        {
            Present(Screen.Error, location.Explanation ?? "这个位置没有可移除的安装。");
            return;
        }
        cancel = new CancellationTokenSource();
        var current = cancel;
        var progress = new Progress<Step>(step => { if (cancel == current) SetProgress(step); });
        Present(Screen.Removing);
        try
        {
            if (!testMode) DesktopSession.StopClients();
            var result = await Task.Run(() => Removal.Remove(parent, progress, current.Token,
                testMode ? null : executable));
            if (!testMode)
            {
                WindowsRegistration.Unregister();
                if (result.SelfPending) SelfDelete.Schedule(result.Directory, executable, out _);
            }
            var info = result.Preserved > 0 ? $"已保留 {result.Preserved} 个被修改的文件。" : null;
            Present(Screen.Removed, info);
        }
        catch (OperationCanceledException) { Inspect(); }
        catch (Exception ex) { Present(Screen.Error, Message(ex)); }
        finally
        {
            cancel = null;
            current.Dispose();
            committing = false;
        }
    }
}
