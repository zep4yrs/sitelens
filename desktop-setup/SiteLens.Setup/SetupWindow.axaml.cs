using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform.Storage;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace SiteLens.Setup;

internal enum Screen { Choose, Notice, Installed, ConfirmRemove, Installing, Removing, Complete, Removed, Error }

public partial class SetupWindow : Window
{
    private readonly ReviewBundle bundle;
    private readonly Installation installer;
    private readonly bool isMac;
    private readonly bool testMode;
    private readonly Bitmap originalLogo;
    private Screen screen;
    internal Screen CurrentScreen => screen;
    private CancellationTokenSource? cancel;
    private string parent;
    private Location location = null!;
    private bool committing;
    private long bytes;
    private bool holdClose;
    private static string StateFile => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SiteLens", "Setup", "location.txt");
    private static string DefaultParent => Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);

    public SetupWindow() : this(null, OperatingSystem.IsMacOS()) { }

    internal SetupWindow(string? fixtureParent, bool mac)
    {
        InitializeComponent();
        testMode = fixtureParent != null;
        isMac = mac;
        WinControls.IsVisible = !isMac;
        MacControls.IsVisible = isMac;
        if (isMac)
        {
            Wordmark.HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Center;
            Wordmark.Margin = new Thickness(-55,0,0,0);
        }
        Title = "SiteLens " + Product.Version + " · 安装程序";
        using (var logo = Product.Asset("SiteLens.png")) originalLogo = new Bitmap(logo);
        Logo.Source = originalLogo;
        using (var icon = Product.Asset("SiteLens.ico")) Icon = new WindowIcon(icon);
        VersionLabel.Text = "v" + Product.Version;
        Edition.Text = "桌面客户端    /    " + Product.Platform;
        CloseBtn.Click += (_,_) => Close();
        MacClose.Click += (_,_) => Close();
        MinBtn.Click += (_,_) => WindowState = WindowState.Minimized;
        MacMin.Click += (_,_) => WindowState = WindowState.Minimized;
        Caption.PointerPressed += (_,e) =>
        {
            if (e.GetCurrentPoint(this).Properties.IsLeftButtonPressed && e.Source is Grid or StackPanel or Image or TextBlock)
                BeginMoveDrag(e);
        };
        KeyDown += (_,e) =>
        {
            if(e.Key!=Key.Escape) return;
            e.Handled=true;
            if (screen is Screen.Notice or Screen.ConfirmRemove or Screen.Error) InspectFolder();
            else Close();
        };
        Closing += (_,e) =>
        {
            if(cancel==null) return;
            holdClose = true;
            if (!committing) cancel.Cancel();
            e.Cancel = true;
        };
        Closed += (_,_) => originalLogo.Dispose();
        Consent.IsCheckedChanged += (_,_) => { if (screen==Screen.Choose) UpdatePrimary(); };
        ShowNotice.Click += (_,_) => Present(Screen.Notice);
        Browse.Click += async (_,_) => await ChooseFolder();
        Primary.Click += async (_,_) => await ApplyPrimary();
        Secondary.Click += async (_,_) => await ApplySecondary();
        RemoveBtn.Click += (_,_) => Present(Screen.ConfirmRemove);
        parent = fixtureParent ?? LastLocation();
        Artwork.MotionAllowed = MotionPreference.Enabled();
        try
        {
            bundle = ReviewBundle.Embedded();
            installer = new(bundle);
            bytes = bundle.Size;
            InspectFolder();
        }
        catch (Exception ex)
        {
            Primary.IsVisible = false;
            Browse.IsVisible = false;
            Heading.Text = "安装包无法读取";
            Intro.Text = "客户端载荷缺失或完整性清单损坏。请重新获取完整的安装程序。";
            Agreement.IsVisible = false;
            FolderPanel.IsVisible = false;
            BottomHint.IsVisible = true;
            BottomHint.Text = Message(ex);
            Secondary.Content = "关闭";
            bundle = null!; installer = null!;
        }
    }

    private static string LastLocation()
    {
        try
        {
            var file = new FileInfo(StateFile);
            if(file is { Exists:true, Length:<4096 } && file.LinkTarget == null)
            {
                var selected = File.ReadAllText(file.FullName);
                if (Path.IsPathFullyQualified(selected) && !selected.StartsWith(@"\\",StringComparison.Ordinal)
                    && Directory.Exists(selected)) return selected;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { }
        try
        {
            var install = WindowsRegistration.FindInstallDirectory();
            if (!string.IsNullOrWhiteSpace(install) && Directory.Exists(install))
                return Path.GetDirectoryName(install)!;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { }
        return DefaultParent;
    }

    private bool RecordLocation(bool remove)
    {
        if (testMode) return true;
        try
        {
            if (remove)
            {
                if (File.Exists(StateFile) && File.ReadAllText(StateFile)==parent) File.Delete(StateFile);
            }
            else
            {
                Directory.CreateDirectory(Path.GetDirectoryName(StateFile)!);
                var temp = StateFile + "." + Guid.NewGuid().ToString("N");
                try { File.WriteAllText(temp,parent); File.Move(temp,StateFile,true); }
                finally { if(File.Exists(temp)) File.Delete(temp); }
            }
            return true;
        }
        catch(Exception ex) when(ex is IOException or UnauthorizedAccessException) { return false; }
    }

    internal void InspectFolder()
    {
        try
        {
            location = installer.Inspect(parent);
            Folder.Text = location.Directory;
            Folder.CaretIndex = Folder.Text.Length;
            ToolTip.SetTip(Folder, location.Directory);
            var free = Installation.DiskSpace(parent);
            SpaceLabel.Text = $"需要 {Math.Max(1,Math.Ceiling(bytes/1024.0)):N0} KB" +
                (free.HasValue ? $"     可用 {free.Value/1073741824.0:0.#} GB" : "");
            if(location.State is Existing.Other or Existing.Newer)
                Present(Screen.Error,location.Explanation);
            else Present(location.State==Existing.New ? Screen.Choose : Screen.Installed);
        }
        catch(Exception e)
        {
            location = new(parent,Existing.Other);
            Folder.Text = parent; SpaceLabel.Text = "";
            Present(Screen.Error,Message(e));
        }
    }

    private async Task ChooseFolder()
    {
        try
        {
            var selected = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
            {
                Title = "选择 SiteLens 所在的文件夹", AllowMultiple = false,
                SuggestedStartLocation = Directory.Exists(parent)
                    ? await StorageProvider.TryGetFolderFromPathAsync(parent) : null
            });
            if(selected.Count!=1) return;
            var path = selected[0].TryGetLocalPath();
            if (string.IsNullOrEmpty(path)) { Present(Screen.Error,"请选择可在这台设备上直接访问的文件夹。"); return; }
            parent = Path.GetDirectoryName(Installation.Resolve(path))!;
            InspectFolder();
        }
        catch(Exception e) { Present(Screen.Error,Message(e)); }
    }

    private void UpdatePrimary()
    {
        Primary.IsEnabled = screen != Screen.Choose || Consent.IsChecked==true;
        if (screen==Screen.Installed && location.State == Existing.Modified) Primary.IsEnabled=false;
        Primary.Opacity = Primary.IsEnabled ? 1 : .58;
    }

    private static string Message(Exception e) => e switch
    {
        UnauthorizedAccessException => "当前账户不能写入这个文件夹。请选择个人目录或其他可写的位置。",
        InvalidDataException => e.Message,
        InvalidOperationException => e.Message,
        PathTooLongException => "路径过长。请选择层级更少的文件夹。",
        IOException io when io.Message.Any(c => c>127) => io.Message,
        IOException => "文件可能被占用或磁盘空间不足。请关闭正在使用的文件后重试。",
        _ => "无法完成本次操作。请检查安装包和文件夹后重试。"
    };

    internal void Present(Screen next, string? hint = null)
    {
        screen = next;
        bool busy = next is Screen.Installing or Screen.Removing;
        bool legal = next == Screen.Notice;
        BodyPanel.IsVisible = !legal;
        NoticePanel.IsVisible = legal;
        ProgressPanel.IsVisible = busy;
        FolderPanel.IsVisible = !busy;
        Browse.IsVisible = next is Screen.Choose or Screen.Installed or Screen.Error;
        Agreement.IsVisible = next==Screen.Choose;
        BottomHint.IsVisible = !Agreement.IsVisible;
        RemoveBtn.IsVisible = next==Screen.Installed &&
            (location.State is Existing.Installed or Existing.Modified);
        Secondary.IsVisible = next != Screen.Removed;
        Secondary.IsEnabled = true;
        Primary.IsVisible = !busy;
        Primary.Classes.Set("destructive",next==Screen.ConfirmRemove);
        Arrow.IsVisible = next is Screen.Choose or Screen.Installed or Screen.Complete;
        FolderHeading.Text = next switch
        {
            Screen.Removed => "原安装位置", Screen.Complete or Screen.Installed => "文件位置",
        Screen.ConfirmRemove => "将要移除的程序位置", _ => "安装位置"
        };
        Artwork.SetState(busy,next==Screen.Complete || next==Screen.Removed);
        SpaceLabel.IsVisible=next is Screen.Installed or Screen.Choose;
        Footnote.Foreground = Brush.Parse("#546B87");
        Footnote.Text = "程序文件安装在所选目录；扫描记录与个人设置保留在用户数据目录。";
        BottomHint.Text = hint ?? "";
        Secondary.Content = "取消";
        switch(next)
        {
            case Screen.Choose:
                Heading.Text = "安装 SiteLens";
                Intro.Text = "完整桌面客户端与扫描引擎一起安装。\n安装器会先校验文件，再写入程序目录。";
                PrimaryText.Text = "开始安装";
                break;
            case Screen.Notice:
                BottomHint.Text = "SiteLens 桌面客户端安装与用户数据说明";
                PrimaryText.Text = "同意并返回"; Secondary.Content = "返回";
                break;
            case Screen.Installed:
                var older = location.Version!=Product.Version;
                Heading.Text = location.State==Existing.Incomplete ? "需要补齐文件" : older?"发现已有版本":"SiteLens 已安装";
                Intro.Text = location.State==Existing.Modified ? "检测到你修改过安装目录中的程序文件。\n为保留本地内容，已暂停覆盖写入。"
                    : location.State==Existing.Incomplete ? "部分已安装的文件缺失。\n修复将从当前安装包中重新提取文件。"
                    : older ? $"SiteLens v{location.Version} 已安装。\n可在原位置更新到 v{Product.Version}。"
                    : "SiteLens 已就绪。可以启动客户端，\n也可以用这份安装器来修复或移除。";
                Footnote.Text = location.Explanation ?? "只更新安装清单内的程序文件；用户数据不在安装目录中。";
                BottomHint.Text = "当前版本   v" + location.Version;
                PrimaryText.Text = older ? "更新" : location.State==Existing.Installed ? "启动 SiteLens" : "修复";
                Secondary.Content = location.State is Existing.Modified or Existing.Incomplete ? "关闭" : "修复";
                Secondary.IsVisible = !older || location.State is Existing.Modified or Existing.Incomplete;
                if (location.State==Existing.Modified) Primary.IsVisible=false;
                break;
            case Screen.Installing:
            case Screen.Removing:
                Heading.Text = next==Screen.Installing ? "正在安装" : "正在移除";
                Intro.Text = next==Screen.Installing ? "正在本机核对内置文件，完成后会再次检查写入内容。" : "正在检查文件是否被修改。你另存的内容会留在原处。";
                BottomHint.Text = "操作完成前，请保持安装器打开。";
                SetProgress(new(0,"正在准备",location.Directory));
                break;
            case Screen.ConfirmRemove:
                Heading.Text = "移除 SiteLens？";
                Intro.Text = "将移除这份安装包写入且未被修改的程序文件。\n个人设置、扫描记录和其他文件会保留。";
                Footnote.Text = "用户数据位于 %APPDATA%\\SiteLens-Wails，不会随程序卸载。";
                PrimaryText.Text = "确认移除";
                BottomHint.Text = "程序目录内被修改的文件会保留。";
                break;
            case Screen.Complete:
                Heading.Text = "安装完成";
                Intro.Text = "SiteLens 已安装到本机。\n现在可以启动桌面客户端开始使用。";
                PrimaryText.Text = "启动 SiteLens"; Secondary.Content = "完成";
                Footnote.Text = "开始菜单中已创建 SiteLens 快捷方式。";
                BottomHint.Text = hint ?? "程序文件已通过完整性校验。";
                break;
            case Screen.Removed:
                Heading.Text = "SiteLens 已移除";
                Intro.Text = "已清理本次安装中未修改的程序文件。\n个人设置与扫描记录仍保留。";
                PrimaryText.Text = "完成"; Footnote.Text = hint ?? "你的个人文件未被移除。";
                break;
            case Screen.Error:
                Heading.Text = "暂时无法继续";
                Intro.Text = hint ?? "请确认安装位置是否可用。";
                PrimaryText.Text = "重新检查"; Secondary.Content = "关闭";
                Footnote.Text = "你可更改位置后重试。";
                BottomHint.Text = "操作未完成"; break;
        }
        UpdatePrimary();
    }

    internal void SetProgress(Step step)
    {
        committing = step.Percent>=88;
        Secondary.IsEnabled=!committing;
        StepLabel.Text=step.Title; StepDetail.Text=step.Detail;
        Percent.Text=step.Percent+"%"; Meter.Value=step.Percent;
    }

    private async Task ApplyPrimary()
    {
        if (cancel != null) return;
        switch (screen)
        {
            case Screen.Choose when Consent.IsChecked==true: await Change(false); break;
            case Screen.Notice: Consent.IsChecked=true; InspectFolder(); break;
            case Screen.Installed when location.State==Existing.Installed && location.Version==Product.Version:
            case Screen.Complete: OpenReport(); break;
            case Screen.Installed when location.State!=Existing.Modified: await Change(false); break;
            case Screen.ConfirmRemove: await Change(true); break;
            case Screen.Error: InspectFolder(); break;
            case Screen.Removed: Close(); break;
        }
    }
    private async Task ApplySecondary()
    {
        if(cancel!=null)
        {
            if(!committing) cancel.Cancel();
            return;
        }
        if(screen is Screen.Notice or Screen.ConfirmRemove) InspectFolder();
        else if(screen==Screen.Installed && location.State==Existing.Installed) await Change(false);
        else Close();
    }

    internal async Task Change(bool remove)
    {
        if(cancel!=null) return;
        if (!testMode && WindowsRegistration.ClientRunning())
        {
            Present(Screen.Error, "SiteLens 仍在运行。请先退出客户端并确认扫描结果已保存，然后重试。");
            return;
        }
        cancel=new CancellationTokenSource();
        var current=cancel;
        var progress = new Progress<Step>(step => { if(cancel==current) SetProgress(step); });
        Present(remove?Screen.Removing:Screen.Installing);
        try
        {
            var change = await Task.Run(()=> remove ? Removal.Remove(parent, progress, current.Token, null)
                : installer.Install(parent, progress, current.Token));
            if (!testMode)
            {
                if (remove) WindowsRegistration.Unregister();
                else WindowsRegistration.Register(change.Directory, Product.Version);
            }
            var information = !RecordLocation(remove) ? "未能保存位置记录。下次请手动选择此文件夹。"
                : change.CleanupPending ? "文件已处理，有临时文件正在使用。"
                : change.Preserved>0 ? $"已保留 {change.Preserved} 个被修改的文件。" : null;
            Present(remove?Screen.Removed:Screen.Complete,information);
        }
        catch (OperationCanceledException) { InspectFolder(); }
        catch (Exception ex) { Present(Screen.Error,Message(ex)); }
        finally
        {
            cancel=null;current.Dispose();committing=false;
            if(holdClose) Close();
        }
    }

    private void OpenReport()
    {
        if(testMode) return;
        try
        {
            if (installer.Inspect(parent).State!=Existing.Installed) { InspectFolder(); return; }
            var file = Path.Combine(Installation.Resolve(parent), Product.Entry);
            if (!bundle.MatchesInstalled(file)) { Present(Screen.Error,"SiteLens 启动文件与安装记录不一致。请先保留本地副本或重新检查安装位置。"); return; }
            Process.Start(new ProcessStartInfo(file){UseShellExecute=true});
            Close();
        }
        catch(Exception) { Present(Screen.Error,"无法启动 SiteLens。请在安装目录中双击 sitelens.exe。"); }
    }
}

internal static class MotionPreference
{
    [DllImport("user32.dll", SetLastError=true)]
    private static extern bool SystemParametersInfo(uint action, uint param, out int value, uint flags);
    public static bool Enabled() => !OperatingSystem.IsWindows() ||
        !SystemParametersInfo(0x1042,0,out int animate,0) || animate!=0;
}
