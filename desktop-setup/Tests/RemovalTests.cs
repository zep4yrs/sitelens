using Xunit;

namespace SiteLens.Setup.Tests;

public class RemovalTests
{
    private static Installation Installer(Fixture fixture) => new(fixture.Bundle);

    [Fact]
    public void 安装后移除_清掉全部程序文件与清单()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        Assert.True(File.Exists(Path.Combine(root, "sitelens.exe")));
        Assert.True(File.Exists(ReceiptStore.PathOf(root)));

        var result = Removal.Remove(root, new Progress<Step>(_ => { }), CancellationToken.None);

        Assert.Equal(0, result.Preserved);
        Assert.False(Directory.Exists(root));
    }

    [Fact]
    public void 移除保留被修改的文件与所在目录()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        var edited = Path.Combine(root, "engine", "data", "rules.txt");
        File.WriteAllText(edited, "我自己改过的规则");

        var result = Removal.Remove(root, new Progress<Step>(_ => { }), CancellationToken.None);

        Assert.Equal(1, result.Preserved);
        Assert.True(File.Exists(edited), "被修改的文件必须保留");
        Assert.Equal("我自己改过的规则", File.ReadAllText(edited));
        Assert.False(File.Exists(Path.Combine(root, "sitelens.exe")));
        Assert.True(Directory.Exists(root), "还有保留文件时目录不能删");
        Assert.True(Directory.Exists(Path.GetDirectoryName(edited)!));
    }

    [Fact]
    public void 移除保留用户另放的文件与子目录()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        var mine = Path.Combine(root, "我的笔记");
        Directory.CreateDirectory(mine);
        File.WriteAllText(Path.Combine(mine, "scan.txt"), "另存内容");

        var result = Removal.Remove(root, new Progress<Step>(_ => { }), CancellationToken.None);

        Assert.Equal(0, result.Preserved);
        Assert.True(File.Exists(Path.Combine(mine, "scan.txt")));
        Assert.False(File.Exists(Path.Combine(root, "sitelens.exe")));
    }

    [Fact]
    public void 移除不会碰安装目录之外的文件()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        var container = Path.GetDirectoryName(root)!;
        var outside = Path.Combine(container, "outside.txt");
        File.WriteAllText(outside, "keep");

        Removal.Remove(root, new Progress<Step>(_ => { }), CancellationToken.None);

        Assert.True(File.Exists(outside));
    }

    [Fact]
    public void 清单缺失时不删任何东西()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        File.Delete(ReceiptStore.PathOf(root));

        Assert.Throws<InvalidDataException>(() =>
            Removal.Remove(root, new Progress<Step>(_ => { }), CancellationToken.None));
        Assert.True(File.Exists(Path.Combine(root, "sitelens.exe")), "没有清单时不得猜测式删除");
    }

    [Fact]
    public void 清单被篡改成越界路径时拒绝移除()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        var container = Path.GetDirectoryName(root)!;
        var victim = Path.Combine(container, "victim.txt");
        File.WriteAllText(victim, "重要内容");
        var receipt = File.ReadAllText(ReceiptStore.PathOf(root))
            .Replace("sitelens.exe", "../victim.txt");
        File.WriteAllText(ReceiptStore.PathOf(root), receipt);

        try { Removal.Remove(root, new Progress<Step>(_ => { }), CancellationToken.None); }
        catch (InvalidDataException) { }

        Assert.True(File.Exists(victim), "越界路径不得被删除");
    }

    [Fact]
    public void 目录里没有安装记录时报出明确错误()
    {
        using var fixture = new Fixture();
        var empty = Path.Combine(fixture.Root, "empty");
        Directory.CreateDirectory(Path.Combine(empty, Product.Folder));

        Assert.Equal(Existing.Other, Removal.Inspect(empty).State);
        var error = Assert.Throws<InvalidDataException>(() =>
            Removal.Remove(empty, new Progress<Step>(_ => { }), CancellationToken.None));
        Assert.Equal("此目录没有可用的安装记录。", error.Message);
    }

    [Fact]
    public void 安装目录不存在时明确报错()
    {
        using var fixture = new Fixture();
        var missing = Path.Combine(fixture.Root, "missing");

        var error = Assert.Throws<InvalidDataException>(() =>
            Removal.Remove(missing, new Progress<Step>(_ => { }), CancellationToken.None));
        Assert.Equal("原安装目录不存在。", error.Message);
    }

    [Fact]
    public void 移除后再次移除不会成功二次删除()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        Removal.Remove(root, new Progress<Step>(_ => { }), CancellationToken.None);

        Assert.Throws<InvalidDataException>(() =>
            Removal.Remove(root, new Progress<Step>(_ => { }), CancellationToken.None));
    }

    [Fact]
    public void 移除状态的检查结果可区分已安装与不可移除()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);

        Assert.Equal(Existing.Installed, Removal.Inspect(root).State);

        File.WriteAllText(Path.Combine(root, "sitelens.exe"), "tampered");
        Assert.Equal(Existing.Modified, Removal.Inspect(root).State);
    }

    [Fact]
    public void 移除真的删掉文件且不留暂存垃圾()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        var container = Path.GetDirectoryName(root)!;

        Removal.Remove(root, new Progress<Step>(_ => { }), CancellationToken.None);

        Assert.Empty(Directory.EnumerateDirectories(container, ".sitelens-*"));
        Assert.DoesNotContain(Directory.EnumerateFiles(container, "*", SearchOption.AllDirectories), f =>
            f.EndsWith("sitelens-engine.exe", StringComparison.Ordinal));
    }

    [Fact]
    public void 正在运行的卸载器自身保留待收尾()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        var self = Path.Combine(root, "uninstall.exe");
        File.WriteAllText(self, "self");
        // 把 uninstall.exe 记进清单，模拟真实安装（卸载器随包安装）
        var receipt = ReceiptStore.Read(root)!;
        receipt.Hashes["uninstall.exe"] = Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(self)));
        using (var stream = new FileStream(ReceiptStore.PathOf(root), FileMode.Create, FileAccess.Write))
            Json.Write(stream, receipt);

        var result = Removal.Remove(root, new Progress<Step>(_ => { }), CancellationToken.None, self);

        Assert.True(result.SelfPending);
        Assert.True(File.Exists(self), "运行中的卸载器不能被删除，交由退出后收尾");
        Assert.False(File.Exists(Path.Combine(root, "sitelens.exe")));
    }

    [Fact]
    public void 移除支持取消且不留下半成品()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        Assert.Throws<OperationCanceledException>(() =>
            Removal.Remove(root, new Progress<Step>(_ => { }), cancelled.Token));
        Assert.True(File.Exists(Path.Combine(root, "sitelens.exe")));
    }
}
