using Xunit;

namespace SiteLens.Setup.Tests;

public class InstallationTests
{
    private static Installation Installer(Fixture fixture) => new(fixture.Bundle);
    private static IProgress<Step> Quiet => new Progress<Step>(_ => { });

    [Fact]
    public void 首次安装写入全部文件与清单()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);

        foreach (var name in fixture.Bundle.Files)
            Assert.True(File.Exists(Path.Combine(root, name.Replace('/', Path.DirectorySeparatorChar))), name);
        var receipt = ReceiptStore.Read(root);
        Assert.NotNull(receipt);
        Assert.Equal(Product.Id, receipt!.ProductId);
        Assert.Equal(Product.Version, receipt.Version);
        Assert.Equal(fixture.Bundle.Files.Count, receipt.Hashes.Count);
        Assert.Equal(Existing.Installed, installer.Inspect(root).State);
    }

    [Fact]
    public void 同版本重复安装视为修复且内容一致()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        var before = File.ReadAllText(Path.Combine(root, "sitelens.exe"));

        installer.Install(root, Quiet, CancellationToken.None);

        Assert.Equal(before, File.ReadAllText(Path.Combine(root, "sitelens.exe")));
        Assert.Equal(Existing.Installed, installer.Inspect(root).State);
    }

    [Fact]
    public void 缺少文件时判定为待修复()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        File.Delete(Path.Combine(root, "assets", "icon.png"));

        Assert.Equal(Existing.Incomplete, installer.Inspect(root).State);

        installer.Install(root, Quiet, CancellationToken.None);
        Assert.Equal(Existing.Installed, installer.Inspect(root).State);
    }

    [Fact]
    public void 本地文件被修改时安装拒绝覆盖()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        var entry = Path.Combine(root, "sitelens.exe");
        File.WriteAllText(entry, "本地改动");

        Assert.Equal(Existing.Modified, installer.Inspect(root).State);
        Assert.Throws<InvalidDataException>(() => installer.Install(root, Quiet, CancellationToken.None));
        Assert.Equal("本地改动", File.ReadAllText(entry));
    }

    [Fact]
    public void 非SiteLens目录被拒绝()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var container = Path.Combine(fixture.Root, "other");
        var root = Installation.Resolve(container);
        Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "notes.txt"), "x");

        Assert.Equal(Existing.Other, installer.Inspect(container).State);
        Assert.Throws<InvalidDataException>(() => installer.Install(container, Quiet, CancellationToken.None));
    }

    [Fact]
    public void 安装清单的摘要必须与包内文件一致()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        var receipt = ReceiptStore.Read(root)!;
        foreach (var name in fixture.Bundle.Files)
            Assert.Equal(receipt.Hashes[name],
                ReviewBundle.Fingerprint(Path.Combine(root, name.Replace('/', Path.DirectorySeparatorChar))));
    }

    [Fact]
    public void 安装与移除可以连续进行()
    {
        using var fixture = new Fixture();
        var installer = Installer(fixture);
        var root = fixture.Install(installer);
        Assert.Equal(Existing.Installed, Removal.Inspect(root).State);

        Removal.Remove(root, Quiet, CancellationToken.None);
        Assert.Equal(Existing.New, installer.Inspect(root).State);

        var again = installer.Install(root, Quiet, CancellationToken.None);
        Assert.Equal(Existing.Installed, installer.Inspect(again.Directory).State);
    }

    [Fact]
    public void 安装中途失败会回滚已移动的文件()
    {
        using var fixture = new Fixture();
        var installer = new Installation(fixture.Bundle)
        {
            AfterMoveForTests = count => { if (count == 2) throw new IOException("模拟中断"); }
        };
        var root = Installation.Resolve(fixture.Root);

        Assert.Throws<IOException>(() => installer.Install(fixture.Root, Quiet, CancellationToken.None));
        Assert.False(Directory.Exists(Path.Combine(root, "sitelens.exe")));
        Assert.Equal(Existing.New, installer.Inspect(fixture.Root).State);
    }
}
