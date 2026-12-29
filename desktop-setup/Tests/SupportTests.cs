using Xunit;

namespace SiteLens.Setup.Tests;

public class SupportTests
{
    [Fact]
    public void 自删除脚本引用卸载器路径与安装目录()
    {
        var script = SelfDelete.Script(@"C:\Program Files\SiteLens", @"C:\Program Files\SiteLens\uninstall.exe");

        Assert.Contains(@"Remove-Item -LiteralPath 'C:\Program Files\SiteLens\uninstall.exe'", script);
        Assert.Contains(@"$root='C:\Program Files\SiteLens'", script);
        Assert.Contains("Start-Sleep", script);
    }

    [Fact]
    public void 自删除脚本转义单引号避免注入()
    {
        var script = SelfDelete.Script(@"C:\it's here", @"C:\it's here\uninstall.exe");

        Assert.Contains(@"'C:\it''s here'", script);
    }

    [Theory]
    [InlineData("sitelens.exe", true)]
    [InlineData("engine/sitelens-engine.exe", true)]
    [InlineData("../escape.txt", false)]
    [InlineData("engine/../../escape.txt", false)]
    [InlineData("/etc/passwd", false)]
    [InlineData(@"C:\Windows\system.ini", false)]
    [InlineData(@"engine\sitelens-engine.exe", false)]
    [InlineData("./sitelens.exe", false)]
    [InlineData("", false)]
    public void 清单路径只接受安装目录内的相对路径(string name, bool expected)
    {
        Assert.Equal(expected, ReceiptStore.SafeName(name));
    }

    [Fact]
    public void 清单读取拒绝伪造的产品标识()
    {
        using var fixture = new Fixture();
        var installer = new Installation(fixture.Bundle);
        var root = fixture.Install(installer);

        var receipt = File.ReadAllText(ReceiptStore.PathOf(root)).Replace(Product.Id, "top.feng-qiao.other");
        File.WriteAllText(ReceiptStore.PathOf(root), receipt);

        Assert.Null(ReceiptStore.Read(root));
    }

    [Fact]
    public void 清单读取拒绝非十六进制摘要()
    {
        using var fixture = new Fixture();
        var installer = new Installation(fixture.Bundle);
        var root = fixture.Install(installer);

        var receipt = File.ReadAllText(ReceiptStore.PathOf(root));
        var first = ReceiptStore.Read(root)!.Hashes.Values.First();
        File.WriteAllText(ReceiptStore.PathOf(root), receipt.Replace(first, new string('z', 64)));

        Assert.Null(ReceiptStore.Read(root));
    }

    [Fact]
    public void 清单读取拒绝超大文件()
    {
        using var fixture = new Fixture();
        var installer = new Installation(fixture.Bundle);
        var root = fixture.Install(installer);
        File.WriteAllText(ReceiptStore.PathOf(root), new string('x', 32 * 1024));

        Assert.Null(ReceiptStore.Read(root));
    }

    [Fact]
    public void 安装包摘要不符时拒绝解包()
    {
        using var fixture = new Fixture();
        var archive = fixture.ArchiveBytes;
        var broken = new ReviewBundle(() => new MemoryStream(archive, writable: false), new string('0', 64));
        var staging = Path.Combine(fixture.Root, "staging");
        Directory.CreateDirectory(staging);

        var error = Assert.Throws<InvalidDataException>(() =>
            broken.Expand(staging, new Progress<Step>(_ => { }), CancellationToken.None));
        Assert.Contains("完整性校验失败", error.Message);
        Assert.Empty(Directory.EnumerateFiles(staging, "*", SearchOption.AllDirectories));
    }

    [Fact]
    public void 安装包缺少引擎时拒绝读取()
    {
        var archive = Fixture.BuildZip(("sitelens.exe", "launcher"));

        var error = Assert.Throws<InvalidDataException>(() =>
            new ReviewBundle(() => new MemoryStream(archive, writable: false),
                Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(archive))));
        Assert.Contains("缺少桌面程序或扫描引擎", error.Message);
    }

    [Fact]
    public void 安装包路径越界时拒绝读取()
    {
        var archive = Fixture.BuildZip(("sitelens.exe", "a"), ("engine/sitelens-engine.exe", "b"),
            ("../../escape.txt", "bad"));

        var error = Assert.Throws<InvalidDataException>(() =>
            new ReviewBundle(() => new MemoryStream(archive, writable: false), new string('0', 64)));
        Assert.Contains("越过", error.Message);
    }
}
