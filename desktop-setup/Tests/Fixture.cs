using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace SiteLens.Setup.Tests;

// 测试用安装包：生成一个最小的客户端 ZIP（启动器 + 引擎），
// 和真实安装器一样带 SHA-256 摘要，供 ReviewBundle 走完整校验路径。
internal sealed class Fixture : IDisposable
{
    public string Root { get; }
    public ReviewBundle Bundle { get; }
    private readonly byte[] archive;

    public Fixture(params (string Name, string Content)[] extra)
    {
        Root = Path.Combine(Path.GetTempPath(), "sitelens-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Root);
        var entries = new List<(string, string)>
        {
            ("sitelens.exe", "launcher"),
            ("engine/sitelens-engine.exe", "engine"),
            ("engine/data/rules.txt", "rules"),
            ("assets/icon.png", "png"),
        };
        entries.AddRange(extra);
        archive = Build(entries);
        var open = new MemoryStream(archive, writable: false);
        var digest = Convert.ToHexString(SHA256.HashData(archive));
        Bundle = new ReviewBundle(() => new MemoryStream(archive, writable: false), digest);
        _ = open;
    }

    public byte[] ArchiveBytes => archive;

    internal static byte[] BuildZip(params (string Name, string Content)[] entries) => Build(entries);

    private static byte[] Build(IEnumerable<(string Name, string Content)> entries)
    {
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, content) in entries)
            {
                var entry = zip.CreateEntry(name);
                using var stream = entry.Open();
                stream.Write(Encoding.UTF8.GetBytes(content));
            }
        }
        return buffer.ToArray();
    }

    public string Parent => Root;

    public string Install(Installation installation, string? parent = null)
        => installation.Install(parent ?? Root, new Progress<Step>(_ => { }), CancellationToken.None).Directory;

    public void Dispose()
    {
        try { Directory.Delete(Root, recursive: true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
