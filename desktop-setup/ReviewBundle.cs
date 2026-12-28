using System.IO.Compression;
using System.Security.Cryptography;

namespace SiteLens.Setup;

internal static class Product
{
    public const string Id = "top.feng-qiao.sitelens";
    public const string Folder = "SiteLens";
    public const string Entry = "sitelens.exe";
    public const string ReceiptName = ".sitelens-install.json";
    public static string Version => typeof(Product).Assembly.GetName().Version!.ToString(3);
    public static Stream Asset(string name) => typeof(Product).Assembly.GetManifestResourceStream(name)
        ?? throw new InvalidDataException("安装包资源不完整，请重新下载 SiteLens 安装器。");
    public static string Platform => "Windows · x64";
}

internal record Receipt(string ProductId, string Version, Dictionary<string, string> Hashes);
internal record Step(int Percent, string Title, string Detail);
internal record Result(string Directory, int Preserved, bool CleanupPending = false);
internal enum Existing { New, Installed, Other, Modified, Incomplete, Newer }
internal record Location(string Directory, Existing State, string? Version = null, string? Explanation = null);

internal sealed class ReviewBundle
{
    private const long MaxSize = 2L * 1024 * 1024 * 1024;
    private const int MaxFiles = 8192;
    private readonly Func<Stream> open;
    private readonly string digest;
    public IReadOnlyList<string> Files { get; }

    public ReviewBundle(Func<Stream> open, string digest)
    {
        this.open = open;
        this.digest = digest;
        using var raw = open();
        using var archive = new ZipArchive(raw, ZipArchiveMode.Read);
        Files = CheckEntries(archive).Files;
    }

    public static ReviewBundle Embedded()
    {
        using var reader = new StreamReader(Product.Asset("Client.sha256"));
        return new(() => Product.Asset("Client.zip"), reader.ReadToEnd().Trim());
    }

    public long Size
    {
        get
        {
            using var raw = open();
            using var archive = new ZipArchive(raw, ZipArchiveMode.Read);
            return CheckEntries(archive).Size;
        }
    }

    public bool MatchesInstalled(string file)
    {
        using var raw = open();
        using var archive = new ZipArchive(raw, ZipArchiveMode.Read);
        var expected = archive.GetEntry(Product.Entry)
            ?? throw new InvalidDataException("安装包缺少 SiteLens 启动程序。");
        using var original = expected.Open();
        using var current = File.OpenRead(file);
        return Convert.ToHexString(SHA256.HashData(current))
            .Equals(Convert.ToHexString(SHA256.HashData(original)), StringComparison.OrdinalIgnoreCase);
    }

    private static (List<string> Files, long Size) CheckEntries(ZipArchive archive)
    {
        if (archive.Entries.Count == 0 || archive.Entries.Count > MaxFiles)
            throw new InvalidDataException("客户端文件清单数量异常。");
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long total = 0;
        bool hasLauncher = false, hasEngine = false;
        foreach (var item in archive.Entries)
        {
            var name = item.FullName;
            if (string.IsNullOrWhiteSpace(name) || name.Contains('\\') || name.StartsWith('/') ||
                Path.IsPathRooted(name) || name.Contains(':'))
                throw new InvalidDataException("安装包包含非法文件路径。");
            var parts = name.Split('/');
            bool directoryEntry = name.EndsWith('/');
            if (parts.Any(p => p is ".." or ".") ||
                parts.Take(directoryEntry ? parts.Length - 1 : parts.Length).Any(p => p.Length == 0) ||
                !directoryEntry && parts[^1].Length == 0)
                throw new InvalidDataException("安装包路径越过了目标文件夹。");
            if (directoryEntry) continue;
            if (!names.Add(name) || ((item.ExternalAttributes >> 16) & 0xf000) == 0xa000 ||
                (item.ExternalAttributes & (int)FileAttributes.ReparsePoint) != 0 ||
                item.Length < 0 || item.Length > MaxSize - total)
                throw new InvalidDataException("安装包包含重复、链接或大小异常的文件。");
            total += item.Length;
            hasLauncher |= string.Equals(name, Product.Entry, StringComparison.OrdinalIgnoreCase);
            hasEngine |= string.Equals(name, "engine/sitelens-engine.exe", StringComparison.OrdinalIgnoreCase);
        }
        if (!hasLauncher || !hasEngine)
            throw new InvalidDataException("安装包缺少桌面程序或扫描引擎。");
        return (names.Order(StringComparer.OrdinalIgnoreCase).ToList(), total);
    }

    public Receipt Expand(string staging, IProgress<Step> progress, CancellationToken cancellation)
    {
        progress.Report(new(2, "正在校验安装包", "核对完整客户端的 SHA-256 摘要"));
        using var packed = open();
        cancellation.ThrowIfCancellationRequested();
        if (digest.Length != 64 || !Convert.ToHexString(SHA256.HashData(packed))
                .Equals(digest, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("安装包完整性校验失败，请重新下载后再安装。");
        packed.Position = 0;
        using var archive = new ZipArchive(packed, ZipArchiveMode.Read);
        var checkedEntries = CheckEntries(archive);
        long done = 0;
        var buffer = new byte[128 * 1024];
        var hashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in archive.Entries)
        {
            cancellation.ThrowIfCancellationRequested();
            if (item.FullName.EndsWith('/')) continue;
            var path = Path.Combine(staging, item.FullName.Replace('/', Path.DirectorySeparatorChar));
            var full = Path.GetFullPath(path);
            var root = Path.GetFullPath(staging) + Path.DirectorySeparatorChar;
            if (!full.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("安装包目标路径超出临时目录。");
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            using var input = item.Open();
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long wrote = 0;
            using (var output = new FileStream(full, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                int n;
                while ((n = input.Read(buffer, 0, buffer.Length)) > 0)
                {
                    cancellation.ThrowIfCancellationRequested();
                    if (n > item.Length - wrote) throw new InvalidDataException("解压长度与安装包清单不一致。");
                    hash.AppendData(buffer, 0, n);
                    output.Write(buffer, 0, n);
                    wrote += n;
                    done += n;
                    progress.Report(new(8 + (int)(done * 70 / Math.Max(1, checkedEntries.Size)), "正在展开客户端", item.FullName));
                }
                output.Flush(true);
            }
            var fingerprint = Convert.ToHexString(hash.GetHashAndReset());
            if (wrote != item.Length || Fingerprint(full) != fingerprint)
                throw new InvalidDataException("写入后的文件未通过完整性复核。");
            hashes.Add(item.FullName, fingerprint);
        }
        cancellation.ThrowIfCancellationRequested();
        var receipt = new Receipt(Product.Id, Product.Version, hashes);
        using var record = new FileStream(Path.Combine(staging, Product.ReceiptName), FileMode.CreateNew, FileAccess.Write, FileShare.None);
        System.Text.Json.JsonSerializer.Serialize(record, receipt);
        record.Flush(true);
        progress.Report(new(82, "客户端校验通过", "准备安装到目标文件夹"));
        return receipt;
    }

    public static string Fingerprint(string path)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Convert.ToHexString(SHA256.HashData(file));
    }
}
