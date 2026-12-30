using System.Reflection;
using System.Text.Json;

namespace SiteLens.Setup;

public static class Product
{
    public const string Id = "top.feng-qiao.sitelens";
    public const string Folder = "SiteLens";
    public const string Entry = "sitelens.exe";
    public const string ReceiptName = ".sitelens-install.json";
    public const string UninstallerName = "uninstall.exe";
    public static string Version => typeof(Product).Assembly.GetName().Version!.ToString(3);
    public static Stream Asset(string name)
    {
        // 品牌图标随共享内核编译；Client.zip / Client.sha256 则由 Setup 项目生成并
        // 嵌入安装器主程序集。分别从两处查找，避免只查 Setup.Core 导致正式包启动失败。
        var core = typeof(Product).Assembly;
        var resource = core.GetManifestResourceStream(name)
            ?? Assembly.GetEntryAssembly()?.GetManifestResourceStream(name)
            ?? AppDomain.CurrentDomain.GetAssemblies()
                .Where(assembly => assembly != core && assembly != Assembly.GetEntryAssembly())
                .Select(assembly => assembly.GetManifestResourceStream(name))
                .FirstOrDefault(stream => stream is not null);
        return resource ?? throw new InvalidDataException("安装包资源不完整，请重新下载 SiteLens 安装器。");
    }
    public static string Platform => "Windows · x64";
}

public record Receipt(string ProductId, string Version, Dictionary<string, string> Hashes);
public record Step(int Percent, string Title, string Detail);
public record Result(string Directory, int Preserved, bool CleanupPending = false, bool SelfPending = false);
public enum Existing { New, Installed, Other, Modified, Incomplete, Newer }
public record Location(string Directory, Existing State, string? Version = null, string? Explanation = null);

// 安装清单（receipt）读写集中在一处：安装器写、卸载器读，两端必须用同一套校验，
// 否则卸载器会把清单里的路径当作可信输入。
public static class ReceiptStore
{
    public const int MaxEntries = 8192;
    private const long MaxBytes = 8192;

    public static string PathOf(string root) => Path.Combine(root, Product.ReceiptName);

    public static Receipt? Read(string root)
    {
        var path = PathOf(root);
        if (!File.Exists(path) || new FileInfo(path).Length > MaxBytes) return null;
        try
        {
            var receipt = Json.Read(File.ReadAllBytes(path));
            if (receipt?.ProductId != Product.Id || !Version.TryParse(receipt.Version, out _)) return null;
            if (receipt.Hashes is null || receipt.Hashes.Count == 0 || receipt.Hashes.Count > MaxEntries) return null;
            foreach (var (name, hash) in receipt.Hashes)
                if (!SafeName(name) || hash is not { Length: 64 } || !hash.All(Uri.IsHexDigit)) return null;
            return receipt;
        }
        catch (JsonException) { return null; }
    }

    // 清单里的键必须是可以安全拼进安装目录的相对路径：
    // 拒绝绝对路径、盘符、反斜杠与父目录跳转（防止被篡改的清单删到目录外）。
    public static bool SafeName(string name) =>
        !string.IsNullOrWhiteSpace(name) && !Path.IsPathRooted(name) &&
        !name.Contains('\\') && !name.Contains(':') &&
        name.Split('/').All(part => part.Length > 0 && part is not "." and not "..");
}
