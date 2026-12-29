namespace SiteLens.Setup;

// 卸载内核：只依据安装清单（receipt）移除「内容未改变」的程序文件。
// 界面（安装器的移除页 / 独立 uninstall.exe）都走这里，保证两条入口行为一致。
public sealed class Removal
{
    public const string ReceiptNotFound = "这里没有可移除的安装记录。";

    public static Location Inspect(string parent)
    {
        var root = Installation.Resolve(parent);
        PathGuard.Check(root);
        if (!Directory.Exists(root)) return new(root, Existing.New);
        var receipt = ReceiptStore.Read(root);
        if (receipt is null)
            // 清单缺失或损坏：只当作「不是我们的目录」，不做猜测式删除。
            return new(root, Existing.Other, null, "此目录没有可用的安装记录。");
        if (Version.Parse(receipt.Version) > Version.Parse(Product.Version))
            return new(root, Existing.Newer, receipt.Version, "此位置是更新版本的安装。请使用对应版本的卸载程序。");
        var missing = 0;
        var modified = 0;
        foreach (var (name, hash) in receipt.Hashes)
        {
            if (!PathGuard.CheckEntry(root, name)) { modified++; continue; }
            var file = Path.Combine(root, name.Replace('/', Path.DirectorySeparatorChar));
            if (!File.Exists(file)) { missing++; continue; }
            if (!string.Equals(ReviewBundle.Fingerprint(file), hash, StringComparison.OrdinalIgnoreCase)) modified++;
        }
        if (missing == receipt.Hashes.Count)
            return new(root, Existing.Other, receipt.Version, "安装目录里已经没有可移除的程序文件。");
        if (modified > 0)
            return new(root, Existing.Modified, receipt.Version, "安装目录中有内容被修改，这些文件会被保留。");
        return new(root, Existing.Installed, receipt.Version);
    }

    public static Result Remove(string parent, IProgress<Step> progress, CancellationToken token)
        => Remove(parent, progress, token, executable: null);

    // executable：正在运行的卸载器路径。它无法在自己运行时被删除，
    // 所以保留在盘上由调用方收尾（SelfDelete 在进程退出后删除），其余文件立即删除。
    public static Result Remove(string parent, IProgress<Step> progress, CancellationToken token, string? executable)
    {
        token.ThrowIfCancellationRequested();
        var root = Installation.Resolve(parent);
        PathGuard.Check(root);
        if (!Directory.Exists(root)) throw new InvalidDataException("原安装目录不存在。");
        PathGuard.Check(Path.GetDirectoryName(root)!);
        var state = Inspect(parent);
        if (state.State == Existing.New) throw new InvalidDataException(ReceiptNotFound);
        if (state.State is Existing.Newer or Existing.Other) throw new InvalidDataException(state.Explanation);

        progress.Report(new(12, "核对安装记录", "读取 " + Product.ReceiptName));
        var receipt = ReceiptStore.Read(root)
            ?? throw new InvalidDataException("安装记录已变更，请重新检查。");
        token.ThrowIfCancellationRequested();

        var names = receipt.Hashes.Keys.OrderByDescending(n => n.Length).ToList();
        var removed = 0;
        var preserved = 0;
        var self = executable is null ? null : Path.GetFullPath(executable);
        var deleted = new List<string>();
        try
        {
            for (var i = 0; i < names.Count; i++)
            {
                token.ThrowIfCancellationRequested();
                var name = names[i];
                if (!PathGuard.CheckEntry(root, name)) { preserved++; continue; }
                var file = Path.Combine(root, name.Replace('/', Path.DirectorySeparatorChar));
                if (!File.Exists(file)) continue;
                if (self is not null && PathGuard.Same(file, self)) continue; // 自己：退出后再删
                if (!string.Equals(ReviewBundle.Fingerprint(file), receipt.Hashes[name], StringComparison.OrdinalIgnoreCase))
                {
                    preserved++;
                    continue;
                }
                File.Delete(file);
                deleted.Add(file);
                removed++;
                progress.Report(new(12 + (int)(i * 76.0 / Math.Max(1, names.Count)), "正在移除程序文件", name));
            }
            // 清单描述的是已被删掉的文件，最后再删（中途失败时它还在，便于重试）。
            var receiptPath = ReceiptStore.PathOf(root);
            if (PathGuard.Present(receiptPath) && File.Exists(receiptPath)) File.Delete(receiptPath);
            PruneEmpty(root);
        }
        catch (Exception ex)
        {
            // 删除不可逆，这里只能如实报告已经删掉多少，不假装回滚成功。
            if (ex is OperationCanceledException)
                throw new OperationCanceledException($"已移除 {removed} 个文件，其余保留。", ex, token);
            throw new IOException($"移除未完成，已移除 {removed} 个文件。", ex);
        }
        progress.Report(new(100, "已移除", root));
        return new(root, preserved, SelfPending: self is not null && File.Exists(self));
    }

    // 只清理「空目录」：被修改的文件、用户另存的内容都会让目录留在原处。
    private static void PruneEmpty(string root)
    {
        try
        {
            foreach (var directory in Directory.EnumerateDirectories(root, "*", SearchOption.AllDirectories)
                         .OrderByDescending(d => d.Length))
                PathGuard.TryEmpty(directory);
            PathGuard.TryEmpty(root);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException) { }
    }
}
