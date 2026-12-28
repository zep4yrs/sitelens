using System.Text.Json;

namespace SiteLens.Setup;

internal sealed class Installation(ReviewBundle bundle)
{
    private static readonly StringComparison PathComparison = OperatingSystem.IsWindows()
        ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
    private string[] Owned => [..bundle.Files, Product.ReceiptName];
    internal Action<int>? AfterMoveForTests { get; init; }

    internal static string Resolve(string parent)
    {
        if (string.IsNullOrWhiteSpace(parent) || !Path.IsPathFullyQualified(parent))
            throw new InvalidDataException("请选择一个完整的本机文件夹。");
        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(parent));
        if (OperatingSystem.IsWindows() && full.StartsWith(@"\\", StringComparison.Ordinal))
            throw new InvalidDataException("请选择本机磁盘上的文件夹。");
        return string.Equals(Path.GetFileName(full), Product.Folder, PathComparison) ? full : Path.Combine(full, Product.Folder);
    }

    private static bool Present(string path)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("安装位置含有链接或重定向，请改选普通文件夹。");
            return true;
        }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    private static void CheckPath(string path)
    {
        for (var d = new DirectoryInfo(path); d != null; d = d.Parent)
            if (Present(d.FullName) && !Directory.Exists(d.FullName))
                throw new InvalidDataException("这个位置已被同名文件占用。");
    }

    private static void CheckEntryPath(string root, string relative)
    {
        var current = root;
        foreach (var part in relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
        {
            current = Path.Combine(current, part);
            _ = Present(current); // rejects reparse points on every parent, not just the leaf file.
        }
    }

    private Receipt? ReadReceipt(string root)
    {
        var path = Path.Combine(root, Product.ReceiptName);
        if (!Present(path) || !File.Exists(path) || new FileInfo(path).Length > 8192)
            return null;
        try
        {
            var receipt = JsonSerializer.Deserialize<Receipt>(File.ReadAllBytes(path));
            if (receipt?.ProductId != Product.Id || !Version.TryParse(receipt.Version, out _) ||
                receipt.Hashes?.Count != bundle.Files.Count ||
                !bundle.Files.All(f => receipt.Hashes.TryGetValue(f, out var hash) &&
                    hash is { Length: 64 } && hash.All(Uri.IsHexDigit))) return null;
            return receipt;
        }
        catch (JsonException) { return null; }
    }

    public Location Inspect(string parent)
    {
        var root = Resolve(parent);
        CheckPath(root);
        if (!Directory.Exists(root) || !Directory.EnumerateFileSystemEntries(root).Any())
            return new(root, Existing.New);
        var r = ReadReceipt(root);
        if (r == null)
        {
            bool legacy = File.Exists(Path.Combine(root, Product.Entry)) &&
                File.Exists(Path.Combine(root, "engine", "sitelens-engine.exe"));
            return legacy
                ? new(root, Existing.Incomplete, "5.3.3", "检测到旧版客户端；升级只替换安装清单中的程序文件，用户数据目录保持原样。")
                : new(root, Existing.Other, null, "此目录不是 SiteLens 安装目录。请选择其他位置，已有文件将保留。");
        }
        if (Version.Parse(r.Version) > Version.Parse(Product.Version))
            return new(root, Existing.Newer, r.Version, "此位置已安装更新版本。请使用对应版本的安装器。");
        bool missing = false;
        foreach (var name in bundle.Files)
        {
            CheckEntryPath(root, name);
            var file = Path.Combine(root, name);
            if (!Present(file)) { missing = true; continue; }
            if (!File.Exists(file) || ReviewBundle.Fingerprint(file) != r.Hashes[name])
                return new(root, Existing.Modified, r.Version, "本地文件已被修改。为保护你的内容，请更换安装位置或先另存修改。");
        }
        return new(root, missing ? Existing.Incomplete : Existing.Installed, r.Version);
    }

    public static long? DiskSpace(string path)
    {
        try
        {
            var drive = DriveInfo.GetDrives().Where(d => d.IsReady &&
                (path.StartsWith(Path.TrimEndingDirectorySeparator(d.Name) + Path.DirectorySeparatorChar, PathComparison) ||
                 path.StartsWith(d.Name, PathComparison) && d.Name == Path.GetPathRoot(path)))
                .OrderByDescending(d => d.Name.Length).FirstOrDefault();
            return drive?.AvailableFreeSpace;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    public Result Install(string parent, IProgress<Step> progress, CancellationToken token)
        => Apply(parent, false, progress, token);

    public Result Remove(string parent, IProgress<Step> progress, CancellationToken token)
        => Apply(parent, true, progress, token);

    private Result Apply(string parent, bool remove, IProgress<Step> progress, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var root = Resolve(parent);
        CheckPath(root);
        var container = Path.GetDirectoryName(root)!;
        if (remove && !Directory.Exists(root)) throw new InvalidDataException("原安装目录不存在。");
        Directory.CreateDirectory(container);
        CheckPath(container);
        // A named in-process/OS mutex keeps other installers out without deleting a user's lock file.
        var identity = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes(root.ToUpperInvariant())))[..24];
        using var gate = new Mutex(false, "SiteLensInstall_" + identity);
        bool locked;
        try { locked = gate.WaitOne(0); }
        catch (AbandonedMutexException) { locked = true; }
        if (!locked) throw new IOException("另一个安装器正在使用这个位置，请稍后再试。");
        try { return RunTransaction(parent, root, container, remove, progress, token); }
        finally { gate.ReleaseMutex(); }
    }

    private Result RunTransaction(string parent, string root, string container, bool remove,
        IProgress<Step> progress, CancellationToken token)
    {
        var state = Inspect(parent);
        if (state.State is Existing.Newer or Existing.Other or Existing.Modified ||
            remove && state.State == Existing.Incomplete)
            throw new InvalidDataException(state.Explanation);
        if (remove && state.State == Existing.New)
            throw new InvalidDataException("这里没有可移除的安装记录。");
        if (!remove && DiskSpace(container) is long available && available < bundle.Size + 65536)
            throw new IOException("磁盘可用空间不足，请选择其他位置。");
        var transaction = Path.Combine(container, ".sitelens-install-" + Guid.NewGuid().ToString("N"));
        var before = Path.Combine(transaction, "before");
        var after = Path.Combine(transaction, "after");
        if (Present(transaction)) throw new IOException("请重试本次操作。");
        bool rootExisted = Directory.Exists(root), preserveBackup = false;
        int preserved = 0;
        var journal = new List<(string From, string To)>();
        void Move(string from, string to)
        {
            if (!Present(from) || Present(to)) throw new IOException("文件内容或位置已变化，安装已停止。");
            Directory.CreateDirectory(Path.GetDirectoryName(to)!);
            File.Move(from, to, false);
            journal.Add((from, to));
            AfterMoveForTests?.Invoke(journal.Count);
        }
        try
        {
            Directory.CreateDirectory(before);
            Directory.CreateDirectory(after);
            if (!remove) bundle.Expand(after, progress, token);
            else progress.Report(new(24, "核对安装记录", "仅移除内容未改变的已安装文件"));
            token.ThrowIfCancellationRequested();
            CheckPath(root);
            var current = Inspect(parent);
            if (state.State != current.State || state.Version != current.Version)
                throw new IOException("安装目录已经变化，请重新确认。");
            var old = ReadReceipt(root);
            bool adoptingLegacy = state.State == Existing.Incomplete && old == null &&
                File.Exists(Path.Combine(root, Product.Entry)) &&
                File.Exists(Path.Combine(root, "engine", "sitelens-engine.exe"));
            if (state.State != Existing.New && old == null && !adoptingLegacy)
                throw new InvalidDataException("安装记录已变更，请重新检查。");

            // Atomic moves on one volume. Once the commit starts, complete it or roll it back.
            progress.Report(new(88, remove ? "正在移除" : "正在保存", "正在完成文件交接"));
            Directory.CreateDirectory(root);
            CheckPath(root);
            foreach (var name in Owned)
            {
                CheckEntryPath(root, name);
                var file = Path.Combine(root, name);
                if (Present(file))
                {
                    if (old == null && !adoptingLegacy) throw new IOException("发现未登记的文件，已停止写入。");
                    if (old != null && name != Product.ReceiptName &&
                        (!File.Exists(file) ||
                         ReviewBundle.Fingerprint(file) != old.Hashes[name]))
                    {
                        if (!remove) throw new IOException("发现本地修改，原文件已保留。");
                        preserved++;
                        continue;
                    }
                    Move(file, Path.Combine(before, name));
                }
                if (!remove) Move(Path.Combine(after, name), file);
            }
            if (!remove && Inspect(parent).State != Existing.Installed)
                throw new IOException("最终文件检查失败。");
        }
        catch (Exception ex)
        {
            bool conflicts = false;
            for (var i = journal.Count - 1; i >= 0; i--)
            {
                var (from, to) = journal[i];
                try { CheckPath(Path.GetDirectoryName(from)!); File.Move(to, from, false); }
                catch (Exception) { conflicts = true; }
            }
            if (!rootExisted) TryEmpty(root);
            if (conflicts)
            {
                preserveBackup = true;
                throw new IOException("有文件正在被使用，未能完整还原。备份保留在 " + transaction, ex);
            }
            throw;
        }
        finally
        {
            if (!preserveBackup)
            {
                CleanStaging(before);
                CleanStaging(after);
                TryEmpty(transaction);
            }
        }
        if (remove) TryEmpty(root);
        progress.Report(new(100, remove ? "已移除" : "安装完成", root));
        return new(root, preserved, Directory.Exists(transaction));
    }

    private void CleanStaging(string folder)
    {
        try
        {
            CheckPath(folder);
            foreach (string name in Owned)
            {
                var file = Path.Combine(folder, name);
                if (Present(file) && File.Exists(file)) File.Delete(file);
            }
            foreach (var directory in Directory.EnumerateDirectories(folder, "*", SearchOption.AllDirectories)
                         .OrderByDescending(d => d.Length))
                TryEmpty(directory);
            TryEmpty(folder);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { }
    }

    private static void TryEmpty(string dir)
    {
        try { Directory.Delete(dir, recursive: false); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
