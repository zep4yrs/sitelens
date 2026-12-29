namespace SiteLens.Setup;

// 安装目录里的一次路径校验：拒绝链接/重定向，避免删除时被引到目录外的文件。
public static class PathGuard
{
    private static readonly StringComparison Comparison = OperatingSystem.IsWindows()
        ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    public static bool Present(string path)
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

    public static void Check(string path)
    {
        for (var d = new DirectoryInfo(path); d != null; d = d.Parent)
            if (Present(d.FullName) && !Directory.Exists(d.FullName))
                throw new InvalidDataException("这个位置已被同名文件占用。");
    }

    // 逐级校验相对路径上的每一段（包括父目录）都不是链接。
    public static bool CheckEntry(string root, string relative)
    {
        var current = root;
        foreach (var part in relative.Split('/', '\\'))
        {
            if (part.Length == 0) return false;
            current = Path.Combine(current, part);
            Present(current);
        }
        var rel = Path.GetRelativePath(root, current);
        return rel != ".." && !rel.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) &&
               !Path.IsPathRooted(rel);
    }

    public static bool Inside(string root, string candidate)
    {
        var rel = Path.GetRelativePath(Path.GetFullPath(root), Path.GetFullPath(candidate));
        return rel != ".." && !rel.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) &&
               !Path.IsPathRooted(rel);
    }

    public static bool Same(string a, string b) =>
        string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), Comparison);

    public static void TryEmpty(string dir)
    {
        try { Directory.Delete(dir, recursive: false); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
