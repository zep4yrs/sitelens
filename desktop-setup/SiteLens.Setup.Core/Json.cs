using System.Text.Json;
using System.Text.Json.Serialization;

namespace SiteLens.Setup;

// 源生成的 JSON 上下文：裁剪（PublishTrimmed）下反射序列化会被剪掉，
// 安装清单的读写必须走这里，否则卸载器读不到 receipt。
[JsonSourceGenerationOptions(WriteIndented = false)]
[JsonSerializable(typeof(Receipt))]
internal partial class SetupJson : JsonSerializerContext
{
}

internal static class Json
{
    internal static Receipt? Read(ReadOnlySpan<byte> data) =>
        JsonSerializer.Deserialize(data, SetupJson.Default.Receipt);

    internal static void Write(Stream stream, Receipt receipt) =>
        JsonSerializer.Serialize(stream, receipt, SetupJson.Default.Receipt);
}
