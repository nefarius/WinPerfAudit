using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinPerfAudit.Core.Models;

[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    Converters = [typeof(JsonStringEnumConverter<Severity>)])]
[JsonSerializable(typeof(AuditSnapshot))]
[JsonSerializable(typeof(SnapshotDiff))]
public sealed partial class AuditJsonContext : JsonSerializerContext;
