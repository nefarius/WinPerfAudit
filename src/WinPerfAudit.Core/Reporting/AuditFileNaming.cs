namespace WinPerfAudit.Core.Reporting;

public static class AuditFileNaming
{
    private static readonly char[] WindowsInvalidFileNameChars =
    [
        '"', '<', '>', '|', ':', '*', '?', '\\', '/'
    ];

    public static string SanitizeFileToken(string value)
    {
        char[] invalid = Path.GetInvalidFileNameChars();
        var chars = value.Select(c =>
            c < 32 || Array.IndexOf(invalid, c) >= 0 || Array.IndexOf(WindowsInvalidFileNameChars, c) >= 0
                ? '_'
                : c).ToArray();
        string sanitized = new string(chars).Trim().TrimEnd('.');
        return string.IsNullOrWhiteSpace(sanitized) ? "host" : sanitized;
    }

    /// <summary>
    /// Caps the hostname fragment in default output names so atomic write temp paths stay within the 255-character limit.
    /// </summary>
    public static string LimitDefaultFilenameHostToken(string sanitizedHostToken, int processId)
    {
        const int maxComponent = 255;
        const int guidSuffixLen = 1 + 32 + 4; // .{N}.tmp
        const string prefix = "winperf-audit_";
        const int timestampLen = 18; // yyyyMMdd_HHmmssfff
        const int jsonSuffixLen = 5; // .json
        int pidLen = processId.ToString().Length;
        int fixedLen = prefix.Length + 1 + timestampLen + 1 + pidLen + jsonSuffixLen + guidSuffixLen;
        int maxToken = maxComponent - fixedLen;
        if (maxToken < 1)
            maxToken = 1;
        if (sanitizedHostToken.Length <= maxToken)
            return sanitizedHostToken;
        return sanitizedHostToken[..maxToken].TrimEnd('.');
    }

    public static string DefaultSnapshotStamp(string machineName, DateTimeOffset capturedUtc, int processId)
    {
        string host = LimitDefaultFilenameHostToken(SanitizeFileToken(machineName), processId);
        return $"{host}_{capturedUtc:yyyyMMdd_HHmmssfff}_{processId}";
    }

    public static string DefaultJsonFileName(string machineName, DateTimeOffset capturedUtc, int processId) =>
        $"winperf-audit_{DefaultSnapshotStamp(machineName, capturedUtc, processId)}.json";

    public static string DefaultHtmlFileName(string machineName, DateTimeOffset capturedUtc, int processId) =>
        $"winperf-audit_{DefaultSnapshotStamp(machineName, capturedUtc, processId)}.html";

    public static string DefaultDiffHtmlFileName(string beforeLabel, string afterLabel) =>
        DefaultDiffFileName(beforeLabel, afterLabel, ".html");

    public static string DefaultDiffJsonFileName(string beforeLabel, string afterLabel) =>
        DefaultDiffFileName(beforeLabel, afterLabel, ".json");

    private static string DefaultDiffFileName(string beforeLabel, string afterLabel, string extension)
    {
        const int maxComponent = 255;
        const int guidSuffixLen = 1 + 32 + 4; // .{N}.tmp
        const string prefix = "winperf-audit-diff_";
        const string separator = "_vs_";
        string before = SanitizeFileToken(Path.GetFileNameWithoutExtension(beforeLabel));
        string after = SanitizeFileToken(Path.GetFileNameWithoutExtension(afterLabel));
        int budget = maxComponent - guidSuffixLen - prefix.Length - separator.Length - extension.Length;
        if (budget < 2)
            budget = 2;
        int beforeBudget = Math.Max(1, budget / 2);
        int afterBudget = Math.Max(1, budget - beforeBudget);
        before = LimitFileToken(before, beforeBudget);
        after = LimitFileToken(after, afterBudget);
        return $"{prefix}{before}{separator}{after}{extension}";
    }

    private static string LimitFileToken(string token, int maxLength)
    {
        if (token.Length <= maxLength)
            return token;
        string trimmed = token[..maxLength].TrimEnd('.');
        return string.IsNullOrWhiteSpace(trimmed) ? "host" : trimmed;
    }
}
