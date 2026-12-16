namespace WinPerfAudit.Core.Reporting;

public static class ConsoleText
{
    /// <summary>
    /// Replaces C0, DEL, and C1 controls so report text stays literal when virtual terminal processing is on.
    /// </summary>
    public static string Literal(string? text)
    {
        if (string.IsNullOrEmpty(text))
            return "";

        char[]? buffer = null;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c >= ' ' && c != '\u007F' && (c < '\u0080' || c > '\u009F'))
                continue;

            buffer ??= text.ToCharArray();
            buffer[i] = '?';
        }

        return buffer is null ? text : new string(buffer);
    }
}
