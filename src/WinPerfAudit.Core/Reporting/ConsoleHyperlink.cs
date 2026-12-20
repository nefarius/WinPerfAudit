namespace WinPerfAudit.Core.Reporting;

public static class ConsoleHyperlink
{
    private static readonly HashSet<string> Osc8TermPrograms = new(StringComparer.OrdinalIgnoreCase)
    {
        "vscode",
        "iTerm.app",
        "WezTerm",
        "Hyper",
        "ghostty"
    };

    /// <summary>
    /// OSC 8 links are emitted only for an interactive VT console whose host advertises hyperlink support.
    /// Classic conhost, redirected output, <c>--no-color</c>, <c>NO_COLOR</c>, and <c>TERM=dumb</c> stay plain text.
    /// </summary>
    public static bool ShouldUseHyperlinks(
        bool vtEnabled,
        string? wtSession,
        string? termProgram,
        string? vteVersion,
        string? konsoleVersion,
        string? wezTermExecutable,
        string? term)
    {
        if (!vtEnabled)
            return false;
        if (string.Equals(term, "dumb", StringComparison.OrdinalIgnoreCase))
            return false;
        if (!string.IsNullOrEmpty(wtSession))
            return true;
        if (!string.IsNullOrEmpty(wezTermExecutable))
            return true;
        if (!string.IsNullOrEmpty(vteVersion))
            return true;
        if (!string.IsNullOrEmpty(konsoleVersion))
            return true;
        if (!string.IsNullOrEmpty(termProgram) && Osc8TermPrograms.Contains(termProgram))
            return true;
        if (!string.IsNullOrEmpty(term)
            && (term.Contains("kitty", StringComparison.OrdinalIgnoreCase)
                || term.Contains("ghostty", StringComparison.OrdinalIgnoreCase)
                || term.Contains("wezterm", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }

    public static bool ShouldUseHyperlinksFromEnvironment(bool vtEnabled) =>
        ShouldUseHyperlinks(
            vtEnabled,
            Environment.GetEnvironmentVariable("WT_SESSION"),
            Environment.GetEnvironmentVariable("TERM_PROGRAM"),
            Environment.GetEnvironmentVariable("VTE_VERSION"),
            Environment.GetEnvironmentVariable("KONSOLE_VERSION"),
            Environment.GetEnvironmentVariable("WEZTERM_EXECUTABLE"),
            Environment.GetEnvironmentVariable("TERM"));

    /// <summary>
    /// Returns the visible path, optionally wrapped in an OSC 8 <c>file:</c> hyperlink.
    /// Copy-paste still yields the original path because the visible text is unchanged.
    /// </summary>
    public static string FormatFilePath(string fullPath, bool useHyperlinks)
    {
        string literal = ConsoleText.Literal(fullPath);
        if (!useHyperlinks || string.IsNullOrEmpty(literal))
            return literal;

        string? uri = TryCreateFileUri(fullPath);
        if (uri is null)
            return literal;

        return $"\x1b]8;;{uri}\x1b\\{literal}\x1b]8;;\x1b\\";
    }

    internal static string? TryCreateFileUri(string fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath))
            return null;

        foreach (char c in fullPath)
        {
            if (c < ' ' || c == '\u007F' || (c >= '\u0080' && c <= '\u009F'))
                return null;
        }

        try
        {
            if (IsWindowsDrivePath(fullPath) || fullPath.StartsWith(@"\\", StringComparison.Ordinal))
                return EncodeWindowsFileUri(fullPath);

            var uri = new Uri(fullPath);
            if (uri.IsAbsoluteUri)
                return uri.AbsoluteUri;

            return new Uri(Path.GetFullPath(fullPath)).AbsoluteUri;
        }
        catch (UriFormatException)
        {
            return null;
        }
        catch (ArgumentException)
        {
            return null;
        }
        catch (NotSupportedException)
        {
            return null;
        }
        catch (PathTooLongException)
        {
            return null;
        }
    }

    private static bool IsWindowsDrivePath(string path) =>
        path.Length >= 3
        && char.IsLetter(path[0])
        && path[1] == ':'
        && (path[2] == '\\' || path[2] == '/');

    private static string EncodeWindowsFileUri(string fullPath)
    {
        string normalized = fullPath.Replace('\\', '/');
        if (normalized.StartsWith("//", StringComparison.Ordinal))
        {
            string[] uncParts = normalized.TrimStart('/').Split('/', StringSplitOptions.None);
            return "file://" + string.Join("/", uncParts.Select(Uri.EscapeDataString));
        }

        string drive = normalized[..2];
        string rest = normalized[2..].TrimStart('/');
        string[] segments = rest.Length == 0 ? [] : rest.Split('/', StringSplitOptions.None);
        return "file:///" + drive + "/" + string.Join("/", segments.Select(Uri.EscapeDataString));
    }
}
