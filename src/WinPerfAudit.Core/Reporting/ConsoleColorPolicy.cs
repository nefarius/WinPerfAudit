namespace WinPerfAudit.Core.Reporting;

public static class ConsoleColorPolicy
{
    /// <summary>
    /// Color is attempted only for an interactive console that did not opt out.
    /// <paramref name="noColorEnv"/> follows https://no-color.org/: any non-empty value disables color.
    /// <paramref name="termEnv"/> equal to <c>dumb</c> (any case) also disables color.
    /// </summary>
    public static bool ShouldAttemptColor(bool noColorFlag, bool isOutputRedirected, string? noColorEnv, string? termEnv)
    {
        if (noColorFlag || isOutputRedirected)
            return false;
        if (!string.IsNullOrEmpty(noColorEnv))
            return false;
        if (string.Equals(termEnv, "dumb", StringComparison.OrdinalIgnoreCase))
            return false;
        return true;
    }
}
