namespace WinPerfAudit.Core.Analysis;

public static class PagingFilesParser
{
    public static bool TryParse(object? rawValue, out List<string> entries)
    {
        switch (rawValue)
        {
            case string[] multi:
                entries = multi
                    .Where(x => !string.IsNullOrWhiteSpace(x))
                    .Select(x => x.Trim())
                    .ToList();
                return true;
            case string single:
                entries = single
                    .Split(['\0', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Where(x => !string.IsNullOrWhiteSpace(x))
                    .ToList();
                return true;
            default:
                entries = [];
                return false;
        }
    }
}
