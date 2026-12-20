using WinPerfAudit.Core.Models;

namespace WinPerfAudit.Gui;

public sealed record DiffFindingRow(string Group, string Id, string Title, string Summary, Severity Severity)
{
    public string SeverityLabel => Severity.ToString().ToUpperInvariant();
}
