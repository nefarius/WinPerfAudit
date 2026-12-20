using System.ComponentModel;
using System.Runtime.CompilerServices;
using WinPerfAudit.Core.Models;

namespace WinPerfAudit.Gui;

public sealed class FindingCard : INotifyPropertyChanged
{
    private string _copyLabel = "Copy";

    public required AuditFinding Finding { get; init; }

    public string Id => Finding.Id;
    public string Title => Finding.Title;
    public string Summary => Finding.Summary;
    public string Category => Finding.Category;
    public Severity Severity => Finding.Severity;
    public string SeverityLabel => Finding.Severity.ToString().ToUpperInvariant();
    public IReadOnlyList<string> Evidence => Finding.Evidence;
    public IReadOnlyList<string> RemediationSteps => Finding.RemediationSteps;
    public IReadOnlyList<string> RemediationCommands => Finding.RemediationCommands;
    public bool RequiresAdmin => Finding.RequiresAdmin;
    public bool RequiresReboot => Finding.RequiresReboot;
    public bool HasEvidence => Finding.Evidence.Count > 0;
    public bool HasSteps => Finding.RemediationSteps.Count > 0;
    public bool HasCommands => Finding.RemediationCommands.Count > 0;
    public bool HasRelatedRoots => Finding.RelatedRootCauseIds.Count > 0;
    public string RelatedRootCauseText =>
        Finding.RelatedRootCauseIds.Count == 0
            ? ""
            : $"This is often a side effect. Fix {string.Join(", ", Finding.RelatedRootCauseIds)} first, restart if asked, then run the audit again.";

    public string CopyLabel
    {
        get => _copyLabel;
        set
        {
            if (_copyLabel == value)
                return;
            _copyLabel = value;
            OnPropertyChanged();
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
