namespace WinPerfAudit.Windows;

public sealed record AuditProgress(
    string Phase,
    string Message,
    int? RemainingSeconds = null);
