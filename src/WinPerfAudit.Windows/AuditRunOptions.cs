namespace WinPerfAudit.Windows;

public sealed record AuditRunOptions
{
    public int DurationSeconds { get; init; } = 5;
    public bool VerifyBoost { get; init; }
    public string ToolVersion { get; init; } = "0.0.0-dev";
    public int SettleSeconds { get; init; }
}
