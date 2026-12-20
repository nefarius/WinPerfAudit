using WinPerfAudit.Core.Reporting;

namespace WinPerfAudit.Gui;

public sealed record KpiTile(string Title, string Value, string Detail, HealthTone Tone);
