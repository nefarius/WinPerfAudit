using WinPerfAudit.Core.Models;
using WinPerfAudit.Core.Reporting;

namespace WinPerfAudit.Gui;

public sealed record MetricRow(string Name, string Display, string Direction)
{
    public static MetricRow From(MetricDelta metric) =>
        new(metric.Name, AuditPresentation.FormatMetricDelta(metric), metric.Direction);
}
