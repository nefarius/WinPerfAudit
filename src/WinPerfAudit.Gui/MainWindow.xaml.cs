using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using WinPerfAudit.Core.Analysis;
using WinPerfAudit.Core.Models;
using WinPerfAudit.Core.Reporting;
using WinPerfAudit.Core.Updates;
using WinPerfAudit.Windows;

namespace WinPerfAudit.Gui;

public partial class MainWindow : Window
{
    private const string TroubleshootingUrl = "https://github.com/nefarius/WinPerfAudit/blob/master/docs/TROUBLESHOOTING.md";
    private const string GitHubUrl = "https://github.com/nefarius/WinPerfAudit";

    private readonly string _toolVersion = ResolveToolVersion();
    private readonly ObservableCollection<KpiTile> _kpis = [];
    private readonly ObservableCollection<FindingCard> _needsAttention = [];
    private readonly ObservableCollection<FindingCard> _symptoms = [];
    private readonly ObservableCollection<FindingCard> _informational = [];
    private readonly ObservableCollection<string> _warnings = [];
    private readonly ObservableCollection<string> _diffWarnings = [];
    private readonly ObservableCollection<MetricRow> _diffMetrics = [];
    private readonly ObservableCollection<EtwSessionDelta> _diffEtw = [];
    private readonly ObservableCollection<DiffFindingRow> _diffFindings = [];

    private AuditSnapshot? _current;
    private AuditSnapshot? _before;
    private AuditSnapshot? _after;
    private SnapshotDiff? _diff;
    private string _beforeLabel = "";
    private string _afterLabel = "";
    private string? _beforePath;
    private string? _afterPath;
    private string? _currentPath;
    private CancellationTokenSource? _auditCts;
    private CancellationTokenSource? _updateCheckCts;
    private Task? _startupUpdateCheckTask;
    private string? _updateReleasesUrl;
    private bool _auditRunning;
    private bool _startupAuditStarted;
    private bool _startupUpdateCheckPending;
    private bool _manualAuditRequested;
    private bool _windowClosed;

    public MainWindow()
    {
        InitializeComponent();
        WindowTitleBarTheme.Attach(this);
        Closed += MainWindow_OnClosed;
        VersionLabel.Text = $"WinPerfAudit {_toolVersion}";
        KpiList.ItemsSource = _kpis;
        NeedsAttentionList.ItemsSource = _needsAttention;
        SymptomsList.ItemsSource = _symptoms;
        InformationalList.ItemsSource = _informational;
        WarningsList.ItemsSource = _warnings;
        DiffWarningsList.ItemsSource = _diffWarnings;
        DiffMetricsList.ItemsSource = _diffMetrics;
        DiffEtwList.ItemsSource = _diffEtw;
        DiffFindingsList.ItemsSource = _diffFindings;
        KpiList.ItemsPanel = CreateWrapPanelTemplate();
    }

    private async void MainWindow_OnLoaded(object sender, RoutedEventArgs e)
    {
        if (_startupAuditStarted)
            return;
        _startupAuditStarted = true;

        await RunStartupUpdateCheckAsync();
        if (_windowClosed || _auditRunning)
            return;

        await RunAuditAsync(autoStart: true);
    }

    private void MainWindow_OnClosed(object? sender, EventArgs e)
    {
        _windowClosed = true;
        try
        {
            _updateCheckCts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        _auditCts?.Cancel();
    }

    private void MainWindow_OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.F5)
        {
            e.Handled = true;
            if (!_auditRunning)
                _ = RunAuditAsync(autoStart: false);
        }
    }

    private async void RunAudit_OnClick(object sender, RoutedEventArgs e) =>
        await RunAuditAsync(autoStart: false);

    private void CancelAudit_OnClick(object sender, RoutedEventArgs e) =>
        _auditCts?.Cancel();

    private async Task RunStartupUpdateCheckAsync()
    {
        _startupUpdateCheckPending = true;
        _updateCheckCts = new CancellationTokenSource();
        _startupUpdateCheckTask = CheckForUpdatesBeforeAuditAsync(_updateCheckCts.Token);
        try
        {
            await _startupUpdateCheckTask;
        }
        finally
        {
            _startupUpdateCheckPending = false;
            _updateCheckCts.Dispose();
            _updateCheckCts = null;
            _startupUpdateCheckTask = null;
        }
    }

    private async Task CheckForUpdatesBeforeAuditAsync(CancellationToken cancellationToken)
    {
        try
        {
            if (UpdateChecker.IsNetworkAvailable())
            {
                StatusSummary.Text = "Checking for updates…";
                StatusDetail.Text = "The idle audit starts as soon as this check finishes.";
            }

            ReleaseUpdateInfo? update = await UpdateChecker.CheckForUpdateAsync(_toolVersion, cancellationToken);
            if (_windowClosed || update is null)
                return;

            ShowUpdateBanner(update);
        }
        catch (Exception)
        {
            // Offline, timeout, and parse failures must never block or fail the audit.
        }
    }

    private async Task FinishStartupUpdateCheckAsync()
    {
        if (!_startupUpdateCheckPending)
            return;

        try
        {
            _updateCheckCts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        if (_startupUpdateCheckTask is not null)
            await _startupUpdateCheckTask;
    }

    private void ShowUpdateBanner(ReleaseUpdateInfo update)
    {
        _updateReleasesUrl = update.ReleasesUrl;
        UpdateBannerText.Text = $"WinPerfAudit v{update.LatestVersion} is available (current: v{update.CurrentVersion}).";
        UpdateBanner.Visibility = Visibility.Visible;
    }

    private void OpenUpdateReleases_OnClick(object sender, RoutedEventArgs e) =>
        OpenPath(_updateReleasesUrl ?? ReleaseUpdateChecker.DefaultReleasesUrl);

    private void DismissUpdateBanner_OnClick(object sender, RoutedEventArgs e) =>
        UpdateBanner.Visibility = Visibility.Collapsed;

    private async Task RunAuditAsync(bool autoStart)
    {
        if (_auditRunning)
            return;

        if (!autoStart)
            _manualAuditRequested = true;
        else if (_manualAuditRequested)
            return;

        await FinishStartupUpdateCheckAsync();
        if (_windowClosed || _auditRunning)
            return;
        if (autoStart && _manualAuditRequested)
            return;

        _auditRunning = true;
        _auditCts = new CancellationTokenSource();
        SetAuditUiRunning(true);
        StatusSummary.Text = autoStart ? "Starting idle audit…" : "Running audit…";
        StatusDetail.Text = "Keep the mouse and keyboard idle while sampling.";
        ScoreValue.Text = "—";

        var progress = new Progress<AuditProgress>(update =>
        {
            StatusDetail.Text = update.Message;
            if (update.RemainingSeconds is int remaining && update.Phase is "settle" or "sample")
                StatusSummary.Text = update.Phase == "settle"
                    ? $"Settling… {remaining}s"
                    : $"Sampling… {remaining}s remaining";
            else
                StatusSummary.Text = update.Message;
        });

        try
        {
            int duration = SelectedDurationSeconds();
            bool verifyBoost = VerifyBoostCheck.IsChecked == true;
            var snapshot = await Task.Run(() => WindowsAuditRunner.Run(
                new AuditRunOptions
                {
                    DurationSeconds = duration,
                    VerifyBoost = verifyBoost,
                    ToolVersion = _toolVersion,
                    SettleSeconds = 2
                },
                progress,
                _auditCts.Token), _auditCts.Token);

            ApplySnapshot(snapshot, imported: false);
            _currentPath = null;
        }
        catch (OperationCanceledException)
        {
            StatusSummary.Text = "Audit cancelled";
            StatusDetail.Text = "Run the audit again when the PC is idle.";
        }
        catch (Exception ex)
        {
            StatusSummary.Text = "Audit failed";
            StatusDetail.Text = ex.Message;
            MessageBox.Show(this, ex.Message, "WinPerfAudit", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _auditRunning = false;
            _auditCts.Dispose();
            _auditCts = null;
            SetAuditUiRunning(false);
        }
    }

    private void LoadSnapshot_OnClick(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Filter = "WinPerfAudit snapshot (*.json)|*.json|All files (*.*)|*.*",
            Title = "Load snapshot"
        };
        if (dialog.ShowDialog(this) != true)
            return;

        try
        {
            var snapshot = LoadEvaluatedSnapshot(dialog.FileName, imported: true);
            ApplySnapshot(snapshot, imported: true);
            _currentPath = dialog.FileName;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Could not load snapshot", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OpenHtml_OnClick(object sender, RoutedEventArgs e)
    {
        if (_current is null)
            return;
        string path = Path.Combine(Path.GetTempPath(), AuditFileNaming.DefaultHtmlFileName(_current.System.MachineName, _current.CapturedUtc, Environment.ProcessId));
        if (!TryWriteExport(path, HtmlReportGenerator.GenerateAuditHtml(_current), "Could not write HTML report"))
            return;
        OpenPath(path);
    }

    private void SaveHtml_OnClick(object sender, RoutedEventArgs e)
    {
        if (_current is null)
            return;
        var dialog = new SaveFileDialog
        {
            Filter = "HTML report (*.html)|*.html",
            FileName = AuditFileNaming.DefaultHtmlFileName(_current.System.MachineName, _current.CapturedUtc, Environment.ProcessId)
        };
        if (dialog.ShowDialog(this) != true)
            return;
        TryWriteExport(dialog.FileName, HtmlReportGenerator.GenerateAuditHtml(_current), "Could not save HTML report");
    }

    private void SaveJson_OnClick(object sender, RoutedEventArgs e)
    {
        if (_current is null)
            return;
        var dialog = new SaveFileDialog
        {
            Filter = "JSON snapshot (*.json)|*.json",
            FileName = AuditFileNaming.DefaultJsonFileName(_current.System.MachineName, _current.CapturedUtc, Environment.ProcessId)
        };
        if (dialog.ShowDialog(this) != true)
            return;
        TryWriteExport(dialog.FileName, JsonSerializer.Serialize(_current, AuditJsonContext.Default.AuditSnapshot), "Could not save snapshot");
    }

    private void ChooseBefore_OnClick(object sender, RoutedEventArgs e) =>
        ChooseDiffSnapshot(isBefore: true);

    private void ChooseAfter_OnClick(object sender, RoutedEventArgs e) =>
        ChooseDiffSnapshot(isBefore: false);

    private void UseCurrentAsBefore_OnClick(object sender, RoutedEventArgs e) =>
        UseCurrentForDiff(isBefore: true);

    private void UseCurrentAsAfter_OnClick(object sender, RoutedEventArgs e) =>
        UseCurrentForDiff(isBefore: false);

    private void Compare_OnClick(object sender, RoutedEventArgs e)
    {
        if (_before is null || _after is null)
            return;

        try
        {
            ApplyDiff();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Could not compare snapshots", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void ApplyDiff()
    {
        _diff = SnapshotDiffer.Compare(_before!, _after!, _beforeLabel, _afterLabel);
        var summary = AuditPresentation.SummarizeDiff(_diff);
        DiffHeadline.Text = summary.Headline;
        DiffScoreLabel.Text = summary.ScoreLabel;
        DiffHeadline.Foreground = (Brush)new ToneToBrushConverter().Convert(summary.Tone, typeof(Brush), null, System.Globalization.CultureInfo.InvariantCulture)!;

        _diffWarnings.Clear();
        foreach (var warning in summary.IncompleteComparisonWarnings)
            _diffWarnings.Add(warning);
        DiffWarningsBanner.Visibility = _diffWarnings.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

        _diffMetrics.Clear();
        foreach (var metric in _diff.KeyMetrics)
            _diffMetrics.Add(MetricRow.From(metric));

        _diffEtw.Clear();
        foreach (var change in _diff.EtwChanges)
            _diffEtw.Add(change);

        _diffFindings.Clear();
        AddDiffFindings("Resolved", _diff.ResolvedFindings);
        AddDiffFindings("Introduced", _diff.IntroducedFindings);
        AddDiffFindings("Worsened", _diff.WorsenedFindings);
        AddDiffFindings("Confirmed after only", _diff.ConfirmedAfterOnlyFindings);
        AddDiffFindings("Persisting", _diff.PersistingFindings);

        OpenDiffHtmlButton.IsEnabled = true;
        SaveDiffHtmlButton.IsEnabled = true;
        SaveDiffJsonButton.IsEnabled = true;
    }

    private void OpenDiffHtml_OnClick(object sender, RoutedEventArgs e)
    {
        if (_diff is null)
            return;
        string path = Path.Combine(Path.GetTempPath(), AuditFileNaming.DefaultDiffHtmlFileName(_beforeLabel, _afterLabel));
        if (!TryWriteExport(path, HtmlReportGenerator.GenerateDiffHtml(_diff), "Could not write HTML diff report"))
            return;
        OpenPath(path);
    }

    private void SaveDiffHtml_OnClick(object sender, RoutedEventArgs e)
    {
        if (_diff is null)
            return;
        var dialog = new SaveFileDialog
        {
            Filter = "HTML report (*.html)|*.html",
            FileName = AuditFileNaming.DefaultDiffHtmlFileName(_beforeLabel, _afterLabel)
        };
        if (dialog.ShowDialog(this) != true)
            return;
        if (IsDiffInputPath(dialog.FileName))
        {
            MessageBox.Show(this, "Diff HTML output path must not replace an input snapshot.", "WinPerfAudit", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        TryWriteExport(dialog.FileName, HtmlReportGenerator.GenerateDiffHtml(_diff), "Could not save HTML diff");
    }

    private void SaveDiffJson_OnClick(object sender, RoutedEventArgs e)
    {
        if (_diff is null)
            return;
        var dialog = new SaveFileDialog
        {
            Filter = "JSON diff (*.json)|*.json",
            FileName = AuditFileNaming.DefaultDiffJsonFileName(_beforeLabel, _afterLabel)
        };
        if (dialog.ShowDialog(this) != true)
            return;
        if (IsDiffInputPath(dialog.FileName))
        {
            MessageBox.Show(this, "Diff JSON output path must not replace an input snapshot.", "WinPerfAudit", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        TryWriteExport(dialog.FileName, JsonSerializer.Serialize(_diff, AuditJsonContext.Default.SnapshotDiff), "Could not save JSON diff");
    }

    private async void CopyCommand_OnClick(object sender, RoutedEventArgs e)
    {
        if (sender is not Button button || button.Tag is not string command)
            return;

        try
        {
            Clipboard.SetText(command);
            button.Content = "Copied";
            await Task.Delay(1200);
            button.Content = "Copy";
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Could not copy command", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OpenTroubleshooting_OnClick(object sender, RoutedEventArgs e) => OpenPath(TroubleshootingUrl);

    private void OpenGitHub_OnClick(object sender, RoutedEventArgs e) => OpenPath(GitHubUrl);

    private void About_OnClick(object sender, RoutedEventArgs e) =>
        AboutDialog.Show(this, _toolVersion, GitHubUrl, OpenPath);

    private void ApplySnapshot(AuditSnapshot snapshot, bool imported)
    {
        _current = snapshot;
        var tone = AuditPresentation.HealthToneForScore(snapshot.HealthScore);
        ScoreValue.Text = snapshot.HealthScore.ToString();
        ScoreBadge.BorderBrush = (Brush)new ToneToBrushConverter().Convert(tone, typeof(Brush), null, System.Globalization.CultureInfo.InvariantCulture)!;
        ScoreValue.Foreground = ScoreBadge.BorderBrush;
        StatusSummary.Text = AuditPresentation.HealthSummaryLabel(snapshot);
        StatusDetail.Text = $"{snapshot.System.Manufacturer} {snapshot.System.Model} · {snapshot.System.CpuName} · {snapshot.System.OsProductName}".Trim();
        StatusMeta.Text = $"Captured {snapshot.CapturedUtc:yyyy-MM-dd HH:mm:ss} UTC · Elevated: {(snapshot.IsElevated ? "Yes" : "No (partial)")} · Sample {snapshot.SampleDurationSeconds}s{(imported ? " · Loaded from snapshot" : "")}";

        _warnings.Clear();
        foreach (var warning in snapshot.CollectionWarnings)
            _warnings.Add("• " + warning);
        WarningsBanner.Visibility = _warnings.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

        _kpis.Clear();
        foreach (var kpi in AuditPresentation.BuildKpis(snapshot))
            _kpis.Add(new KpiTile(kpi.Title, kpi.Value, kpi.Detail, kpi.Tone));

        var groups = AuditPresentation.GroupFindings(snapshot.Findings);
        ReplaceFindings(_needsAttention, groups.NeedsAttention);
        ReplaceFindings(_symptoms, groups.LikelySymptoms);
        ReplaceFindings(_informational, groups.Informational);

        NeedsAttentionCaption.Visibility = _needsAttention.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        SymptomsCaption.Visibility = _symptoms.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        InformationalCaption.Visibility = _informational.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        CleanBanner.Visibility = snapshot.Findings.All(f => f.Severity <= Severity.Info) ? Visibility.Visible : Visibility.Collapsed;

        OpenHtmlButton.IsEnabled = true;
        SaveHtmlButton.IsEnabled = true;
        SaveJsonButton.IsEnabled = true;
        HeaderSubtitle.Text = snapshot.System.MachineName;
    }

    private void ChooseDiffSnapshot(bool isBefore)
    {
        var dialog = new OpenFileDialog
        {
            Filter = "WinPerfAudit snapshot (*.json)|*.json|All files (*.*)|*.*",
            Title = isBefore ? "Choose before snapshot" : "Choose after snapshot"
        };
        if (dialog.ShowDialog(this) != true)
            return;

        try
        {
            var snapshot = LoadEvaluatedSnapshot(dialog.FileName, imported: true);
            if (isBefore)
            {
                _before = snapshot;
                _beforePath = dialog.FileName;
                _beforeLabel = Path.GetFileName(dialog.FileName);
                BeforeLabel.Text = $"Before: {_beforeLabel}";
            }
            else
            {
                _after = snapshot;
                _afterPath = dialog.FileName;
                _afterLabel = Path.GetFileName(dialog.FileName);
                AfterLabel.Text = $"After: {_afterLabel}";
            }

            CompareButton.IsEnabled = _before is not null && _after is not null;
            InvalidateDiff();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Could not load snapshot", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void UseCurrentForDiff(bool isBefore)
    {
        if (_current is null)
        {
            MessageBox.Show(this, "Run an audit or load a snapshot first.", "WinPerfAudit", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        string label = $"current-{_current.System.MachineName}-{_current.CapturedUtc:yyyyMMdd_HHmmss}";
        if (isBefore)
        {
            _before = _current;
            _beforePath = _currentPath;
            _beforeLabel = label;
            BeforeLabel.Text = $"Before: {_beforeLabel}";
        }
        else
        {
            _after = _current;
            _afterPath = _currentPath;
            _afterLabel = label;
            AfterLabel.Text = $"After: {_afterLabel}";
        }

        CompareButton.IsEnabled = _before is not null && _after is not null;
        InvalidateDiff();
    }

    private static AuditSnapshot LoadEvaluatedSnapshot(string path, bool imported)
    {
        var snap = JsonSerializer.Deserialize(File.ReadAllText(path), AuditJsonContext.Default.AuditSnapshot)
            ?? throw new InvalidOperationException($"Failed to parse {path}");
        if (!imported)
            return RuleEngine.Evaluate(snap);

        var warnings = snap.CollectionWarnings.ToList();
        warnings.Add($"Loaded snapshot of '{snap.System.MachineName}'. Confirm remediation targets that host before running commands.");
        return RuleEngine.Evaluate(snap with { CollectionWarnings = warnings });
    }

    private void AddDiffFindings(string group, IReadOnlyList<AuditFinding> findings)
    {
        foreach (var finding in findings)
            _diffFindings.Add(new DiffFindingRow(group, finding.Id, finding.Title, finding.Summary, finding.Severity));
    }

    private bool IsDiffInputPath(string path) =>
        IsKnownInputPath(path, _beforePath)
        || IsKnownInputPath(path, _afterPath)
        || IsKnownInputPath(path, _currentPath);

    private static bool IsKnownInputPath(string path, string? inputPath) =>
        !string.IsNullOrWhiteSpace(inputPath) && AuditFileIo.SamePath(path, inputPath);

    private void InvalidateDiff()
    {
        _diff = null;
        OpenDiffHtmlButton.IsEnabled = false;
        SaveDiffHtmlButton.IsEnabled = false;
        SaveDiffJsonButton.IsEnabled = false;
        DiffHeadline.Text = "Load a before and after snapshot to compare.";
        DiffScoreLabel.Text = "";
        _diffWarnings.Clear();
        DiffWarningsBanner.Visibility = Visibility.Collapsed;
        _diffMetrics.Clear();
        _diffEtw.Clear();
        _diffFindings.Clear();
    }

    private bool TryWriteExport(string path, string contents, string failureTitle)
    {
        try
        {
            AuditFileIo.WriteAllTextAtomic(path, contents);
            return true;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, failureTitle, MessageBoxButton.OK, MessageBoxImage.Error);
            return false;
        }
    }

    private void SetAuditUiRunning(bool running)
    {
        RunAuditButton.IsEnabled = !running;
        CancelAuditButton.IsEnabled = running;
        DurationCombo.IsEnabled = !running;
        VerifyBoostCheck.IsEnabled = !running;
    }

    private int SelectedDurationSeconds()
    {
        if (DurationCombo.SelectedItem is ComboBoxItem item && item.Tag is string tag && int.TryParse(tag, out int seconds))
            return seconds;
        return 5;
    }

    private static void ReplaceFindings(ObservableCollection<FindingCard> target, IReadOnlyList<AuditFinding> findings)
    {
        target.Clear();
        foreach (var finding in findings)
            target.Add(new FindingCard { Finding = finding });
    }

    private static ItemsPanelTemplate CreateWrapPanelTemplate()
    {
        var factory = new FrameworkElementFactory(typeof(WrapPanel));
        var template = new ItemsPanelTemplate(factory);
        template.Seal();
        return template;
    }

    private void OpenPath(string path)
    {
        try
        {
            Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Could not open", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private static string ResolveToolVersion()
    {
        string? informational = typeof(MainWindow).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;
        if (string.IsNullOrWhiteSpace(informational))
            return "0.0.0-dev";

        int plus = informational.IndexOf('+', StringComparison.Ordinal);
        return plus >= 0 ? informational[..plus] : informational;
    }
}
