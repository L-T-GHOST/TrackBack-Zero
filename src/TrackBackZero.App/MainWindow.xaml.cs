using System.IO;           // WPF projects do not import this automatically
using System.Windows.Threading;
using TrackBackZero.Core.Ipc;

namespace TrackBackZero.App;

public sealed record AlertRow(string AlertId, string Time, string Program, string Decoy, string Priority, string Status);

public partial class MainWindow : System.Windows.Window
{
    private readonly IpcClient _client = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(5) };     // new alerts appear within 10 seconds
    private List<AlertRow> _rows = [];
    private bool _busy;
    private string? _openAlert;
    private AlertDetail? _detail;
    private bool _paused;

    public MainWindow()
    {
        InitializeComponent();
        _timer.Tick += async (_, _) => await RefreshAsync();
        Loaded += async (_, _) => { await RefreshAsync(); _timer.Start(); };
        Closed += (_, _) => _timer.Stop();
    }

    private static bool Expected(Exception ex) => ex is IpcException or IOException or TimeoutException
        or OperationCanceledException or UnauthorizedAccessException or System.Text.Json.JsonException;

    private async Task RefreshAsync()
    {
        if (_busy) return;
        _busy = true;
        try
        {
            HealthText.Text = Display.Monitoring(await _client.SendAsync<HealthView>("GetHealth"));
            var dashboard = await _client.SendAsync<DashboardView>("GetDashboard");
            CountsText.Text = dashboard.OpenAlerts == 0 ? "No open alerts." : $"{dashboard.OpenAlerts} open alert(s): "
                + string.Join(", ", dashboard.OpenByTier.Select(t => $"{t.Value} × {Display.Tier(t.Key)}"));
            LastEventText.Text = dashboard.LastEventUtc is null ? "No events recorded yet."
                : "Last event: " + Display.Time(dashboard.LastEventUtc);
            _rows = dashboard.Recent.Select(a => new AlertRow(a.AlertId, Display.Time(a.CreatedUtc),
                Display.FileName(a.Program), Display.FileName(a.Decoy), Display.Tier(a.Tier), a.Status)).ToList();
            Filter();
            RecentList.ItemsSource = _rows.Take(5)
                .Select(r => $"{r.Time}: {r.Program} read {r.Decoy}. {r.Priority} ({r.Status})").ToList();
            DecoyGrid.ItemsSource = (await _client.SendAsync<DecoyList>("GetDecoys")).Decoys;
            var s = await _client.SendAsync<SettingsView>("GetSettings");
            _paused = s.Paused;
            PauseButton.Content = s.Paused ? "Resume monitoring" : "Pause monitoring…";
            SettingsText.Text = string.Join(Environment.NewLine,
                "Telemetry: Windows Security log (decoy reads and process starts).",
                $"Command-line capture: {(s.CommandLineCapture ? "on" : "off")}.  Sysmon: {(s.Sysmon ? "on" : "off")}.",
                $"Kept automatically: event details {s.EventDays} days, alerts {s.AlertDays} days, logs {s.DiagnosticsDays} days.",
                "Older data is deleted. Quarantined programs and saved reports are never deleted automatically.",
                $"Quarantine: {(s.Quarantine ? "on" : "off until its security review is done")}.",
                "Export: preview and save a report from the Investigation tab.",
                "Expected programs: see the Expected tab.",
                "Uninstall: run scripts\\Uninstall-TrackBackZero.ps1 as administrator.");
            var chosen = (AllowGrid.SelectedItem as AllowView)?.EntryId;
            var allowed = (await _client.SendAsync<AllowList>("GetAllowlist")).Entries;
            AllowGrid.ItemsSource = allowed;
            AllowGrid.SelectedItem = allowed.FirstOrDefault(a => a.EntryId == chosen);
            var selected = (QuarantineGrid.SelectedItem as QuarantineView)?.ItemId;
            var items = (await _client.SendAsync<QuarantineList>("GetQuarantineItems")).Items;
            QuarantineGrid.ItemsSource = items;
            QuarantineGrid.SelectedItem = items.FirstOrDefault(i => i.ItemId == selected);
        }
        catch (Exception ex) when (Expected(ex))
        {
            // Old numbers stay on screen, but the status line says they are not being updated.
            HealthText.Text = ex is IpcException ipc ? "✖ " + ipc.Message : Display.Monitoring(null);
        }
        finally { _busy = false; }
    }

    private void Filter()
    {
        var text = SearchBox.Text.Trim();
        var selected = (AlertGrid.SelectedItem as AlertRow)?.AlertId;
        var shown = text.Length == 0 ? _rows : _rows.Where(r =>
            $"{r.Time} {r.Program} {r.Decoy} {r.Priority} {r.Status}".Contains(text, StringComparison.CurrentCultureIgnoreCase))
            .ToList();
        AlertGrid.ItemsSource = shown;
        AlertGrid.SelectedItem = shown.FirstOrDefault(r => r.AlertId == selected);
    }

    private void OnSearch(object sender, System.Windows.Controls.TextChangedEventArgs e) => Filter();

    private async void OnRefresh(object sender, System.Windows.RoutedEventArgs e) => await RefreshAsync();

    private async void OnOpen(object sender, System.Windows.RoutedEventArgs e)
    {
        if (AlertGrid.SelectedItem is not AlertRow row) return;
        try
        {
            var detail = await _client.SendAsync<AlertDetail>("GetAlert", new { alertId = row.AlertId });
            _openAlert = row.AlertId;
            _detail = detail;
            PreviewButton.IsEnabled = DeleteButton.IsEnabled = true;
            SaveButton.IsEnabled = false;
            ReportText.Text = "";
            QuarantineButton.IsEnabled = detail.Alert.Program is not null;
            ActionText.Text = "";
            ExpectedButton.IsEnabled = detail.Alert.Status == "Open";
            UndoButton.IsEnabled = detail.Alert.Status == "Benign";
            HappenedText.Text = Display.WhatHappened(detail);
            IdentityText.Text = Display.Identity(detail);
            ScoreText.Text = $"{Display.Tier(detail.Alert.Tier)} (score {detail.Alert.Score} of 100). {Display.ScoreNote}";
            ReasonList.ItemsSource = detail.Reasons.Select(r => $"{r.RuleId} ({r.Points:+0;-0}): {r.Explanation}").ToList();
            EventList.ItemsSource = detail.Events.Select(Display.Event).ToList();
            TreeText.Text = Display.Tree(detail);
            OriginList.ItemsSource = detail.Origin.Select(o => $"{o.Name}: {o.Value ?? "-"} ({o.Label})").ToList();
        }
        catch (Exception ex) when (Expected(ex))
        {
            HappenedText.Text = ex is IpcException ipc ? ipc.Message : "The service cannot be reached.";
            IdentityText.Text = ScoreText.Text = TreeText.Text = "";
            OriginList.ItemsSource = null;
            _detail = null;
            PreviewButton.IsEnabled = SaveButton.IsEnabled = DeleteButton.IsEnabled = false;
            ReportText.Text = "";
            QuarantineButton.IsEnabled = ExpectedButton.IsEnabled = UndoButton.IsEnabled = false;
            ReasonList.ItemsSource = EventList.ItemsSource = null;
        }
        InvestigationTab.IsSelected = true;
    }

    /// <summary>Cancel is the default answer every time.</summary>
    private static bool Agreed(string text, string title) => System.Windows.MessageBox.Show(text, title,
        System.Windows.MessageBoxButton.OKCancel, System.Windows.MessageBoxImage.Warning,
        System.Windows.MessageBoxResult.Cancel) == System.Windows.MessageBoxResult.OK;

    /// <summary>Preview, then a separate confirmation.</summary>
    private async Task ActAsync(string prepare, object subject, string confirm, System.Windows.Controls.TextBlock status)
    {
        try
        {
            var p = await _client.SendAsync<QuarantinePreview>(prepare, subject);
            var details = $"File: {p.Path}\nSHA-256: {p.Sha256}\n{p.Signature}\nReason: {p.Reason}\n{p.Impact}\n{p.Restore}";
            if (!Agreed(details + "\n\nContinue to confirmation?", "Preview")
                || !Agreed($"Confirm this for:\n{p.Path}", "Confirm"))
            {
                status.Text = "Cancelled. Nothing was changed.";
                return;
            }
            await _client.SendAsync<ActionDone>(confirm, new { token = p.Token });
            status.Text = "Done.";
            await RefreshAsync();
        }
        catch (Exception ex) when (Expected(ex))
        {
            status.Text = ex is IpcException ipc ? ipc.Message
                : "No reply from the service. Check the Quarantine tab before trying again.";
        }
    }

    private async void OnQuarantine(object sender, System.Windows.RoutedEventArgs e)
    {
        if (_openAlert is not null)
            await ActAsync("PrepareQuarantine", new { alertId = _openAlert }, "ConfirmQuarantine", ActionText);
    }

    private async void OnRestore(object sender, System.Windows.RoutedEventArgs e) => await RestoreAsync("PrepareRestore");

    private async void OnRestoreCopy(object sender, System.Windows.RoutedEventArgs e) => await RestoreAsync("PrepareRestoreAsCopy");

    private async Task RestoreAsync(string prepare)
    {
        if (QuarantineGrid.SelectedItem is QuarantineView item)
            await ActAsync(prepare, new { itemId = item.ItemId }, "ConfirmRestore", RestoreText);
    }

    private async void OnExpected(object sender, System.Windows.RoutedEventArgs e)
    {
        var answer = System.Windows.MessageBox.Show(
            "Yes: mark this alert as expected AND lower the priority of later reads by this exact program of the same decoy.\n"
            + "No: mark only this alert as expected.\nCancel: change nothing.\n\nThe evidence is kept either way.",
            "Mark as expected", System.Windows.MessageBoxButton.YesNoCancel, System.Windows.MessageBoxImage.Question,
            System.Windows.MessageBoxResult.Cancel);
        if (answer == System.Windows.MessageBoxResult.Cancel || _openAlert is null) return;
        await ChangeAsync("MarkAlertBenign",
            new { alertId = _openAlert, remember = answer == System.Windows.MessageBoxResult.Yes }, ActionText);
    }

    private async void OnUndoExpected(object sender, System.Windows.RoutedEventArgs e)
    {
        if (_openAlert is not null) await ChangeAsync("UndoBenign", new { alertId = _openAlert }, ActionText);
    }

    private async void OnRevoke(object sender, System.Windows.RoutedEventArgs e)
    {
        if (AllowGrid.SelectedItem is AllowView { RevokedUtc: null } entry
            && Agreed($"Stop treating this as expected?\n{entry.Program}\n{entry.Decoy}", "Revoke"))
            await ChangeAsync("RevokeAllow", new { entryId = entry.EntryId }, ActionText);
    }

    private async Task ChangeAsync(string command, object payload, System.Windows.Controls.TextBlock status)
    {
        try
        {
            await _client.SendAsync<ActionDone>(command, payload);
            status.Text = "Saved.";
            if (command != "RevokeAllow")
            {
                ExpectedButton.IsEnabled = command == "UndoBenign";
                UndoButton.IsEnabled = command == "MarkAlertBenign";
            }
            await RefreshAsync();
        }
        catch (Exception ex) when (Expected(ex))
        {
            status.Text = ex is IpcException ipc ? ipc.Message : "The service cannot be reached.";
        }
    }

    private void OnPreview(object sender, System.Windows.RoutedEventArgs e)
    {
        if (_detail is null) return;
        ReportText.Text = ReportBuilder.Build(_detail, Environment.UserName);
        SaveButton.IsEnabled = true;
    }

    /// <summary>Saves exactly the previewed text, with the user's own rights. Nothing is sent anywhere.</summary>
    private async void OnSave(object sender, System.Windows.RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            FileName = "TrackBackZero report.txt", Filter = "Text file (*.txt)|*.txt",
        };
        if (_openAlert is null || dialog.ShowDialog(this) != true) return;
        try { File.WriteAllText(dialog.FileName, ReportText.Text); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ActionText.Text = "The report could not be saved there.";
            return;
        }
        try
        {
            await _client.SendAsync<ActionDone>("RecordExport", new { alertId = _openAlert });
            ActionText.Text = "Report saved.";
        }
        catch (Exception ex) when (Expected(ex)) { ActionText.Text = "Report saved, but the export was not logged."; }
    }

    private async void OnPause(object sender, System.Windows.RoutedEventArgs e)
    {
        var pause = !_paused;
        if (pause && !Agreed("While paused, reads of decoy files are NOT recorded and cannot be recovered later.\n\nPause?",
                "Pause monitoring")) return;
        try
        {
            await _client.SendAsync<ActionDone>("SetMonitoringState", new { paused = pause });
            PauseText.Text = pause ? "Paused." : "Resumed.";
            await RefreshAsync();
        }
        catch (Exception ex) when (Expected(ex))
        {
            PauseText.Text = ex is IpcException ipc ? ipc.Message : "The service cannot be reached.";
        }
    }

    private async void OnDelete(object sender, System.Windows.RoutedEventArgs e)
    {
        if (_openAlert is null || !Agreed("Delete this alert and its evidence? This cannot be undone.", "Delete alert")) return;
        try
        {
            await _client.SendAsync<ActionDone>("DeleteAlert", new { alertId = _openAlert });
            _openAlert = null;
            _detail = null;
            HappenedText.Text = "The alert was deleted.";
            IdentityText.Text = ScoreText.Text = TreeText.Text = ReportText.Text = ActionText.Text = "";
            ReasonList.ItemsSource = EventList.ItemsSource = OriginList.ItemsSource = null;
            QuarantineButton.IsEnabled = ExpectedButton.IsEnabled = UndoButton.IsEnabled = false;
            PreviewButton.IsEnabled = SaveButton.IsEnabled = DeleteButton.IsEnabled = false;
            await RefreshAsync();
        }
        catch (Exception ex) when (Expected(ex))
        {
            ActionText.Text = ex is IpcException ipc ? ipc.Message : "The service cannot be reached.";
        }
    }

    private async void OnClear(object sender, System.Windows.RoutedEventArgs e)
    {
        if (!Agreed("Delete ALL alerts and their evidence? Alerts with a program still in quarantine are kept.", "Delete history")
            || !Agreed("This cannot be undone. Delete now?", "Confirm")) return;
        try
        {
            await _client.SendAsync<ActionDone>("ClearHistory");
            PauseText.Text = "History deleted.";
            await RefreshAsync();
        }
        catch (Exception ex) when (Expected(ex))
        {
            PauseText.Text = ex is IpcException ipc ? ipc.Message : "The service cannot be reached.";
        }
    }
}
