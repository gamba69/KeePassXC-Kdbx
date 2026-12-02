using System.Diagnostics;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Avalonia.Threading;

namespace KeePassXC.Kdbx.CompatibilityTester;

internal sealed class TesterWindow : Window
{
    private readonly TextBox _ykman = new();
    private readonly TextBox _xcVersion = new() { Watermark = "Latest stable (optional version)", Width = 230 };
    private readonly TextBox _kpVersion = new() { Watermark = "Latest stable (optional version)", Width = 230 };
    private readonly TextBlock _environmentStatus = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _summary = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _reportSummary = new() { TextWrapping = TextWrapping.Wrap };
    private readonly CheckBox _checkUpdates = new() { Content = "Check for updates before testing", IsChecked = true };
    private readonly ComboBox _filter = new() { ItemsSource = new[] { "All", "PASS", "FAIL", "NOT TESTED" }, SelectedIndex = 0, Width = 140 };
    private readonly ListBox _resultList = new();
    private readonly TabControl _tabs = new();
    private readonly StackPanel _environmentActions = new() { Spacing = 8 };
    private readonly StackPanel _automaticActions = new() { Spacing = 8 };
    private readonly StackPanel _reportActions = new() { Spacing = 8 };
    private readonly ContentControl _manualContent = new();
    private readonly Control[] _manualCards = new Control[5];
    private readonly TextBlock[] _manualStatus = new TextBlock[5];
    private readonly PortableEnvironment _environment = new(Path.Combine(Root, "environment"));
    private PreparedEnvironment? _prepared;
    private EnvironmentPin? _testedEnvironment;
    private static string Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), Workspace);
    private readonly TextBox _serial = new() { Watermark = "Optional YubiKey serial" };
    private readonly ComboBox _slot = new() { ItemsSource = new[] { "Slot 1", "Slot 2" }, SelectedIndex = 1 };
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _folder = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _totp = new() { FontSize = 20 };

    private readonly StackPanel _actions = new() { Spacing = 8 };
    private readonly ComboBox[] _manual = new ComboBox[5];
    private readonly bool[] _verified = new bool[5];
    private readonly List<Check> _results = [];
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(500) };
    private Suite? _suite;
    private CancellationTokenSource? _cancel;
    private ToolPaths? _testedTools;
    private (string Path, int Slot, string Serial)? _hardware;
    private TotpCredential? _displayTotp;
    private bool _autoCompleted;
    private const string Workspace = "KeePassXC.Kdbx.CompatibilityTester";
    private static readonly string[] ManualNames = ["Database interoperability", "Key file authentication", "YubiKey challenge-response", "TOTP verification", "Passkey authentication"];

    internal TesterWindow()
    {
        Title = "KeePassXC Kdbx Compatibility Tester";
        Width = 1000; Height = 700; MinWidth = 700; MinHeight = 470;
        _ykman.Text = ""; // Hardware is explicitly opt-in; never auto-use a system installation.
        var root = new DockPanel { Margin = new Thickness(14), LastChildFill = true };
        var heading = new StackPanel { Spacing = 3, Margin = new Thickness(0, 0, 0, 10) };
        heading.Children.Add(new TextBlock { Text = Title, FontSize = 20, FontWeight = FontWeight.SemiBold });
        heading.Children.Add(Label("Library " + Suite.LibraryVersion + " · Synthetic test data only"));
        DockPanel.SetDock(heading, Dock.Top); root.Children.Add(heading);
        var footer = new DockPanel { Margin = new Thickness(0, 10, 0, 0), LastChildFill = true };
        var cancelButton = Btn("Stop", () => { _cancel?.Cancel(); return Task.CompletedTask; });
        DockPanel.SetDock(cancelButton, Dock.Right); footer.Children.Add(cancelButton); footer.Children.Add(_status);
        DockPanel.SetDock(footer, Dock.Bottom); root.Children.Add(footer);

        _environmentActions.Children.Add(Label("Verified portable packages are downloaded on demand. Installed password managers are not selected."));
        _environmentActions.Children.Add(new TextBlock { Text = "Version policy", FontWeight = FontWeight.SemiBold });
        _environmentActions.Children.Add(Row(Label("KeePassXC"), _xcVersion));
        _environmentActions.Children.Add(Row(Label("KeePass 2 + KPScript"), _kpVersion));
        _environmentActions.Children.Add(Label("Leave versions blank for Latest stable. Enter a specific numeric release to reproduce a previous test."));
        _environmentActions.Children.Add(_checkUpdates);
        _environmentActions.Children.Add(Row(Btn("Prepare / update", () => Work("Preparing environment", ct => Prepare(false, ct))),
            Btn("Use cached versions", () => Work("Loading cached environment", async ct => { await Prepare(true, ct); _checkUpdates.IsChecked = false; })),
            Btn("Restore run lock", RestoreLock),
            Btn("Reset cache", () => Work("Resetting cache", ct => { _environment.ResetCache(); _prepared = null; InvalidateRun(); RefreshEnvironment(); return Task.CompletedTask; }))));
        _environmentActions.Children.Add(_environmentStatus);
        _environmentActions.Children.Add(Label("Before automated testing, each CLI is checked once. If a required .NET Framework is missing, dependent cases are skipped without starting the executable."));
        _environmentActions.Children.Add(Btn(".NET Framework installation help", () => Work("Opening Microsoft documentation", ct =>
        {
            Process.Start(new ProcessStartInfo(ToolPreflight.InstallHelp) { UseShellExecute = true });
            return Task.CompletedTask;
        })));
        _environmentActions.Children.Add(Label("Optional hardware transport (explicit selection; no automatic downloads or device programming)."));
        _environmentActions.Children.Add(PathRow("ykman", _ykman));
        _environmentActions.Children.Add(Label("Portable configuration isolation is not an OS sandbox. Browser integration can modify Windows registry/native messaging settings; use a disposable Windows user or VM for the passkey test."));

        var auto = new DockPanel { LastChildFill = true };
        _automaticActions.Children.Add(Row(Btn("Run all automated tests", RunAutomatic), Btn("Retry failed", RetryFailed),
            Btn("New test run", () => Work("Preparing synthetic fixtures", ct => { NewRun(); return Task.CompletedTask; })),
            Btn("Open test folder", () => Work("Opening folder", ct => { OpenFolder(); return Task.CompletedTask; }))));
        _automaticActions.Children.Add(_summary);
        _automaticActions.Children.Add(Row(Label("Filter"), _filter));
        DockPanel.SetDock(_automaticActions, Dock.Top); auto.Children.Add(_automaticActions); auto.Children.Add(_resultList);
        _filter.SelectionChanged += (_, _) => RefreshResults();

        _actions.Children.Add(Row(Btn("Prepare manual fixtures", () => Work("Preparing manual fixtures", async ct => { await EnsurePrepared(ct); if (_suite is null) NewRun(); })),
            Btn("Open test folder", () => Work("Opening folder", ct => { OpenFolder(); return Task.CompletedTask; }))));
        _actions.Children.Add(_folder);
        _actions.Children.Add(Label("Public fixture password: " + Suite.Password));
        _manualCards[0] = ManualCard(0, "Open manual-database.kdbx in the selected portable application. Change Notes of Compatibility sample to manual-edit, save and close. Then click Verify edit.",
            Row(LaunchButton("Open in KeePassXC", "manual-database.kdbx"), LaunchButton("Open in KeePass 2", "manual-database.kdbx", true), Btn("Verify edit", () => Verify(0, () => Active().VerifyManualEdit()))));
        _manualCards[1] = ManualCard(1, "Open the fixture with the public test password and manual.keyx. Confirm the sample entry is readable. Close without altering the file. Record PASS only after successful unlock.", LaunchButton("Open in KeePassXC", "manual-keyfile.kdbx"));
        _manualCards[2] = ManualCard(2, "Use an existing HMAC-SHA1 YubiKey slot. No key is programmed. Prepare fixture, open it using the same slot and password, change Notes to manual-edit, save and close. Verify hardware edit, then open the resaved database before recording PASS. OnlyKey is not exercised.",
            Row(_slot, _serial, Btn("Prepare hardware fixture", PrepareHardware), LaunchButton("Open hardware fixture", "manual-hardware.kdbx"), Btn("Verify hardware edit", VerifyHardware), LaunchButton("Open resaved fixture", "manual-hardware-resaved.kdbx")));
        var totpOptions = new StackPanel { Spacing = 4 };
        totpOptions.Children.Add(Row(LaunchButton("Open in KeePassXC", "manual-totp.kdbx"), Btn("Show test TOTP", ShowTotp))); totpOptions.Children.Add(_totp);
        _manualCards[3] = ManualCard(3, "Display TOTP sample in KeePassXC and compare the code in the same time window. Mark the observed result.", totpOptions);
        _manualCards[4] = ManualCard(4, "Use a disposable Windows user or VM and a disposable browser profile/account. Browser integration is deliberately not enabled by the tester because native messaging can change user-level settings. In that isolated OS profile, enable integration, create exactly one test passkey in the source database, save and close. Transfer passkey, then sign in using the restored database. Never use production credentials.",
            Row(LaunchButton("Open source", "manual-passkey-source.kdbx"), Btn("Transfer passkey", () => Verify(4, () => Active().TransferPasskey())), LaunchButton("Open restored", "manual-passkey-restored.kdbx")));
        var manualList = new StackPanel { Spacing = 4 };
        for (int i = 0; i < ManualNames.Length; i++)
        {
            int index = i;
            _manualStatus[i] = Label("NOT TESTED");
            manualList.Children.Add(Row(Btn($"{i + 1}. {ManualNames[i]}", () => { _manualContent.Content = _manualCards[index]; return Task.CompletedTask; }), _manualStatus[i]));
            _manual[i].SelectionChanged += (_, _) => { _manualStatus[index].Text = _manual[index].SelectedItem as string ?? "NOT TESTED"; RefreshResults(); };
        }
        _actions.Children.Add(manualList); _manualContent.Content = _manualCards[0]; _actions.Children.Add(_manualContent);

        _reportActions.Children.Add(_reportSummary);
        _reportActions.Children.Add(Row(Btn("Export JSON + TXT", () => Work("Exporting report", ct => { Export(); return Task.CompletedTask; })), Btn("Open reports folder", () => Work("Opening folder", ct => { OpenFolder(); return Task.CompletedTask; }))));
        _reportActions.Children.Add(Label("Reports include exact release versions, published SHA-256, source URLs, operating system, timestamp and individual statuses. No private credential data is exported."));
        _tabs.ItemsSource = new[] { new TabItem { Header = IconLabel("Environment", "\uE7B8"), Content = Scroll(_environmentActions) },
            new TabItem { Header = IconLabel("Automated", "\uE768"), Content = auto }, new TabItem { Header = IconLabel("Manual", "\uE73E"), Content = Scroll(_actions) },
            new TabItem { Header = IconLabel("Report", "\uE8A5"), Content = Scroll(_reportActions) } };
        _tabs.SelectedIndex = _environment.HasCache ? 1 : 0;
        root.Children.Add(_tabs); Content = root;
        Opened += (_, _) => RestoreWindow();
        RefreshEnvironment(); RefreshResults();
        _timer.Tick += (_, _) =>
        {
            if (_displayTotp is not { } credential) return;
            var now = DateTimeOffset.UtcNow;
            _totp.Text = credential.Generate(now) + "   ·   " + (credential.Period - now.ToUnixTimeSeconds() % credential.Period) + " s remaining";
        };
        Closing += (_, _) => SaveWindow();
        Closed += (_, _) => { _cancel?.Cancel(); _timer.Stop(); };
        _timer.Start();
        _status.Text = "Ready. Prepare environment or run automated tests.";
    }

    private static ScrollViewer Scroll(Control child) => new() { Content = child, Margin = new Thickness(8) };
    private static WrapPanel Row(params Control[] children)
    {
        var panel = new WrapPanel { Orientation = Orientation.Horizontal };
        foreach (var child in children) { child.Margin = new Thickness(0, 3, 8, 3); panel.Children.Add(child); }
        return panel;
    }

    private void RestoreWindow()
    {
        try
        {
            string[] data = File.ReadAllLines(Path.Combine(Root, "window.txt"));
            if (data.Length == 4 && int.TryParse(data[0], out int w) && int.TryParse(data[1], out int h) && int.TryParse(data[2], out int x) && int.TryParse(data[3], out int y))
            {
                Width = Math.Clamp(w, 700, 2500); Height = Math.Clamp(h, 470, 1800);
                var point = new PixelPoint(x, y);
                if (Screens.All.Any(screen => screen.WorkingArea.Contains(point))) Position = point;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
    private void SaveWindow()
    {
        try
        {
            Directory.CreateDirectory(Root);
            if (WindowState == WindowState.Normal) File.WriteAllLines(Path.Combine(Root, "window.txt"), [(int)Width + "", (int)Height + "", Position.X + "", Position.Y + ""]);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
    private void RefreshEnvironment()
    {
        _environmentStatus.Text = _prepared is { } env ? string.Join("\n", env.Pin.Packages.Select(p => $"{p.Name} {p.Version} — SHA-256 verified")) :
            _environment.HasCache ? "Cached archives available. A new disposable session will be prepared before testing." : "Not prepared.";
    }
    private void RefreshResults()
    {
        var selected = _filter.SelectedItem as string ?? "All";
        var filtered = _results.Where(r => selected == "All" || r.Status == selected).ToArray();
        _resultList.ItemsSource = filtered.Select((r, i) => new Border
        {
            Padding = new Thickness(8, 5), Background = i % 2 == 0 ? Brushes.Transparent : new SolidColorBrush(Color.FromArgb(18, 128, 128, 128)),
            Child = new StackPanel { Spacing = 2, Children = { new TextBlock { Text = $"{r.Status}   ·   {r.Id}   ·   {r.ElapsedMs} ms", FontWeight = FontWeight.SemiBold, TextWrapping = TextWrapping.Wrap }, Label(r.Detail) } }
        }).ToArray();
        _summary.Text = $"Reported: {_results.Count}/118   ·   PASS: {_results.Count(r => r.Status == "PASS")}   ·   FAIL: {_results.Count(r => r.Status == "FAIL")}   ·   NOT TESTED: {_results.Count(r => r.Status == "NOT TESTED")}";
        foreach (var check in _results.Where(r => r.Id.StartsWith("Preflight/", StringComparison.Ordinal) && r.Status != "PASS"))
            _summary.Text += "\n" + check.Id + ": " + check.Detail;
        _reportSummary.Text = _summary.Text + "\nManual: " + _manual.Count(c => c?.SelectedItem as string == "PASS") + "/5 passed\n" + (_testedEnvironment is { } pin ? string.Join("\n", pin.Packages.Select(p => p.Name + " " + p.Version)) : "No completed environment snapshot.") + "\n" + (_suite is null ? "No report yet." : "Report folder: " + _suite.Folder);
    }
    private void InvalidateRun()
    {
        _suite = null; _results.Clear(); _testedTools = null; _testedEnvironment = null; _autoCompleted = false; _hardware = null;
        _displayTotp = null; _totp.Text = ""; _folder.Text = ""; Array.Clear(_verified);
        foreach (var combo in _manual) combo.SelectedIndex = 0;
        RefreshResults();
    }
    private async Task Prepare(bool offline, CancellationToken ct, EnvironmentPin? expected = null)
    {
        var xc = _xcVersion.Text?.Trim() ?? ""; var kp = _kpVersion.Text?.Trim() ?? "";
        var env = await Task.Run(() => _environment.Prepare(offline, xc, kp, message => Dispatcher.UIThread.Post(() => _status.Text = message), ct, expected), ct);
        // Results must never be relabeled with another environment. Keep the previous run on disk.
        if (_prepared is not null && _prepared.Pin.Packages.SequenceEqual(env.Pin.Packages))
        {
            // Same verified releases: retain the run and its manual observations.
            // Use fresh executables for the next run; fixtures and report identity remain unchanged.
            _prepared = env; RefreshEnvironment(); return;
        }
        _prepared = env; InvalidateRun(); RefreshEnvironment();
    }
    private Task RestoreLock() => Work("Restoring recorded environment", async ct =>
    {
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Select environment.lock.json", AllowMultiple = false,
            FileTypeFilter = [new FilePickerFileType("Environment lock") { Patterns = ["*.json"] }]
        });
        if (files.Count != 1 || files[0].TryGetLocalPath() is not { } path) return;
        var pin = PortableEnvironment.ReadLock(path);
        _xcVersion.Text = pin.Packages[0].Version; _kpVersion.Text = pin.Packages[1].Version;
        await Prepare(false, ct, pin); _checkUpdates.IsChecked = false;
    });
    private async Task EnsurePrepared(CancellationToken ct)
    {
        if (_prepared is null) await Prepare(_environment.HasCache && _checkUpdates.IsChecked != true, ct);
    }
    private Button LaunchButton(string caption, string file, bool kp = false) => Btn(caption, () => Work("Launching portable application", async ct =>
    {
        await EnsurePrepared(ct); if (_suite is null) NewRun();
        PortableEnvironment.Launch(_prepared!, Active().Folder, file, kp);
    }));

    private static TextBlock Label(string text) => new() { Text = text, TextWrapping = TextWrapping.Wrap };
    private static Control IconLabel(string text, string icon) => new StackPanel
    {
        Orientation = Orientation.Horizontal, Spacing = 6,
        Children = { new TextBlock { Text = icon, FontFamily = new FontFamily("Segoe Fluent Icons, Segoe MDL2 Assets"), FontSize = 14, VerticalAlignment = VerticalAlignment.Center },
            new TextBlock { Text = text, VerticalAlignment = VerticalAlignment.Center } }
    };
    private static Button Btn(string text, Func<Task> action)
    {
        // Windows system glyphs, no bundled font or additional runtime dependency.
        string icon = text switch
        {
            "Stop" => "\uE71A", "Prepare / update" => "\uE896", "Retry failed" or "Use cached versions" => "\uE72C",
            "Reset cache" => "\uE74D", "Run all automated tests" => "\uE768", "Export JSON + TXT" => "\uE74E",
            "Restore run lock" => "\uE72B", _ when text.StartsWith("Open", StringComparison.Ordinal) => "\uE8A7",
            _ when text.StartsWith("Verify", StringComparison.Ordinal) => "\uE73E", _ => ""
        };
        var button = new Button { Content = icon.Length == 0 ? text : IconLabel(text, icon), Margin = new Thickness(0, 2, 8, 2) };
        button.Click += async (_, _) => await action();
        return button;
    }

    private Control PathRow(string name, TextBox box)
    {
        var panel = new DockPanel { LastChildFill = true };
        var label = new TextBlock { Text = name, Width = 120, VerticalAlignment = VerticalAlignment.Center };
        DockPanel.SetDock(label, Dock.Left); panel.Children.Add(label);
        var browse = Btn("Browse…", async () =>
        {
            if (_cancel is not null) return;
            try
            {
                var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
                {
                    Title = "Select " + name + " executable", AllowMultiple = false,
                    FileTypeFilter = [new FilePickerFileType("Windows executable") { Patterns = ["*.exe"] }]
                });
                if (files.Count == 1) box.Text = files[0].TryGetLocalPath() ?? "";
            }
            catch { _status.Text = "File picker unavailable."; }
        });
        DockPanel.SetDock(browse, Dock.Right); panel.Children.Add(browse); panel.Children.Add(box);
        return panel;
    }

    private Control ManualCard(int index, string instruction, Control? additional = null)
    {
        var stack = new StackPanel { Spacing = 4 };
        stack.Children.Add(new TextBlock { Text = $"{index + 1}. {ManualNames[index]}", FontWeight = FontWeight.SemiBold });
        stack.Children.Add(Label(instruction));
        if (additional is not null) stack.Children.Add(additional);
        var choice = new ComboBox { ItemsSource = new[] { "NOT TESTED", "PASS", "FAIL" }, SelectedIndex = 0, Width = 180 };
        _manual[index] = choice;
        choice.SelectionChanged += (_, _) =>
        {
            if (choice.SelectedIndex == 1 && (_suite is null || (index is 0 or 2 or 3 or 4 && !_verified[index])))
            {
                choice.SelectedIndex = 0;
                _status.Text = "Complete the required tester verification before recording PASS.";
            }
        };
        stack.Children.Add(choice);
        return new Border { BorderThickness = new Thickness(1), BorderBrush = Brushes.Gray, CornerRadius = new CornerRadius(6), Padding = new Thickness(12), Child = stack };
    }

    private Suite Active() => _suite ?? throw new InvalidOperationException("Start a new test run first.");
    private ToolPaths Paths() => (_prepared?.Tools ?? new("", "", "", "")) with { Ykman = _ykman.Text?.Trim() ?? "" };
    private void NewRun()
    {
        var next = new Suite(Path.Combine(Root, "workspace"));
        next.PrepareManual();
        _suite = next; _results.Clear(); _testedTools = null; _testedEnvironment = null; _hardware = null; _autoCompleted = false; _displayTotp = null; _totp.Text = "";
        Array.Clear(_verified);
        foreach (var combo in _manual) combo.SelectedIndex = 0;
        _folder.Text = "Test folder: " + next.Folder;
        RefreshResults();
    }

    private async Task Work(string message, Func<CancellationToken, Task> work)
    {
        if (_cancel is not null) return;
        using var cancel = new CancellationTokenSource();
        _cancel = cancel; _actions.IsEnabled = _environmentActions.IsEnabled = _automaticActions.IsEnabled = _reportActions.IsEnabled = false;
        _status.Text = message + "…";
        try { await work(cancel.Token); _status.Text = message + " — complete."; }
        catch (OperationCanceledException) { _status.Text = "Cancelled. Unfinished tests are not certified."; }
        catch (Exception ex) { _status.Text = message + " — FAIL: " + (ex is PortableEnvironmentException or InvalidOperationException ? ex.Message : Suite.SafeError(ex)); }
        finally { _cancel = null; _actions.IsEnabled = _environmentActions.IsEnabled = _automaticActions.IsEnabled = _reportActions.IsEnabled = true; RefreshResults(); }
    }

    private Task RunAutomatic() => Work("Automated tests", async ct =>
    {
        if (_checkUpdates.IsChecked == true || _prepared is null)
            await Prepare(_checkUpdates.IsChecked != true && _environment.HasCache, ct);
        if (_suite is null) NewRun();
        _results.Clear(); _autoCompleted = false; RefreshResults();
        // Automatic fixtures have unique names per run; use a separate sub-run so repeated automation never overwrites files.
        var suite = new Suite(Active().Folder);
        var paths = Paths(); _testedTools = paths; _testedEnvironment = _prepared?.Pin;
        await Task.Run(() => suite.RunAll(paths, r => Dispatcher.UIThread.Invoke(() =>
        {
            _results.Add(r);
            RefreshResults();
        }), ct), ct);
        _autoCompleted = true;
        RefreshResults();
        Export();
    });

    private Task RetryFailed() => Work("Retrying failed tests", async ct =>
    {
        if (_prepared is null || _testedEnvironment is null || !_autoCompleted || !_prepared.Pin.Packages.SequenceEqual(_testedEnvironment.Packages))
            throw new InvalidOperationException("Complete an automated run first.");
        var failed = _results.Where(r => r.Status == "FAIL").Select(r => r.Id).ToHashSet(StringComparer.Ordinal);
        if (failed.Count == 0) return;
        // A failed preflight or mid-run infrastructure error may have skipped dependent cases.
        bool retryXc = failed.Any(id => id == "Preflight/KeePassXC" || id.StartsWith("KeePassXC/", StringComparison.Ordinal) || id.StartsWith("Conversion/", StringComparison.Ordinal));
        bool retryKp = failed.Any(id => id == "Preflight/KPScript" || id.StartsWith("KeePass2/", StringComparison.Ordinal));
        foreach (var result in _results.Where(r => r.Status == "NOT TESTED"))
            if ((retryXc && (result.Id.StartsWith("KeePassXC/", StringComparison.Ordinal) || result.Id.StartsWith("Conversion/", StringComparison.Ordinal))) ||
                (retryKp && result.Id.StartsWith("KeePass2/", StringComparison.Ordinal))) failed.Add(result.Id);
        var suite = new Suite(Active().Folder);
        var paths = _testedTools ?? Paths();
        _autoCompleted = false;
        await Task.Run(() => suite.RunAll(paths, r => Dispatcher.UIThread.Invoke(() =>
        {
            int index = _results.FindIndex(existing => existing.Id == r.Id);
            if (index >= 0) _results[index] = r;
            else _results.Add(r);
            RefreshResults();
        }), ct, failed), ct);
        _autoCompleted = true; Export();
    });

    private Task Verify(int index, Action check) => Work(ManualNames[index], async ct =>
    {
        _verified[index] = false; _manual[index].SelectedIndex = 0;
        await Task.Run(check, ct);
        _verified[index] = true;
    });

    private Task ShowTotp() => Work("Reading TOTP fixture", async ct =>
    {
        _displayTotp = await Task.Run(() => Active().LoadTotp(), ct);
        _verified[3] = true;
    });

    private Task PrepareHardware() => Work("Preparing hardware fixture; touch the key when requested", async ct =>
    {
        await EnsurePrepared(ct); if (_suite is null) NewRun();
        var paths = Paths(); var slot = _slot.SelectedIndex + 1; var serial = _serial.Text?.Trim() ?? "";
        var suite = Active();
        if (!File.Exists(paths.Ykman)) throw new InvalidOperationException("Select ykman.exe first.");
        _verified[2] = false; _manual[2].SelectedIndex = 0;
        await Task.Run(() => suite.PrepareHardware(paths.Ykman, slot, serial, ct), ct);
        _hardware = (paths.Ykman, slot, serial);
    });

    private Task VerifyHardware() => Work("Verifying hardware fixture; touch the key when requested", async ct =>
    {
        var hardware = _hardware ?? throw new InvalidOperationException("Prepare hardware first.");
        _verified[2] = false; _manual[2].SelectedIndex = 0;
        await Task.Run(() => Active().VerifyHardware(hardware.Path, hardware.Slot, hardware.Serial, ct), ct);
        _verified[2] = true;
    });

    private void OpenFolder() => Process.Start(new ProcessStartInfo(Active().Folder) { UseShellExecute = true });
    private void Export()
    {
        var suite = Active();
        var results = _results.ToList();
        results.Add(new("Automated matrix", !_autoCompleted ? "NOT TESTED" : _results.Any(r => r.Status == "FAIL") ? "FAIL" : _results.Any(r => r.Status == "NOT TESTED") ? "NOT TESTED" : "PASS", _autoCompleted ? "All planned automated cases reported; inspect individual statuses." : "Not started or incomplete.", 0));
        for (int i = 0; i < _manual.Length; i++)
            results.Add(new("Manual/" + ManualNames[i], _manual[i].SelectedItem as string ?? "NOT TESTED", "Operator observation; automated prerequisites applied where available.", 0));
        results.Add(new("Manual/OnlyKey", "NOT TESTED", "No OnlyKey-specific transport supplied.", 0));
        var pin = _testedEnvironment ?? _prepared?.Pin;
        Suite.Export(suite.Folder, (_testedTools ?? Paths()) with { Ykman = _hardware?.Path ?? "" }, results, pin);
        if (pin is not null) PortableEnvironment.WriteLock(Path.Combine(suite.Folder, "environment.lock.json"), pin);
    }
}
