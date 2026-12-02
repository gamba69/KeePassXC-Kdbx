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
    private readonly TextBox _xc = new(), _kp = new(), _kps = new(), _ykman = new();
    private readonly TextBox _serial = new() { Watermark = "Optional YubiKey serial" };
    private readonly ComboBox _slot = new() { ItemsSource = new[] { "Slot 1", "Slot 2" }, SelectedIndex = 1 };
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _folder = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _totp = new() { FontSize = 20 };
    private readonly TextBox _log = new() { IsReadOnly = true, AcceptsReturn = true, Height = 220, TextWrapping = TextWrapping.Wrap };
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
        Width = 940; Height = 850; MinWidth = 680; MinHeight = 500;
        _xc.Text = ExternalTool.Detect("keepassxc-cli.exe", "KeePassXC");
        _kp.Text = ExternalTool.Detect("KeePass.exe", "KeePass Password Safe 2", "KeePass 2");
        _kps.Text = ExternalTool.Detect("KPScript.exe", "KeePass Password Safe 2", "KeePass 2");
        _ykman.Text = ExternalTool.Detect("ykman.exe", "Yubico/YubiKey Manager", "Yubico/YubiKey Manager CLI", "Programs/Python/Python313/Scripts");
        var root = new StackPanel { Margin = new Thickness(20), Spacing = 10 };
        root.Children.Add(new TextBlock { Text = Title, FontSize = 24, FontWeight = FontWeight.SemiBold });
        root.Children.Add(Label("Library " + Suite.LibraryVersion + " — use synthetic test data only. Never open your production database here."));
        root.Children.Add(Label("External executables (detected automatically; edit paths for portable installations). KPScript and ykman are optional and must be installed separately."));
        root.Children.Add(PathRow("KeePassXC CLI", _xc));
        root.Children.Add(PathRow("KeePass 2", _kp));
        root.Children.Add(PathRow("KPScript", _kps));
        root.Children.Add(PathRow("ykman", _ykman));
        var top = new WrapPanel { Orientation = Orientation.Horizontal };
        top.Children.Add(Btn("New test run", () => Work("Preparing synthetic fixtures", ct => { NewRun(); return Task.CompletedTask; })));
        top.Children.Add(Btn("Run all automated tests", RunAutomatic));
        top.Children.Add(Btn("Open test folder", () => Work("Opening folder", ct => { OpenFolder(); return Task.CompletedTask; })));
        top.Children.Add(Btn("Export report", () => Work("Exporting report", ct => { Export(); return Task.CompletedTask; })));
        _actions.Children.Add(top);
        _actions.Children.Add(_folder);
        _actions.Children.Add(Label("Test database password (public synthetic fixture): " + Suite.Password));
        _actions.Children.Add(new TextBlock { Text = "Five manual scenarios", FontWeight = FontWeight.SemiBold, FontSize = 18 });
        _actions.Children.Add(ManualCard(0, "Open manual-database.kdbx in KeePassXC (or KeePass 2). Change the Notes of Compatibility sample to manual-edit, save and close. Then click Verify edit. Use KeePass 2 to exercise its GUI if KPScript is unavailable.",
            Btn("Verify edit", () => Verify(0, () => Active().VerifyManualEdit()))));
        _actions.Children.Add(ManualCard(1, "Open manual-keyfile.kdbx in KeePassXC with the public test password and manual.keyx. Confirm the sample entry is readable. Close without altering the file. Select PASS only after observing the successful unlock."));
        var hardwareOptions = new WrapPanel { Orientation = Orientation.Horizontal };
        hardwareOptions.Children.Add(_slot); hardwareOptions.Children.Add(_serial);
        hardwareOptions.Children.Add(Btn("Prepare hardware fixture", PrepareHardware));
        hardwareOptions.Children.Add(Btn("Verify hardware edit", VerifyHardware));
        _actions.Children.Add(ManualCard(2, "Optional: use an existing HMAC-SHA1 YubiKey slot. No key is programmed. Select the slot and optional serial, prepare the fixture (touch when requested), then open manual-hardware.kdbx in KeePassXC using the same slot and test password. Change Notes to manual-edit, save and close. Verify hardware edit, then open manual-hardware-resaved.kdbx in KeePassXC before selecting PASS. OnlyKey is not exercised by the ykman adapter.", hardwareOptions));
        var totpOptions = new StackPanel { Spacing = 4 };
        totpOptions.Children.Add(Btn("Show test TOTP", ShowTotp)); totpOptions.Children.Add(_totp);
        _actions.Children.Add(ManualCard(3, "Open manual-totp.kdbx in KeePassXC and display the code for TOTP sample. Compare with the tester during the same period (avoid the last seconds of the window). Mark the observed result.", totpOptions));
        _actions.Children.Add(ManualCard(4, "Use a disposable account on a WebAuthn test service. Open manual-passkey-source.kdbx in KeePassXC, enable its browser integration, create exactly one test passkey and save/close. Click Transfer passkey. Close the source database, open manual-passkey-restored.kdbx and sign in to the same test account using its restored passkey. Mark PASS only if the sign-in succeeds. Do not use a personal or production account.",
            Btn("Transfer passkey", () => Verify(4, () => Active().TransferPasskey()))));
        root.Children.Add(_actions);
        root.Children.Add(Btn("Cancel running operation", () => { _cancel?.Cancel(); return Task.CompletedTask; }));
        root.Children.Add(_status);
        root.Children.Add(_log);
        Content = new ScrollViewer { Content = root };
        _timer.Tick += (_, _) =>
        {
            if (_displayTotp is not { } credential) return;
            var now = DateTimeOffset.UtcNow;
            _totp.Text = credential.Generate(now) + "   ·   " + (credential.Period - now.ToUnixTimeSeconds() % credential.Period) + " s remaining";
        };
        Closed += (_, _) => { _cancel?.Cancel(); _timer.Stop(); };
        _timer.Start();
        _status.Text = "Select New test run or Run all automated tests.";
    }

    private static TextBlock Label(string text) => new() { Text = text, TextWrapping = TextWrapping.Wrap };
    private static Button Btn(string text, Func<Task> action)
    {
        var button = new Button { Content = text, Margin = new Thickness(0, 2, 8, 2) };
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
    private ToolPaths Paths() => new(_xc.Text?.Trim() ?? "", _kp.Text?.Trim() ?? "", _kps.Text?.Trim() ?? "", _ykman.Text?.Trim() ?? "");
    private void NewRun()
    {
        var next = new Suite(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), Workspace));
        next.PrepareManual();
        _suite = next; _results.Clear(); _log.Text = ""; _testedTools = null; _hardware = null; _autoCompleted = false; _displayTotp = null; _totp.Text = "";
        Array.Clear(_verified);
        foreach (var combo in _manual) combo.SelectedIndex = 0;
        _folder.Text = "Test folder: " + next.Folder;
    }

    private async Task Work(string message, Func<CancellationToken, Task> work)
    {
        if (_cancel is not null) return;
        using var cancel = new CancellationTokenSource();
        _cancel = cancel; _actions.IsEnabled = false;
        _xc.IsEnabled = _kp.IsEnabled = _kps.IsEnabled = _ykman.IsEnabled = false;
        _status.Text = message + "…";
        try { await work(cancel.Token); _status.Text = message + " — complete."; }
        catch (OperationCanceledException) { _status.Text = "Cancelled. Unfinished tests are not certified."; }
        catch (Exception ex) { _status.Text = message + " — FAIL: " + Suite.SafeError(ex); }
        finally { _cancel = null; _actions.IsEnabled = true; _xc.IsEnabled = _kp.IsEnabled = _kps.IsEnabled = _ykman.IsEnabled = true; }
    }

    private Task RunAutomatic() => Work("Automated tests", async ct =>
    {
        if (_suite is null) NewRun();
        _results.Clear(); _log.Text = ""; _autoCompleted = false;
        // Automatic fixtures have unique names per run; use a separate sub-run so repeated automation never overwrites files.
        var suite = new Suite(Active().Folder);
        var paths = Paths(); _testedTools = paths;
        await Task.Run(() => suite.RunAll(paths, r => Dispatcher.UIThread.Invoke(() =>
        {
            _results.Add(r);
            _log.Text += $"[{r.Status}] {r.Id} ({r.ElapsedMs} ms): {r.Detail}\n";
        }), ct), ct);
        _autoCompleted = true;
        _log.Text += $"\nPASS: {_results.Count(r => r.Status == "PASS")} / FAIL: {_results.Count(r => r.Status == "FAIL")} / NOT TESTED: {_results.Count(r => r.Status == "NOT TESTED")}\n";
        Export();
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
        Suite.Export(suite.Folder, _testedTools ?? Paths(), results);
    }
}
