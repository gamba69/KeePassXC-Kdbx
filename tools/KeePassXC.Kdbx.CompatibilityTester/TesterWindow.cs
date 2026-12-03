using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace KeePassXC.Kdbx.CompatibilityTester;

[SupportedOSPlatform("windows")]
internal sealed class TesterWindow
{
    private const string WindowClassName = "KeePassXC.Kdbx.CompatibilityTester.Win32";
    private const string Caption = "KeePassXC Kdbx Compatibility Tester";
    private const string Workspace = "KeePassXC.Kdbx.CompatibilityTester";
    private static readonly string[] ManualNames = ["Database interoperability", "Key file authentication", "YubiKey challenge-response", "TOTP verification", "Passkey authentication"];
    private static readonly string[] Outcomes = ["NOT TESTED", "PASS", "FAIL"];
    private static string Root => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), Workspace);
    private static TesterWindow? _current;
    private readonly PortableEnvironment _environment = new(Path.Combine(Root, "environment"));
    private readonly List<Check> _results = [];
    private readonly List<Check> _visibleResults = [];
    private readonly bool[] _verified = new bool[5];
    private readonly Control[] _manual = new Control[5];
    private readonly List<Placement> _controls = [];
    private readonly Dictionary<int, Action<int>> _commands = [];
    private readonly UiContext _dispatcher;
    private readonly nint _instance;
    private readonly int _dpi;
    private nint _hwnd, _font, _tabs, _resultList, _progress;
    private bool _ownsFont, _ready, _closing;
    private int _nextId = 100, _page, _scenario;
    private Control _ykman = null!, _xcVersion = null!, _kpVersion = null!, _environmentStatus = null!, _summary = null!,
        _reportSummary = null!, _checkUpdates = null!, _filter = null!, _serial = null!, _slot = null!, _status = null!,
        _folder = null!, _totp = null!, _manualPicker = null!, _detail = null!, _stop = null!;
    private PreparedEnvironment? _prepared;
    private EnvironmentPin? _testedEnvironment;
    private Suite? _suite;
    private CancellationTokenSource? _cancel;
    private ToolPaths? _testedTools;
    private (string Path, int Slot, string Serial)? _hardware;
    private TotpCredential? _displayTotp;
    private bool _autoCompleted;

    // Window coordinates are logical 96-DPI units. Native controls and fonts follow system DPI.
    private sealed record Placement(Control Control, int Page, int Scenario, int X, int Y, int Width, int Height,
        bool StretchWidth, bool StretchHeight, bool Footer, bool Interactive);
    private sealed class Control(nint handle, string[]? choices = null)
    {
        internal nint Handle { get; } = handle;
        internal string Text { get => Native.ReadText(Handle); set => Native.SetText(Handle, value); }
        internal int SelectedIndex { get => (int)Native.Send(Handle, Native.CbGet, 0, 0); set => Native.Send(Handle, Native.CbSet, unchecked((nuint)value), 0); }
        internal string? SelectedItem => choices is not null && SelectedIndex >= 0 && SelectedIndex < choices.Length ? choices[SelectedIndex] : null;
        internal bool IsChecked { get => Native.Send(Handle, Native.BmGet, 0, 0) == 1; set => Native.Send(Handle, Native.BmSet, value ? 1u : 0u, 0); }
    }

    // Async continuations and worker progress are serialized on the window thread. Keep the
    // message loop alive until cancellation completes; no callback targets a destroyed window.
    private sealed class UiContext(nint hwnd) : SynchronizationContext
    {
        private readonly int _thread = Environment.CurrentManagedThreadId;
        private readonly ConcurrentQueue<(SendOrPostCallback Callback, object? State)> _queue = new();
        public override void Post(SendOrPostCallback d, object? state)
        {
            _queue.Enqueue((d, state));
            if (Native.Post(hwnd, Native.Dispatch, 0, 0) == 0) throw new InvalidOperationException("UI dispatcher unavailable.");
        }
        public override void Send(SendOrPostCallback d, object? state)
        {
            if (Environment.CurrentManagedThreadId == _thread) { d(state); return; }
            var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Post(_ => { try { d(state); completion.SetResult(); } catch (Exception ex) { completion.SetException(ex); } }, null);
            completion.Task.GetAwaiter().GetResult();
        }
        internal void Drain()
        {
            while (_queue.TryDequeue(out var work)) work.Callback(work.State);
        }
    }

    private TesterWindow()
    {
        _instance = Native.GetModuleHandle(null);
        _dpi = (int)Native.GetDpiForSystem();
        if (_dpi <= 0) _dpi = 96;
        RegisterWindow();
        _current = this;
        _hwnd = Native.CreateWindow(0x10000, WindowClassName, Caption, Native.OverlappedWindow | 0x02000000,
            int.MinValue, int.MinValue, Scale(1000), Scale(700), 0, 0, _instance, 0);
        if (_hwnd == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
        _dispatcher = new UiContext(_hwnd);
        SynchronizationContext.SetSynchronizationContext(_dispatcher);
        _font = Native.CreateFont(-Scale(12), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI");
        _ownsFont = _font != 0;
        if (!_ownsFont) _font = Native.GetStockObject(17);
        BuildControls();
        _ready = true;
        RestoreWindow();
        RefreshEnvironment(); RefreshResults();
        SelectPage(_environment.HasCache ? 1 : 0);
        _status.Text = "Ready. Prepare environment or run automated tests.";
        Native.SetTimer(_hwnd, 1, 500, 0);
    }

    internal static int Run()
    {
        try
        {
            var window = new TesterWindow();
            Native.ShowWindow(window._hwnd, 5);
            int result;
            Native.Msg msg;
            while ((result = Native.GetMessage(out msg, 0, 0, 0)) > 0)
            {
                if (Native.IsDialogMessage(window._hwnd, ref msg) != 0) continue;
                Native.TranslateMessage(ref msg); Native.DispatchMessage(ref msg);
            }
            return result < 0 ? 1 : (int)msg.WParam;
        }
        catch (Exception ex)
        {
            Native.MessageBox(0, "Cannot start the Compatibility Tester: " + Suite.SafeError(ex), Caption, 0x10);
            return 1;
        }
        finally
        {
            if (_current is { } window && window._ownsFont) Native.DeleteObject(window._font);
            _current = null;
            SynchronizationContext.SetSynchronizationContext(null);
        }
    }

    private unsafe void RegisterWindow()
    {
        Native.CommonControls controls = new() { Size = (uint)sizeof(Native.CommonControls), Classes = 0x4028 };
        if (Native.InitCommonControlsEx(ref controls) == 0) throw new InvalidOperationException("Cannot initialize Windows common controls.");
        fixed (char* name = WindowClassName)
        {
            Native.WindowClass cls = new() { Size = (uint)sizeof(Native.WindowClass), Instance = _instance,
                Procedure = (nint)(delegate* unmanaged<nint, uint, nuint, nint, nint>)&WindowProcedure,
                ClassName = (nint)name, Cursor = Native.LoadCursor(0, 32512), Icon = Native.LoadIcon(0, 32512), Background = 16 };
            if (Native.RegisterClass(ref cls) == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
        }
    }

    [UnmanagedCallersOnly]
    private static nint WindowProcedure(nint hwnd, uint message, nuint wp, nint lp)
    {
        try
        {
            if (_current is { } window) return window.HandleMessage(hwnd, message, wp, lp);
        }
        catch (Exception ex)
        {
            // Never allow a managed exception to cross the reverse P/Invoke boundary.
            Native.MessageBox(hwnd, Suite.SafeError(ex), Caption, 0x10);
        }
        return Native.DefWindowProc(hwnd, message, wp, lp);
    }

    private unsafe nint HandleMessage(nint hwnd, uint message, nuint wp, nint lp)
    {
        switch (message)
        {
            case Native.GetMinMaxInfo:
                var limits = (Native.MinMax*)lp;
                limits->MinTrack.X = Scale(920); limits->MinTrack.Y = Scale(650); return 0;
            case Native.Size: if (_ready) Layout(); return 0;
            case Native.Command:
                if (_ready && _commands.TryGetValue((int)(wp & 0xFFFF), out var callback)) callback((int)((wp >> 16) & 0xFFFF));
                return 0;
            case Native.Notify:
                if (_ready && lp != 0 && ((Native.NotifyHeader*)lp)->Hwnd == _tabs && ((Native.NotifyHeader*)lp)->Code == -551)
                    SelectPage((int)Native.Send(_tabs, Native.TabGet, 0, 0));
                return 0;
            case Native.Dispatch: _dispatcher.Drain(); return 0;
            case Native.Timer: UpdateTotp(); return 0;
            case Native.DrawItem:
                if (lp != 0 && ((Native.DrawItemData*)lp)->Hwnd == _resultList && _resultList != 0)
                { DrawResult(ref *(Native.DrawItemData*)lp); return 1; }
                break;
            case Native.Close:
                if (_cancel is not null)
                {
                    _closing = true; _cancel.Cancel(); _status.Text = "Cancelling before closing…";
                    return 0;
                }
                SaveWindow(); Native.DestroyWindow(hwnd); return 0;
            case Native.Destroy: Native.KillTimer(hwnd, 1); Native.PostQuitMessage(0); return 0;
        }
        return Native.DefWindowProc(hwnd, message, wp, lp);
    }

    private int Scale(int value) => (int)Math.Round(value * _dpi / 96.0);
    private Control Add(string cls, string text, uint style, int page, int x, int y, int w, int h,
        bool sw = false, bool sh = false, bool footer = false, bool interactive = false, int scenario = -1,
        string[]? choices = null, Action<int>? command = null, uint ex = 0)
    {
        int id = _nextId++;
        nint handle = Native.CreateWindow(ex, cls, text, Native.Child | style, 0, 0, 10, 10, _hwnd, id, _instance, 0);
        if (handle == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
        Native.Send(handle, Native.SetFont, (nuint)_font, 1);
        var control = new Control(handle, choices);
        _controls.Add(new(control, page, scenario, x, y, w, h, sw, sh, footer, interactive));
        if (command is not null) _commands.Add(id, command);
        return control;
    }
    private Control Label(int page, string text, int x, int y, int w, int h = 23, bool sw = false, int scenario = -1) =>
        Add("STATIC", text, 0, page, x, y, w, h, sw: sw, scenario: scenario);
    private Control Edit(int page, string text, int x, int y, int w, int h = 25, bool sw = false, int scenario = -1) =>
        Add("EDIT", text, Native.TabStop | 0x80, page, x, y, w, h, sw: sw, interactive: true, scenario: scenario, ex: 0x200);
    private Control ReadOnly(int page, string text, int x, int y, int w, int h, bool sw = true, bool sh = false, int scenario = -1) =>
        Add("EDIT", text, Native.TabStop | Native.VScroll | 0x804 | 0x40, page, x, y, w, h, sw: sw, sh: sh, scenario: scenario, ex: 0x200);
    private Control Combo(int page, string[] values, int index, int x, int y, int w, Action? changed = null, int scenario = -1, bool interactive = true)
    {
        var combo = Add("COMBOBOX", "", Native.TabStop | Native.VScroll | 3, page, x, y, w, 200, interactive: interactive,
            scenario: scenario, choices: values, command: code => { if (code == 1) changed?.Invoke(); });
        foreach (string value in values) Native.SendText(combo.Handle, Native.CbAdd, 0, value);
        combo.SelectedIndex = index;
        return combo;
    }
    private Control Button(int page, string text, int x, int y, int w, Func<Task> action, int scenario = -1, bool footer = false, bool interactive = true) =>
        Add("BUTTON", text, Native.TabStop, page, x, y, w, 28, footer: footer, interactive: interactive, scenario: scenario,
            command: code => { if (code == 0) _ = InvokeAction(action); });
    private async Task InvokeAction(Func<Task> action)
    {
        try { await action(); }
        catch (Exception ex) { _status.Text = Suite.SafeError(ex); }
        finally { if (_closing && _cancel is null) Native.Post(_hwnd, Native.Close, 0, 0); }
    }
    private static Task Done(Action action) { action(); return Task.CompletedTask; }
    private void BuildControls()
    {
        _tabs = Native.CreateWindow(0, "SysTabControl32", "", Native.Child | Native.TabStop | 0x04000000, 0, 0, 10, 10, _hwnd, 50, _instance, 0);
        if (_tabs == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
        Native.Send(_tabs, Native.SetFont, (nuint)_font, 1);
        string[] tabs = ["Environment", "Automated", "Manual", "Report"];
        for (int i = 0; i < tabs.Length; i++) Native.AddTab(_tabs, i, tabs[i]);
        Native.ShowWindow(_tabs, 5);
        Label(-1, Caption + "  |  Library " + Suite.LibraryVersion + "  |  Synthetic data only", 12, 12, 875, sw: true);
        _status = Add("STATIC", "", 0, -1, 12, -48, 760, 40, sw: true, footer: true);
        _stop = Button(-1, "Stop", 790, -44, 85, () => Done(() => _cancel?.Cancel()), footer: true, interactive: false);

        Label(0, "Verified portable packages are downloaded on demand. Installed password managers are not selected.", 24, 82, 840, 34, true);
        Label(0, "KeePassXC version", 24, 124, 160); _xcVersion = Edit(0, "", 200, 120, 220);
        Label(0, "KeePass 2 + KPScript", 24, 155, 170); _kpVersion = Edit(0, "", 200, 151, 220);
        Label(0, "Leave blank for latest stable; enter a release number to pin it.", 435, 123, 430, 55, true);
        _checkUpdates = Add("BUTTON", "Check for updates before testing", Native.TabStop | 3, 0, 24, 186, 380, 25, interactive: true);
        _checkUpdates.IsChecked = true;
        Button(0, "Prepare / update", 24, 220, 150, () => Work("Preparing environment", ct => Prepare(false, ct)));
        Button(0, "Use cached versions", 182, 220, 155, () => Work("Loading cached environment", async ct => { await Prepare(true, ct); _checkUpdates.IsChecked = false; }));
        Button(0, "Restore run lock", 345, 220, 145, RestoreLock);
        Button(0, "Reset cache", 498, 220, 115, () => Work("Resetting cache", ct => Done(() =>
        {
            if (Native.MessageBox(_hwnd, "Remove cached archives and the active cache lock? Reports and sessions are retained.", Caption, 0x24) != 6) throw new OperationCanceledException();
            _environment.ResetCache(); _prepared = null; InvalidateRun(); RefreshEnvironment();
        })));
        _environmentStatus = ReadOnly(0, "", 24, 258, 840, 86);
        Label(0, "CLI prerequisites are checked once before testing. Missing runtimes block dependent cases without starting the executable.", 24, 354, 840, 40, true);
        Button(0, ".NET Framework installation help", 24, 394, 255, () => Work("Opening Microsoft documentation", ct => Done(() => Process.Start(new ProcessStartInfo(ToolPreflight.InstallHelp) { UseShellExecute = true }))));
        Label(0, "Optional ykman.exe (no device programming)", 24, 435, 840, 23, true);
        _ykman = Edit(0, "", 24, 460, 670, sw: true);
        Button(0, "Browse…", 710, 459, 100, () => Done(() =>
        {
            if (_cancel is not null) return;
            string? path = Native.PickFile(_hwnd, "Select ykman executable", "Windows executable\0*.exe\0\0");
            if (path is not null) _ykman.Text = path;
        }));
        // Align the browse button with the right edge of its expanding path field.
        _controls[^1] = _controls[^1] with { X = -164 };
        Label(0, "Portable configuration is not an OS sandbox. Use a disposable Windows user or VM for the passkey scenario.", 24, 497, 840, 40, true);

        Button(1, "Run all automated tests", 24, 82, 190, RunAutomatic);
        Button(1, "Retry failed", 222, 82, 110, RetryFailed);
        Button(1, "New test run", 340, 82, 110, () => Work("Preparing synthetic fixtures", ct => Done(NewRun)));
        Button(1, "Open test folder", 458, 82, 135, () => Work("Opening folder", ct => Done(OpenFolder)));
        _summary = ReadOnly(1, "", 24, 118, 840, 65);
        Label(1, "Filter", 24, 194, 50); _filter = Combo(1, ["All", "PASS", "FAIL", "NOT TESTED"], 0, 80, 190, 150, RefreshResults, interactive: false);
        _progress = Add("msctls_progress32", "", 0, 1, 248, 193, 616, 20, sw: true).Handle;
        Native.Send(_progress, 0x406, 0, 118); // PBM_SETRANGE32
        Label(1, "Status", 28, 224, 100);
        Label(1, "Scenario", 134, 224, 580);
        Label(1, "Time", -105, 224, 70);
        var results = Add("LISTBOX", "", Native.TabStop | Native.VScroll | 0x151, 1, 24, 248, 840, 215, sw: true, sh: true,
            command: code => { if (code == 1) RefreshDetail(); }, ex: 0x200);
        _resultList = results.Handle;
        Native.Send(_resultList, Native.LbHeight, 0, Scale(23));
        _detail = Add("EDIT", "", Native.TabStop | Native.VScroll | 0x844, 1, 24, -140, 840, 70, sw: true, footer: true, ex: 0x200);

        Button(2, "Prepare manual fixtures", 24, 82, 185, () => Work("Preparing manual fixtures", async ct => { await EnsurePrepared(ct); if (_suite is null) NewRun(); }));
        Button(2, "Open test folder", 217, 82, 140, () => Work("Opening folder", ct => Done(OpenFolder)));
        _folder = Label(2, "", 24, 120, 840, 46, true);
        Label(2, "Public fixture password: " + Suite.Password, 24, 170, 840, sw: true);
        Label(2, "Scenario", 24, 205, 75);
        _manualPicker = Combo(2, ManualNames, 0, 105, 201, 350, () => { _scenario = _manualPicker.SelectedIndex; Layout(); }, interactive: false);
        Manual(0, "Open manual-database.kdbx in the selected portable application. Change Notes of Compatibility sample to manual-edit, save and close. Then click Verify edit.");
        Launch(0, "Open in KeePassXC", "manual-database.kdbx", 24, 380, 165);
        Launch(0, "Open in KeePass 2", "manual-database.kdbx", 197, 380, 165, true);
        Button(2, "Verify edit", 370, 380, 120, () => Verify(0, () => Active().VerifyManualEdit()), 0);
        Manual(1, "Open the fixture with the public test password and manual.keyx. Confirm the sample entry is readable. Close without altering the file. Record PASS only after successful unlock.");
        Launch(1, "Open in KeePassXC", "manual-keyfile.kdbx", 24, 380, 165);
        Manual(2, "Use an existing HMAC-SHA1 YubiKey slot. No key is programmed. Prepare fixture, open it using the same slot and password, change Notes to manual-edit, save and close. Verify hardware edit, then open the resaved database before recording PASS. OnlyKey is not exercised.");
        _slot = Combo(2, ["Slot 1", "Slot 2"], 1, 24, 380, 110, scenario: 2);
        Label(2, "Optional serial", 145, 384, 110, scenario: 2); _serial = Edit(2, "", 260, 380, 180, scenario: 2);
        Button(2, "Prepare hardware fixture", 24, 417, 195, PrepareHardware, 2);
        Launch(2, "Open hardware fixture", "manual-hardware.kdbx", 227, 417, 175);
        Button(2, "Verify hardware edit", 410, 417, 170, VerifyHardware, 2);
        Launch(2, "Open resaved fixture", "manual-hardware-resaved.kdbx", 588, 417, 175);
        Manual(3, "Display TOTP sample in KeePassXC and compare the code in the same time window. Mark the observed result.");
        Launch(3, "Open in KeePassXC", "manual-totp.kdbx", 24, 380, 165);
        Button(2, "Show test TOTP", 197, 380, 140, ShowTotp, 3);
        _totp = Label(2, "", 24, 420, 840, 30, true, 3);
        Manual(4, "Use a disposable Windows user or VM and disposable browser profile/account. The tester never enables browser integration because native messaging can change user settings. In the isolated OS profile, enable integration, create exactly one test passkey in the source database, save and close. Transfer passkey, then sign in using the restored database. Never use production credentials.");
        Launch(4, "Open source", "manual-passkey-source.kdbx", 24, 380, 140);
        Button(2, "Transfer passkey", 172, 380, 150, () => Verify(4, () => Active().TransferPasskey()), 4);
        Launch(4, "Open restored", "manual-passkey-restored.kdbx", 330, 380, 140);

        Button(3, "Export JSON + TXT", 24, 82, 165, () => Work("Exporting report", ct => Done(Export)));
        Button(3, "Open reports folder", 197, 82, 165, () => Work("Opening folder", ct => Done(OpenFolder)));
        _reportSummary = ReadOnly(3, "", 24, 120, 840, 345, sh: true);
        Label(3, "Reports include release versions, SHA-256, source URLs, OS, timestamp and individual statuses. No private credential data is exported.", 24, -118, 840, 44, true);
        _controls[^1] = _controls[^1] with { Footer = true };
        // Tab is a visual sibling, not the parent of the page controls. Keep it behind them.
        Native.SetWindowPos(_tabs, 1, 0, 0, 0, 0, 0x13);
    }

    private void Manual(int index, string instruction)
    {
        ReadOnly(2, instruction, 24, 238, 840, 130, scenario: index);
        Label(2, "Observed result", 24, 484, 125, scenario: index);
        _manual[index] = Combo(2, Outcomes, 0, 155, 480, 170, () =>
        {
            if (_manual[index].SelectedIndex == 1 && (_suite is null || (index is 0 or 2 or 3 or 4 && !_verified[index])))
            {
                _manual[index].SelectedIndex = 0;
                _status.Text = "Complete the required tester verification before recording PASS.";
            }
            RefreshResults();
        }, index);
    }
    private void Launch(int index, string caption, string file, int x, int y, int width, bool kp = false) =>
        Button(2, caption, x, y, width, () => Work("Launching portable application", async ct =>
        {
            await EnsurePrepared(ct); if (_suite is null) NewRun();
            PortableEnvironment.Launch(_prepared!, Active().Folder, file, kp);
        }), index);

    private void SelectPage(int page)
    {
        _page = Math.Clamp(page, 0, 3);
        Native.Send(_tabs, Native.TabSet, (nuint)_page, 0);
        Layout();
    }
    private void Layout()
    {
        if (!_ready || Native.GetClientRect(_hwnd, out var rect) == 0 || rect.Right == 0 || rect.Bottom == 0) return;
        int w = (int)(rect.Right * 96.0 / _dpi), h = (int)(rect.Bottom * 96.0 / _dpi);
        Native.MoveWindow(_tabs, Scale(12), Scale(44), Scale(Math.Max(10, w - 24)), Scale(Math.Max(10, h - 104)), 1);
        foreach (var item in _controls)
        {
            bool visible = (item.Page == -1 || item.Page == _page) && (item.Scenario == -1 || item.Scenario == _scenario);
            if (!visible) { Native.ShowWindow(item.Control.Handle, 0); continue; }
            int x = item.X < 0 ? w + item.X : item.Footer && item.Page == -1 && item.Control == _stop ? w - 100 : item.X;
            int y = item.Footer ? h + item.Y : item.Y;
            int width = item.StretchWidth ? item.Width + w - 880 : item.Width;
            int height = item.StretchHeight ? item.Height + h - 610 : item.Height;
            Native.MoveWindow(item.Control.Handle, Scale(x), Scale(y), Scale(Math.Max(10, width)), Scale(Math.Max(10, height)), 1);
            Native.ShowWindow(item.Control.Handle, 8);
        }
        Native.EnableWindow(_stop.Handle, _cancel is null ? 0 : 1);
    }
    private void SetBusy(bool busy)
    {
        foreach (var item in _controls.Where(c => c.Interactive)) Native.EnableWindow(item.Control.Handle, busy ? 0 : 1);
        Native.EnableWindow(_stop.Handle, busy ? 1 : 0);
    }
    private void UpdateTotp()
    {
        if (_displayTotp is not { } credential) return;
        var now = DateTimeOffset.UtcNow;
        _totp.Text = credential.Generate(now) + "   ·   " + (credential.Period - now.ToUnixTimeSeconds() % credential.Period) + " s remaining";
    }
    private void RestoreWindow()
    {
        try
        {
            string[] data = File.ReadAllLines(Path.Combine(Root, "window-win32.txt"));
            if (data.Length == 4 && int.TryParse(data[0], out int w) && int.TryParse(data[1], out int h) && int.TryParse(data[2], out int x) && int.TryParse(data[3], out int y))
            {
                w = Scale(Math.Clamp(w, 920, 2500)); h = Scale(Math.Clamp(h, 650, 1800));
                Native.Rect rect = new() { Left = x, Top = y, Right = x + Math.Min(w, 200), Bottom = y + Math.Min(h, 100) };
                if (Native.MonitorFromRect(ref rect, 0) != 0) Native.MoveWindow(_hwnd, x, y, w, h, 0);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
    private void SaveWindow()
    {
        try
        {
            if (Native.IsZoomed(_hwnd) != 0 || Native.IsIconic(_hwnd) != 0 || Native.GetWindowRect(_hwnd, out var r) == 0) return;
            Directory.CreateDirectory(Root);
            File.WriteAllLines(Path.Combine(Root, "window-win32.txt"), [((r.Right - r.Left) * 96 / _dpi).ToString(), ((r.Bottom - r.Top) * 96 / _dpi).ToString(), r.Left.ToString(), r.Top.ToString()]);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
    private void RefreshEnvironment()
    {
        _environmentStatus.Text = _prepared is { } env ? string.Join("\r\n", env.Pin.Packages.Select(p => $"{p.Name} {p.Version} — SHA-256 verified")) :
            _environment.HasCache ? "Cached archives available. A new disposable session will be prepared before testing." : "Not prepared.";
    }
    private void RefreshResults()
    {
        string selected = _filter.SelectedItem ?? "All";
        int previous = (int)Native.Send(_resultList, Native.LbGet, 0, 0);
        string? previousId = previous >= 0 && previous < _visibleResults.Count ? _visibleResults[previous].Id : null;
        _visibleResults.Clear(); _visibleResults.AddRange(_results.Where(r => selected == "All" || r.Status == selected));
        Native.Send(_resultList, Native.SetRedraw, 0, 0);
        try
        {
            Native.Send(_resultList, Native.LbReset, 0, 0);
            foreach (var result in _visibleResults) Native.SendText(_resultList, Native.LbAdd, 0, result.Id);
            int index = _visibleResults.FindIndex(r => r.Id == previousId);
            if (index >= 0) Native.Send(_resultList, Native.LbSet, (nuint)index, 0);
        }
        finally { Native.Send(_resultList, Native.SetRedraw, 1, 0); Native.InvalidateRect(_resultList, 0, 1); }
        RefreshDetail();
        string summary = $"Reported: {_results.Count}/118   ·   PASS: {_results.Count(r => r.Status == "PASS")}   ·   FAIL: {_results.Count(r => r.Status == "FAIL")}   ·   NOT TESTED: {_results.Count(r => r.Status == "NOT TESTED")}";
        foreach (var check in _results.Where(r => r.Id.StartsWith("Preflight/", StringComparison.Ordinal) && r.Status != "PASS")) summary += "\r\n" + check.Id + ": " + check.Detail;
        Native.Send(_progress, 0x402, (nuint)_results.Count, 0); // PBM_SETPOS
        _summary.Text = summary;
        _reportSummary.Text = summary + "\r\n\r\nManual: " + _manual.Count(c => c.SelectedItem == "PASS") + "/5 passed\r\n" +
            (_testedEnvironment is { } pin ? string.Join("\r\n", pin.Packages.Select(p => p.Name + " " + p.Version)) : "No completed environment snapshot.") + "\r\n\r\n" + (_suite is null ? "No report yet." : "Report folder: " + _suite.Folder);
    }
    private void RefreshDetail()
    {
        int index = (int)Native.Send(_resultList, Native.LbGet, 0, 0);
        _detail.Text = index >= 0 && index < _visibleResults.Count ? _visibleResults[index].Id + "\r\n" + _visibleResults[index].Detail : "Select a result to view its details.";
    }
    private void DrawResult(ref Native.DrawItemData draw)
    {
        bool selected = (draw.State & 1) != 0;
        int background = selected ? 13 : draw.Item % 2 == 0 ? 5 : 15;
        var bounds = draw.Bounds;
        Native.FillRect(draw.Dc, ref bounds, Native.GetSysColorBrush(background));
        if (draw.Item >= _visibleResults.Count) return;
        var result = _visibleResults[(int)draw.Item];
        nint old = Native.SelectObject(draw.Dc, _font);
        Native.SetBkMode(draw.Dc, 1);
        Native.SetTextColor(draw.Dc, Native.GetSysColor(selected ? 14 : background == 15 ? 18 : 8));
        const uint format = 0x8000 | 0x20 | 4 | 0x800; // end ellipsis, single line, vertical center, no prefix.
        Native.Rect status = bounds; status.Left += Scale(5); status.Right = bounds.Left + Scale(105);
        Native.Rect id = bounds; id.Left = status.Right; id.Right -= Scale(90);
        Native.Rect elapsed = bounds; elapsed.Left = id.Right; elapsed.Right -= Scale(5);
        Native.DrawText(draw.Dc, result.Status, -1, ref status, format);
        Native.DrawText(draw.Dc, result.Id, -1, ref id, format);
        Native.DrawText(draw.Dc, result.ElapsedMs + " ms", -1, ref elapsed, format | 2);
        Native.SelectObject(draw.Dc, old);
        if ((draw.State & 0x10) != 0) Native.DrawFocusRect(draw.Dc, ref bounds);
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
        var env = await Task.Run(() => _environment.Prepare(offline, xc, kp, message => _dispatcher.Post(_ => _status.Text = message, null), ct, expected), ct);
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
        string? path = Native.PickFile(_hwnd, "Select environment.lock.json", "Environment lock\0*.json\0\0");
        if (path is null) return;
        var pin = PortableEnvironment.ReadLock(path);
        _xcVersion.Text = pin.Packages[0].Version; _kpVersion.Text = pin.Packages[1].Version;
        await Prepare(false, ct, pin); _checkUpdates.IsChecked = false;
    });
    private async Task EnsurePrepared(CancellationToken ct)
    {
        if (_prepared is null) await Prepare(_environment.HasCache && !_checkUpdates.IsChecked, ct);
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
        _cancel = cancel; SetBusy(true);
        _status.Text = message + "…";
        try { await work(cancel.Token); _status.Text = message + " — complete."; }
        catch (OperationCanceledException) { _status.Text = "Cancelled. Unfinished tests are not certified."; }
        catch (Exception ex) { _status.Text = message + " — FAIL: " + (ex is PortableEnvironmentException or InvalidOperationException ? ex.Message : Suite.SafeError(ex)); }
        finally { _cancel = null; SetBusy(false); RefreshResults(); }
    }

    private Task RunAutomatic() => Work("Automated tests", async ct =>
    {
        if (_checkUpdates.IsChecked || _prepared is null)
            await Prepare(!_checkUpdates.IsChecked && _environment.HasCache, ct);
        if (_suite is null) NewRun();
        _results.Clear(); _autoCompleted = false; RefreshResults();
        // Automatic fixtures have unique names per run; use a separate sub-run so repeated automation never overwrites files.
        var suite = new Suite(Active().Folder);
        var paths = Paths(); _testedTools = paths; _testedEnvironment = _prepared?.Pin;
        await Task.Run(() => suite.RunAll(paths, r => _dispatcher.Send(_ =>
        {
            _results.Add(r);
            RefreshResults();
        }, null), ct), ct);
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
        await Task.Run(() => suite.RunAll(paths, r => _dispatcher.Send(_ =>
        {
            int index = _results.FindIndex(existing => existing.Id == r.Id);
            if (index >= 0) _results[index] = r;
            else _results.Add(r);
            RefreshResults();
        }, null), ct, failed), ct);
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
            results.Add(new("Manual/" + ManualNames[i], _manual[i].SelectedItem ?? "NOT TESTED", "Operator observation; automated prerequisites applied where available.", 0));
        results.Add(new("Manual/OnlyKey", "NOT TESTED", "No OnlyKey-specific transport supplied.", 0));
        var pin = _testedEnvironment ?? _prepared?.Pin;
        Suite.Export(suite.Folder, (_testedTools ?? Paths()) with { Ykman = _hardware?.Path ?? "" }, results, pin);
        if (pin is not null) PortableEnvironment.WriteLock(Path.Combine(suite.Folder, "environment.lock.json"), pin);
    }
}
