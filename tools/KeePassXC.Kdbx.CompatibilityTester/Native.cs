using System.Runtime.InteropServices;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace KeePassXC.Kdbx.CompatibilityTester;

// Only blittable Win32 structures and source-generated interop. No COM or GUI framework.
internal static partial class Native
{
    internal const uint Child = 0x40000000, Visible = 0x10000000, TabStop = 0x10000,
        Border = 0x800000, VScroll = 0x200000, HScroll = 0x100000, OverlappedWindow = 0x00CF0000;
    internal const uint Command = 0x111, Notify = 0x4E, Size = 5, Close = 0x10, Destroy = 2,
        Timer = 0x113, GetMinMaxInfo = 0x24, DrawItem = 0x2B, Dispatch = 0x8001;
    internal const uint SetFont = 0x30, SetRedraw = 0xB;
    internal const uint CbAdd = 0x143, CbGet = 0x147, CbSet = 0x14E, BmGet = 0xF0, BmSet = 0xF1,
        LbAdd = 0x180, LbReset = 0x184, LbGet = 0x188, LbSet = 0x186, LbHeight = 0x1A0,
        TabInsert = 0x133E, TabGet = 0x130B, TabSet = 0x130C;
    // Native callbacks and APIs populate these fields; reserved fields are zero initialized.
#pragma warning disable CS0649
    [StructLayout(LayoutKind.Sequential)] internal struct Point { internal int X, Y; }
    [StructLayout(LayoutKind.Sequential)] internal struct Rect { internal int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] internal struct MinMax { internal Point Reserved, MaxSize, MaxPosition, MinTrack, MaxTrack; }
    [StructLayout(LayoutKind.Sequential)] internal struct Msg { internal nint Hwnd; internal uint Message; internal nuint WParam; internal nint LParam; internal uint Time; internal Point Pt; internal uint Private; }
    [StructLayout(LayoutKind.Sequential)] internal struct WindowClass
    {
        internal uint Size, Style; internal nint Procedure; internal int ClassExtra, WindowExtra;
        internal nint Instance, Icon, Cursor, Background, MenuName, ClassName, SmallIcon;
    }
    [StructLayout(LayoutKind.Sequential)] internal struct CommonControls { internal uint Size, Classes; }
    [StructLayout(LayoutKind.Sequential)] internal struct NotifyHeader { internal nint Hwnd; internal nuint Id; internal int Code; }
    [StructLayout(LayoutKind.Sequential)] internal struct TabItem { internal uint Mask, State, StateMask; internal nint Text; internal int TextMax, Image; internal nint Param; }
    [StructLayout(LayoutKind.Sequential)] internal struct DrawItemData
    {
        internal uint Type, Id, Item, Action, State; internal nint Hwnd, Dc; internal Rect Bounds; internal nuint Data;
    }
    [StructLayout(LayoutKind.Sequential)] internal struct OpenFile
    {
        internal uint Size; internal nint Owner, Instance, Filter, CustomFilter; internal uint MaxCustomFilter, FilterIndex;
        internal nint File; internal uint MaxFile; internal nint FileTitle; internal uint MaxFileTitle;
        internal nint InitialDirectory, Title; internal uint Flags; internal ushort FileOffset, ExtensionOffset;
        internal nint DefaultExtension, CustomData, Hook, TemplateName, Reserved; internal uint ReservedSize, FlagsEx;
    }

#pragma warning restore CS0649

    [LibraryImport("kernel32.dll", EntryPoint = "GetModuleHandleW", StringMarshalling = StringMarshalling.Utf16)] internal static partial nint GetModuleHandle(string? name);
    [LibraryImport("user32.dll", EntryPoint = "RegisterClassExW", SetLastError = true)] internal static partial ushort RegisterClass(ref WindowClass wc);
    [LibraryImport("user32.dll", EntryPoint = "CreateWindowExW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)] internal static partial nint CreateWindow(uint ex, string cls, string title, uint style, int x, int y, int w, int h, nint parent, nint menu, nint instance, nint param);
    [LibraryImport("user32.dll", EntryPoint = "DefWindowProcW")] internal static partial nint DefWindowProc(nint hwnd, uint msg, nuint wp, nint lp);
    [LibraryImport("user32.dll", EntryPoint = "GetMessageW")] internal static partial int GetMessage(out Msg msg, nint hwnd, uint min, uint max);
    [LibraryImport("user32.dll")] internal static partial int TranslateMessage(ref Msg msg);
    [LibraryImport("user32.dll", EntryPoint = "DispatchMessageW")] internal static partial nint DispatchMessage(ref Msg msg);
    [LibraryImport("user32.dll", EntryPoint = "IsDialogMessageW")] internal static partial int IsDialogMessage(nint hwnd, ref Msg msg);
    [LibraryImport("user32.dll", EntryPoint = "SendMessageW")] internal static partial nint Send(nint hwnd, uint msg, nuint wp, nint lp);
    [LibraryImport("user32.dll", EntryPoint = "SendMessageW", StringMarshalling = StringMarshalling.Utf16)] internal static partial nint SendText(nint hwnd, uint msg, nuint wp, string lp);
    [LibraryImport("user32.dll", EntryPoint = "PostMessageW")] internal static partial int Post(nint hwnd, uint msg, nuint wp, nint lp);
    [LibraryImport("user32.dll")] internal static partial void PostQuitMessage(int code);
    [LibraryImport("user32.dll")] internal static partial int DestroyWindow(nint hwnd);
    [LibraryImport("user32.dll")] internal static partial int ShowWindow(nint hwnd, int cmd);
    [LibraryImport("user32.dll")] internal static partial int EnableWindow(nint hwnd, int enabled);
    [LibraryImport("user32.dll")] internal static partial int SetWindowPos(nint hwnd, nint after, int x, int y, int w, int h, uint flags);
    [LibraryImport("user32.dll")] internal static partial int MoveWindow(nint hwnd, int x, int y, int w, int h, int repaint);
    [LibraryImport("user32.dll")] internal static partial int GetClientRect(nint hwnd, out Rect rect);
    [LibraryImport("user32.dll")] internal static partial int GetWindowRect(nint hwnd, out Rect rect);
    [LibraryImport("user32.dll")] internal static partial int IsZoomed(nint hwnd);
    [LibraryImport("user32.dll")] internal static partial int IsIconic(nint hwnd);
    [LibraryImport("user32.dll")] internal static partial nint MonitorFromRect(ref Rect rect, uint flags);
    [LibraryImport("user32.dll", EntryPoint = "SetWindowTextW", StringMarshalling = StringMarshalling.Utf16)] internal static partial int SetText(nint hwnd, string text);
    [LibraryImport("user32.dll", EntryPoint = "GetWindowTextLengthW")] internal static partial int TextLength(nint hwnd);
    [LibraryImport("user32.dll", EntryPoint = "GetWindowTextW")] internal static unsafe partial int GetText(nint hwnd, char* text, int length);
    [LibraryImport("user32.dll")] internal static partial nuint SetTimer(nint hwnd, nuint id, uint milliseconds, nint callback);
    [LibraryImport("user32.dll")] internal static partial int KillTimer(nint hwnd, nuint id);
    [LibraryImport("user32.dll")] internal static partial uint GetDpiForSystem();
    [LibraryImport("user32.dll", EntryPoint = "LoadCursorW")] internal static partial nint LoadCursor(nint instance, nint id);
    [LibraryImport("user32.dll", EntryPoint = "LoadIconW")] internal static partial nint LoadIcon(nint instance, nint id);
    [LibraryImport("user32.dll", EntryPoint = "MessageBoxW", StringMarshalling = StringMarshalling.Utf16)] internal static partial int MessageBox(nint owner, string text, string title, uint flags);
    [LibraryImport("user32.dll")] internal static partial int InvalidateRect(nint hwnd, nint rect, int erase);
    [LibraryImport("user32.dll")] internal static partial int FillRect(nint dc, ref Rect rect, nint brush);
    [LibraryImport("user32.dll")] internal static partial nint GetSysColorBrush(int index);
    [LibraryImport("user32.dll")] internal static partial uint GetSysColor(int index);
    [LibraryImport("user32.dll", EntryPoint = "DrawTextW", StringMarshalling = StringMarshalling.Utf16)] internal static partial int DrawText(nint dc, string text, int count, ref Rect rect, uint format);
    [LibraryImport("user32.dll")] internal static partial int DrawFocusRect(nint dc, ref Rect rect);
    [LibraryImport("gdi32.dll", EntryPoint = "CreateFontW", StringMarshalling = StringMarshalling.Utf16)] internal static partial nint CreateFont(int height, int width, int escapement, int orientation, int weight, uint italic, uint underline, uint strikeout, uint charset, uint outputPrecision, uint clipPrecision, uint quality, uint pitch, string face);
    [LibraryImport("gdi32.dll")] internal static partial nint GetStockObject(int id);
    [LibraryImport("gdi32.dll")] internal static partial int DeleteObject(nint obj);
    [LibraryImport("gdi32.dll")] internal static partial nint SelectObject(nint dc, nint obj);
    [LibraryImport("gdi32.dll")] internal static partial int SetBkMode(nint dc, int mode);
    [LibraryImport("gdi32.dll")] internal static partial uint SetTextColor(nint dc, uint color);
    [LibraryImport("comctl32.dll")] internal static partial int InitCommonControlsEx(ref CommonControls controls);
    [LibraryImport("comdlg32.dll", EntryPoint = "GetOpenFileNameW")] internal static partial int GetOpenFileName(ref OpenFile file);
    [LibraryImport("comdlg32.dll")] internal static partial uint CommDlgExtendedError();

    internal static unsafe void ValidateAbi()
    {
        // Published application is win-x64. Catch packing or signature layout regressions in the headless smoke test.
        if (IntPtr.Size != 8 || sizeof(WindowClass) != 80 || sizeof(Msg) != 48 || sizeof(NotifyHeader) != 24 ||
            sizeof(TabItem) != 40 || sizeof(DrawItemData) != 64 || sizeof(OpenFile) != 152 || sizeof(MinMax) != 40)
            throw new InvalidOperationException("Unexpected Win32 x64 interop structure layout.");
    }

    internal static unsafe string ReadText(nint hwnd)
    {
        int size = TextLength(hwnd) + 1;
        var buffer = new char[size];
        fixed (char* p = buffer) return new string(p, 0, GetText(hwnd, p, size));
    }
    internal static unsafe void AddTab(nint hwnd, int index, string name)
    {
        fixed (char* p = name)
        {
            TabItem item = new() { Mask = 1, Text = (nint)p };
            if (Send(hwnd, TabInsert, (nuint)index, (nint)(&item)) == -1) throw new InvalidOperationException("Cannot create native tab.");
        }
    }
    internal static unsafe string? PickFile(nint owner, string title, string filter)
    {
        // Explicit UTF-16 buffers keep the legacy dialog independent of COM marshalling.
        var buffer = new char[32768];
        fixed (char* f = filter, t = title, b = buffer)
        {
            OpenFile data = new() { Size = (uint)sizeof(OpenFile), Owner = owner, Filter = (nint)f,
                File = (nint)b, MaxFile = (uint)buffer.Length, FilterIndex = 1, Title = (nint)t,
                Flags = 0x80000 | 0x1000 | 0x800 | 0x8 }; // Explorer, file/path must exist, no CWD change.
            if (GetOpenFileName(ref data) != 0) return new string(b);
            uint error = CommDlgExtendedError();
            if (error != 0) throw new InvalidOperationException($"Native file picker failed (0x{error:X}).");
            return null;
        }
    }
}
