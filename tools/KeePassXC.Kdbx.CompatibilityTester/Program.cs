using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;

namespace KeePassXC.Kdbx.CompatibilityTester;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length == 2 && args[0] == "--self-test")
        {
            try { return Suite.SelfTest(args[1]); }
            catch (Exception ex)
            {
                try { File.WriteAllText(Path.Combine(args[1], "self-test-error.txt"), Suite.SafeError(ex)); } catch (IOException) { }
                return 1;
            }
        }
        return AppBuilder.Configure<TesterApp>().UsePlatformDetect().StartWithClassicDesktopLifetime(args);
    }
}

internal sealed class TesterApp : Application
{
    public TesterApp() { }
    public override void Initialize() => Styles.Add(new FluentTheme());

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
            desktop.MainWindow = new TesterWindow();
        base.OnFrameworkInitializationCompleted();
    }
}
