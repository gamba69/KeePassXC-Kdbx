namespace KeePassXC.Kdbx.CompatibilityTester;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length == 2 && args[0] == "--self-test")
        {
            try { Native.ValidateAbi(); return Suite.SelfTest(args[1]); }
            catch (Exception ex)
            {
                try { File.WriteAllText(Path.Combine(args[1], "self-test-error.txt"), Suite.SafeError(ex)); } catch (IOException) { }
                return 1;
            }
        }
        if (!OperatingSystem.IsWindows()) return 1;
        return TesterWindow.Run();
    }
}
