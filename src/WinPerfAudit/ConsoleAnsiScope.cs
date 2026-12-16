using System.Runtime.Versioning;
using WinPerfAudit.Core.Reporting;
using WinPerfAudit.Native;

namespace WinPerfAudit;

/// <summary>
/// Enables <c>ENABLE_VIRTUAL_TERMINAL_PROCESSING</c> on the Windows console for the duration of colored output.
/// Classic conhost leaves that mode off, so ANSI SGR sequences would otherwise be printed literally.
/// When the host rejects virtual terminal mode, <see cref="UseColor"/> is false and output stays plain text.
/// </summary>
internal readonly struct ConsoleAnsiScope : IDisposable
{
    private readonly bool _restore;
    private readonly IntPtr _handle;
    private readonly uint _originalMode;

    public bool UseColor { get; }

    private ConsoleAnsiScope(bool useColor, bool restore, IntPtr handle, uint originalMode)
    {
        UseColor = useColor;
        _restore = restore;
        _handle = handle;
        _originalMode = originalMode;
    }

    public static ConsoleAnsiScope Acquire(bool noColorFlag)
    {
        if (!ConsoleColorPolicy.ShouldAttemptColor(
                noColorFlag,
                IsOutputRedirected(),
                Environment.GetEnvironmentVariable("NO_COLOR"),
                Environment.GetEnvironmentVariable("TERM")))
        {
            return default;
        }

        if (!OperatingSystem.IsWindows())
            return new ConsoleAnsiScope(useColor: true, restore: false, IntPtr.Zero, 0);

        return TryEnableWindowsVt();
    }

    public void Dispose()
    {
        if (!_restore || !OperatingSystem.IsWindows())
            return;

        try
        {
            Console.Out.Flush();
        }
        catch (IOException)
        {
        }
        catch (ObjectDisposedException)
        {
        }

        RestoreWindowsConsoleMode();
    }

    [SupportedOSPlatform("windows")]
    private static ConsoleAnsiScope TryEnableWindowsVt()
    {
        IntPtr handle = Kernel32.GetStdHandle(Kernel32.STD_OUTPUT_HANDLE);
        if (handle == IntPtr.Zero || handle == Kernel32.INVALID_HANDLE_VALUE)
            return default;

        if (!Kernel32.GetConsoleMode(handle, out uint originalMode))
            return default;

        uint required = Kernel32.REQUIRED_ANSI_OUTPUT_MODE;
        if ((originalMode & required) == required)
            return new ConsoleAnsiScope(useColor: true, restore: false, handle, originalMode);

        if (!Kernel32.SetConsoleMode(handle, originalMode | required))
            return default;

        if (!Kernel32.GetConsoleMode(handle, out uint updatedMode) || (updatedMode & required) != required)
        {
            Kernel32.SetConsoleMode(handle, originalMode);
            return default;
        }

        return new ConsoleAnsiScope(useColor: true, restore: true, handle, originalMode);
    }

    [SupportedOSPlatform("windows")]
    private void RestoreWindowsConsoleMode()
    {
        Kernel32.SetConsoleMode(_handle, _originalMode);
    }

    private static bool IsOutputRedirected()
    {
        try
        {
            return Console.IsOutputRedirected;
        }
        catch (IOException)
        {
            return true;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }
}
