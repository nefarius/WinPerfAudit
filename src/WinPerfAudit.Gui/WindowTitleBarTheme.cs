using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using Microsoft.Win32;
using WinPerfAudit.Gui.Native;

namespace WinPerfAudit.Gui;

internal static class WindowTitleBarTheme
{
    // Immersive dark title bars arrived in Windows 10 1809 (attribute 19) and
    // were renamed to attribute 20 in Windows 10 2004 / 20H1.
    private const int DarkModeMinimumBuild = 17763;
    private const int DarkModeAttribute20MinimumBuild = 18985;

    private const string PersonalizeKey = @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
    private const string AppsUseLightThemeValue = "AppsUseLightTheme";
    private const string ImmersiveColorSet = "ImmersiveColorSet";

    public static void Attach(Window window)
    {
        ArgumentNullException.ThrowIfNull(window);

        try
        {
            if (!IsImmersiveDarkModeSupported())
                return;

            var state = new ThemeState(window);
            window.SourceInitialized += state.OnSourceInitialized;
            window.Closed += state.OnClosed;

            if (new WindowInteropHelper(window).Handle != IntPtr.Zero)
                state.OnSourceInitialized(window, EventArgs.Empty);
        }
        catch (Exception)
        {
            // Title-bar theming is optional; keep the default frame on failure.
        }
    }

    private static bool IsImmersiveDarkModeSupported()
    {
        try
        {
            return OperatingSystem.IsWindowsVersionAtLeast(10, 0, DarkModeMinimumBuild);
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool PrefersDarkModeAttribute20()
    {
        try
        {
            return OperatingSystem.IsWindowsVersionAtLeast(10, 0, DarkModeAttribute20MinimumBuild);
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool IsHighContrastActive()
    {
        try
        {
            return SystemParameters.HighContrast;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool ShouldUseDarkTitleBar()
    {
        try
        {
            object? value = Registry.GetValue(PersonalizeKey, AppsUseLightThemeValue, 1);
            return value is int light && light == 0;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool TryApplyDarkMode(IntPtr hwnd, bool useDarkMode)
    {
        int attributeValue = useDarkMode ? 1 : 0;
        int primary = PrefersDarkModeAttribute20()
            ? WindowThemeNative.DWMWA_USE_IMMERSIVE_DARK_MODE
            : WindowThemeNative.DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1;
        int secondary = primary == WindowThemeNative.DWMWA_USE_IMMERSIVE_DARK_MODE
            ? WindowThemeNative.DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1
            : WindowThemeNative.DWMWA_USE_IMMERSIVE_DARK_MODE;

        try
        {
            if (TrySetDarkModeAttribute(hwnd, primary, attributeValue))
                return true;

            return TrySetDarkModeAttribute(hwnd, secondary, attributeValue);
        }
        catch (DllNotFoundException)
        {
            return false;
        }
        catch (EntryPointNotFoundException)
        {
            return false;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static bool TrySetDarkModeAttribute(IntPtr hwnd, int attribute, int attributeValue)
    {
        int hr = WindowThemeNative.DwmSetWindowAttribute(hwnd, attribute, in attributeValue, sizeof(int));
        return hr == 0;
    }

    private static bool IsThemeChangeMessage(int msg, IntPtr lParam)
    {
        if (msg == WindowThemeNative.WM_THEMECHANGED)
            return true;

        if (msg != WindowThemeNative.WM_SETTINGCHANGE)
            return false;

        if (lParam == IntPtr.Zero)
            return true;

        try
        {
            string? setting = Marshal.PtrToStringUni(lParam);
            return string.Equals(setting, ImmersiveColorSet, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception)
        {
            return false;
        }
    }

    private sealed class ThemeState(Window window)
    {
        private HwndSource? _source;
        private HwndSourceHook? _hook;
        private IntPtr _hookedHwnd;
        private IntPtr _appliedHwnd;
        private bool? _appliedDarkMode;
        private bool _themeApiUnavailable;

        public void OnSourceInitialized(object? sender, EventArgs e)
        {
            try
            {
                IntPtr hwnd = new WindowInteropHelper(window).Handle;
                if (hwnd == IntPtr.Zero)
                    return;

                Apply(hwnd, forceRedraw: false);
                EnsureHook(hwnd);
            }
            catch (Exception)
            {
                _themeApiUnavailable = true;
            }
        }

        public void OnClosed(object? sender, EventArgs e)
        {
            try
            {
                window.SourceInitialized -= OnSourceInitialized;
                window.Closed -= OnClosed;
                RemoveHook();
            }
            catch (Exception)
            {
                // Ignore cleanup failures while the window is closing.
            }
        }

        private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
        {
            try
            {
                if (!_themeApiUnavailable && IsThemeChangeMessage(msg, lParam))
                    Apply(hwnd, forceRedraw: true);
            }
            catch (Exception)
            {
                // Never let theme handling escape the window procedure.
            }

            return IntPtr.Zero;
        }

        private void EnsureHook(IntPtr hwnd)
        {
            if (_hook is not null && _hookedHwnd == hwnd && _source is not null)
                return;

            RemoveHook();

            _source = HwndSource.FromHwnd(hwnd);
            if (_source is null)
                return;

            _hook = WndProc;
            _source.AddHook(_hook);
            _hookedHwnd = hwnd;
        }

        private void RemoveHook()
        {
            try
            {
                if (_source is not null && _hook is not null)
                    _source.RemoveHook(_hook);
            }
            catch (Exception)
            {
                // The previous source may already be disposed after HWND recreation.
            }
            finally
            {
                _source = null;
                _hook = null;
                _hookedHwnd = IntPtr.Zero;
            }
        }

        private void Apply(IntPtr hwnd, bool forceRedraw)
        {
            if (_themeApiUnavailable)
                return;

            if (IsHighContrastActive())
            {
                // Leave the high-contrast frame alone and reapply after it ends.
                _appliedDarkMode = null;
                _appliedHwnd = IntPtr.Zero;
                return;
            }

            bool useDarkMode = ShouldUseDarkTitleBar();
            if (_appliedHwnd == hwnd && _appliedDarkMode == useDarkMode)
                return;

            if (!TryApplyDarkMode(hwnd, useDarkMode))
            {
                // Older Windows 10 builds reject the immersive dark-mode attributes.
                // Leave the default title bar in place and stop retrying.
                _themeApiUnavailable = true;
                return;
            }

            _appliedDarkMode = useDarkMode;
            _appliedHwnd = hwnd;

            if (!forceRedraw)
                return;

            try
            {
                WindowThemeNative.SetWindowPos(
                    hwnd,
                    IntPtr.Zero,
                    0,
                    0,
                    0,
                    0,
                    WindowThemeNative.FrameRefreshFlags);
            }
            catch (Exception)
            {
                // Title-bar refresh is best-effort; ignore native failures.
            }
        }
    }
}
