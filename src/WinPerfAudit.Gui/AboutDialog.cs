using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using WinPerfAudit.Gui.Native;

namespace WinPerfAudit.Gui;

internal static class AboutDialog
{
    private const string WindowTitle = "About WinPerfAudit";
    private const string MainInstruction = "WinPerfAudit by Nefarius";
    private const string Description =
        "Deterministic, read-only Windows performance and idle-overhead triage.\n" +
        "The GUI never changes Windows settings. Copy the suggested commands and run them yourself.";

    public static void Show(Window owner, string version, string repositoryUrl, Action<string> openUrl)
    {
        ArgumentNullException.ThrowIfNull(owner);
        ArgumentException.ThrowIfNullOrWhiteSpace(version);
        ArgumentException.ThrowIfNullOrWhiteSpace(repositoryUrl);
        ArgumentNullException.ThrowIfNull(openUrl);

        try
        {
            if (TryShowTaskDialog(owner, version, repositoryUrl, openUrl))
                return;
        }
        catch (DllNotFoundException)
        {
        }
        catch (EntryPointNotFoundException)
        {
        }
        catch (Exception)
        {
        }

        ShowFallback(owner, version, repositoryUrl);
    }

    private static bool TryShowTaskDialog(Window owner, string version, string repositoryUrl, Action<string> openUrl)
    {
        IntPtr hwndParent = new WindowInteropHelper(owner).Handle;
        IntPtr windowTitle = IntPtr.Zero;
        IntPtr mainInstruction = IntPtr.Zero;
        IntPtr content = IntPtr.Zero;
        GCHandle stateHandle = default;

        try
        {
            windowTitle = Marshal.StringToHGlobalUni(WindowTitle);
            mainInstruction = Marshal.StringToHGlobalUni(MainInstruction);
            content = Marshal.StringToHGlobalUni(BuildContent(version, repositoryUrl));

            var state = new AboutDialogState(repositoryUrl, openUrl);
            stateHandle = GCHandle.Alloc(state);

            IntPtr mainIcon = TryGetOwnerIcon(hwndParent);
            uint flags = TaskDialogNative.TDF_ENABLE_HYPERLINKS
                | TaskDialogNative.TDF_ALLOW_DIALOG_CANCELLATION
                | TaskDialogNative.TDF_POSITION_RELATIVE_TO_WINDOW;
            if (mainIcon != IntPtr.Zero)
                flags |= TaskDialogNative.TDF_USE_HICON_MAIN;
            else
                mainIcon = TaskDialogNative.TD_INFORMATION_ICON;

            unsafe
            {
                var config = new TaskDialogNative.TASKDIALOGCONFIG
                {
                    cbSize = (uint)Marshal.SizeOf<TaskDialogNative.TASKDIALOGCONFIG>(),
                    hwndParent = hwndParent,
                    dwFlags = flags,
                    dwCommonButtons = TaskDialogNative.TDCBF_OK_BUTTON,
                    pszWindowTitle = windowTitle,
                    hMainIcon = mainIcon,
                    pszMainInstruction = mainInstruction,
                    pszContent = content,
                    pfCallback = (IntPtr)(delegate* unmanaged[Stdcall]<IntPtr, uint, nuint, nint, nint, int>)&TaskDialogCallback,
                    lpCallbackData = GCHandle.ToIntPtr(stateHandle)
                };

                int hr = TaskDialogNative.TaskDialogIndirect(in config, out _, out _, out _);
                return hr >= 0;
            }
        }
        finally
        {
            if (stateHandle.IsAllocated)
                stateHandle.Free();
            FreeHGlobal(windowTitle);
            FreeHGlobal(mainInstruction);
            FreeHGlobal(content);
        }
    }

    private static string BuildContent(string version, string repositoryUrl) =>
        $"Version {version}\n\n{Description}\n\n<a href=\"{repositoryUrl}\">{repositoryUrl}</a>";

    private static IntPtr TryGetOwnerIcon(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero)
            return IntPtr.Zero;

        try
        {
            return TaskDialogNative.SendMessageW(
                hwnd,
                TaskDialogNative.WM_GETICON,
                TaskDialogNative.ICON_BIG,
                IntPtr.Zero);
        }
        catch (Exception)
        {
            return IntPtr.Zero;
        }
    }

    private static void ShowFallback(Window owner, string version, string repositoryUrl)
    {
        MessageBox.Show(
            owner,
            $"{MainInstruction} {version}\n\n{Description}\n\n{repositoryUrl}",
            WindowTitle,
            MessageBoxButton.OK,
            MessageBoxImage.Information);
    }

    private static void FreeHGlobal(IntPtr ptr)
    {
        if (ptr != IntPtr.Zero)
            Marshal.FreeHGlobal(ptr);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int TaskDialogCallback(IntPtr hwnd, uint msg, nuint wParam, nint lParam, nint lpRefData)
    {
        try
        {
            if (msg != TaskDialogNative.TDN_HYPERLINK_CLICKED || lpRefData == 0 || lParam == 0)
                return 0;

            GCHandle handle = GCHandle.FromIntPtr(lpRefData);
            if (handle.Target is not AboutDialogState state)
                return 0;

            string? url = Marshal.PtrToStringUni(lParam);
            if (!IsAllowedRepositoryUrl(url, state.RepositoryUrl))
                return 0;

            state.OpenUrl(url!);
        }
        catch (Exception)
        {
            // Never let managed exceptions unwind across the native TaskDialog callback.
        }

        return 0;
    }

    private static bool IsAllowedRepositoryUrl(string? url, string repositoryUrl)
    {
        if (string.IsNullOrWhiteSpace(url))
            return false;

        if (!string.Equals(url, repositoryUrl, StringComparison.OrdinalIgnoreCase))
            return false;

        return Uri.TryCreate(url, UriKind.Absolute, out Uri? uri)
            && uri.Scheme == Uri.UriSchemeHttps;
    }

    private sealed record AboutDialogState(string RepositoryUrl, Action<string> OpenUrl);
}
