using System.Runtime.InteropServices;

namespace WinPerfAudit.Gui.Native;

internal static partial class TaskDialogNative
{
    public const uint TDF_ENABLE_HYPERLINKS = 0x0001;
    public const uint TDF_USE_HICON_MAIN = 0x0002;
    public const uint TDF_ALLOW_DIALOG_CANCELLATION = 0x0008;
    public const uint TDF_POSITION_RELATIVE_TO_WINDOW = 0x1000;

    public const uint TDCBF_OK_BUTTON = 0x0001;

    public const uint TDN_HYPERLINK_CLICKED = 3;

    public const uint WM_GETICON = 0x007F;
    public const int ICON_BIG = 1;

    // MAKEINTRESOURCEW(-3)
    public static readonly IntPtr TD_INFORMATION_ICON = new(-3);

    // commctrl.h wraps TASKDIALOGCONFIG in pshpack1.h, so the 64-bit layout is packed.
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct TASKDIALOGCONFIG
    {
        public uint cbSize;
        public IntPtr hwndParent;
        public IntPtr hInstance;
        public uint dwFlags;
        public uint dwCommonButtons;
        public IntPtr pszWindowTitle;
        public IntPtr hMainIcon;
        public IntPtr pszMainInstruction;
        public IntPtr pszContent;
        public uint cButtons;
        public IntPtr pButtons;
        public int nDefaultButton;
        public uint cRadioButtons;
        public IntPtr pRadioButtons;
        public int nDefaultRadioButton;
        public IntPtr pszVerificationText;
        public IntPtr pszExpandedInformation;
        public IntPtr pszExpandedControlText;
        public IntPtr pszCollapsedControlText;
        public IntPtr hFooterIcon;
        public IntPtr pszFooter;
        public IntPtr pfCallback;
        public IntPtr lpCallbackData;
        public uint cxWidth;
    }

    [LibraryImport("comctl32.dll")]
    public static partial int TaskDialogIndirect(
        in TASKDIALOGCONFIG pTaskConfig,
        out int pnButton,
        out int pnRadioButton,
        out int pfVerificationFlagChecked);

    [LibraryImport("user32.dll")]
    public static partial IntPtr SendMessageW(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);
}
