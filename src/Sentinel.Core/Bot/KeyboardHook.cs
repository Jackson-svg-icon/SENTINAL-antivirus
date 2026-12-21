using System.Runtime.InteropServices;

namespace Sentinel;

/// <summary>
/// WH_KEYBOARD_LL observation hook (user32). Counts key-down events and feeds the
/// burst detector; ALWAYS calls CallNextHookEx (observes only, never blocks/edits input).
/// Requires a message pump on the installing thread — RunMessageLoop provides one.
/// Known limit: low-level hooks don't fire in elevated/secure contexts (UAC prompts,
/// lock screen) and a determined injector in kernel space can evade any user-mode hook.
/// </summary>
public static class KeyboardHook
{
    private delegate IntPtr LowLevelKeyboardProc(int nCode, IntPtr wParam, IntPtr lParam);

    private const int WH_KEYBOARD_LL = 13;
    private const int WM_KEYDOWN = 0x0100;
    private const uint WM_QUIT = 0x0012;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetWindowsHookEx(int idHook, LowLevelKeyboardProc lpfn, IntPtr hMod, uint dwThreadId);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnhookWindowsHookEx(IntPtr hhk);

    [DllImport("user32.dll")]
    private static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool PostThreadMessage(uint threadId, uint msg, UIntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern int GetMessage(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [DllImport("user32.dll")]
    private static extern bool TranslateMessage(ref MSG lpMsg);

    [DllImport("user32.dll")]
    private static extern IntPtr DispatchMessage(ref MSG lpMsg);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr GetModuleHandle(string? lpModuleName);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    [StructLayout(LayoutKind.Sequential)]
    private struct MSG
    {
        public IntPtr HWnd;
        public uint Message;
        public UIntPtr WParam;
        public IntPtr LParam;
        public uint Time;
        public int PtX;
        public int PtY;
    }

    // Must stay rooted for the lifetime of the hook (the classic LL-hook GC pitfall).
    private static LowLevelKeyboardProc? _proc;
    private static IntPtr _hook = IntPtr.Zero;
    private static KeyboardBurstDetector? _detector;
    private static uint _threadId;

    public static event Action? BurstDetected;

    public static bool Install(KeyboardBurstDetector detector, out string? error)
    {
        _detector = detector;
        _proc = HookProc;
        _threadId = GetCurrentThreadId();
        _hook = SetWindowsHookEx(WH_KEYBOARD_LL, _proc, GetModuleHandle(null), 0);
        if (_hook == IntPtr.Zero)
        {
            error = $"SetWindowsHookEx(WH_KEYBOARD_LL) failed Win32 {Marshal.GetLastWin32Error()}";
            return false;
        }
        error = null;
        return true;
    }

    private static IntPtr HookProc(int nCode, IntPtr wParam, IntPtr lParam)
    {
        try
        {
            if (nCode >= 0 && wParam == WM_KEYDOWN && _detector is not null)
            {
                bool fired = _detector.Feed(Environment.TickCount64);
                if (fired) BurstDetected?.Invoke();
            }
        }
        catch { /* a hook must never throw into the system chain */ }
        return CallNextHookEx(_hook, nCode, wParam, lParam);
    }

    /// <summary>Standard Win32 pump. Returns when WM_QUIT is posted (Stop) or GetMessage ends.</summary>
    public static void RunMessageLoop()
    {
        while (GetMessage(out MSG msg, IntPtr.Zero, 0, 0) > 0)
        {
            TranslateMessage(ref msg);
            DispatchMessage(ref msg);
        }
    }

    public static void Stop()
    {
        if (_hook != IntPtr.Zero) { UnhookWindowsHookEx(_hook); _hook = IntPtr.Zero; }
        if (_threadId != 0) PostThreadMessage(_threadId, WM_QUIT, UIntPtr.Zero, IntPtr.Zero);
    }
}
