//! Lock the vault when Windows locks the screen or goes to sleep.
//!
//! A hidden window on its own thread asks Windows for two notifications: the session being locked
//! (Win+L, the lock screen) and the PC about to suspend (sleep, hibernate). Either one calls the
//! function given to [`start`]. Nothing here touches the vault itself.

use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Power::RegisterSuspendResumeNotification;
use windows_sys::Win32::System::RemoteDesktop::{WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassExW, TranslateMessage, DEVICE_NOTIFY_WINDOW_HANDLE, MSG,
    PBT_APMSUSPEND, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSEXW, WS_OVERLAPPED, WTS_SESSION_LOCK,
};

static ON_EVENT: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let hit = match msg {
        WM_WTSSESSION_CHANGE => wparam as u32 == WTS_SESSION_LOCK,
        WM_POWERBROADCAST => wparam as u32 == PBT_APMSUSPEND,
        _ => false,
    };
    if hit {
        if let Some(f) = ON_EVENT.get() {
            f();
        }
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

/// Start watching. `on_event` runs on the watcher's thread, so it must return quickly (hand the real
/// work to another thread). Does nothing if called twice or if Windows refuses the window.
pub fn start(on_event: impl Fn() + Send + Sync + 'static) {
    if ON_EVENT.set(Box::new(on_event)).is_err() {
        return;
    }
    let _ = std::thread::Builder::new().name("ess-screen-lock".into()).spawn(|| unsafe { run() });
}

unsafe fn run() {
    let class: Vec<u16> = "ESSScreenLockWatcher\0".encode_utf16().collect();
    let hinstance = GetModuleHandleW(std::ptr::null());
    let mut wc: WNDCLASSEXW = std::mem::zeroed();
    wc.cbSize = std::mem::size_of::<WNDCLASSEXW>() as u32;
    wc.lpfnWndProc = Some(wndproc);
    wc.hInstance = hinstance;
    wc.lpszClassName = class.as_ptr();
    if RegisterClassExW(&wc) == 0 {
        return;
    }
    // An ordinary top-level window that is never shown: broadcast messages (power) are not sent to
    // message-only windows.
    let hwnd = CreateWindowExW(0, class.as_ptr(), class.as_ptr(), WS_OVERLAPPED, 0, 0, 0, 0, std::ptr::null_mut(), std::ptr::null_mut(), hinstance, std::ptr::null());
    if hwnd.is_null() {
        return;
    }
    WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
    RegisterSuspendResumeNotification(hwnd, DEVICE_NOTIFY_WINDOW_HANDLE);
    let mut msg: MSG = std::mem::zeroed();
    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}
