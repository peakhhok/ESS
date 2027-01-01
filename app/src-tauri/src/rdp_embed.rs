//! The Remote Desktop screen drawn inside the ESS window.
//!
//! Windows ships the control `mstsc` itself is built on (mstscax.dll, "MsRdpClient9"). It is an ActiveX control, so it is
//! hosted in a child window of ours by the host that also ships with Windows (atl.dll, window class `AtlAxWin`) and driven
//! by name through `IDispatch`. The page tells us where the screen area is; this window is laid over that area.
//!
//! The password goes from the vault straight into the control: it is not written to the Credential Manager and never
//! reaches the page. The control is apartment threaded, so everything here runs on the UI thread.
//!
//! Windows only.

use serde::{Deserialize, Serialize};

/// Where the screen goes in the page, in CSS pixels, the page's pixel ratio, and the resolution if one was chosen.
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Area {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub ratio: f64,
    /// A chosen remote resolution; 0 follows the size of the area.
    #[serde(default)]
    pub fixed_width: i32,
    #[serde(default)]
    pub fixed_height: i32,
}

#[derive(Serialize)]
pub struct State {
    /// "connecting" | "connected" | "closed"
    pub state: &'static str,
    /// The control's extended disconnect reason (0 when it gives none).
    pub reason: i32,
    /// The person is at this program's window right now. What they type into the remote screen never reaches the page,
    /// so this is what keeps the idle lock from closing a session in use.
    #[serde(skip)]
    pub in_use: bool,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl Area {
    fn ratio(&self) -> f64 {
        if self.ratio.is_finite() && self.ratio > 0.0 { self.ratio.clamp(0.5, 5.0) } else { 1.0 }
    }

    /// Physical pixels: x, y, width, height.
    fn pixels(&self) -> (i32, i32, i32, i32) {
        let r = self.ratio();
        let p = |v: f64| if v.is_finite() { (v * r).round().clamp(0.0, 16384.0) as i32 } else { 0 };
        (p(self.x), p(self.y), p(self.width).max(1), p(self.height).max(1))
    }

    fn fixed(&self) -> bool {
        self.fixed_width > 0 && self.fixed_height > 0
    }

    /// The remote desktop's size: the chosen one, else this area's (RDP takes 200..=8192 and an even width).
    fn desktop(&self) -> (i32, i32) {
        let (w, h) = if self.fixed() {
            (self.fixed_width, self.fixed_height)
        } else {
            let (_, _, w, h) = self.pixels();
            (w, h)
        };
        (w.clamp(200, 8192) & !1, h.clamp(200, 8192))
    }

    /// The remote desktop's text scale (100..=500 percent): this screen's when it follows the window, plain at a chosen size.
    fn scale(&self) -> u32 {
        if self.fixed() {
            return 100;
        }
        (self.ratio() * 100.0).round().clamp(100.0, 500.0) as u32
    }

    /// Size and scale together: what is sent to the server when it changes.
    fn display(&self) -> (i32, i32, u32) {
        let (w, h) = self.desktop();
        (w, h, self.scale())
    }
}

#[cfg(windows)]
pub use win::{close, close_all, close_window, count, open, place, state};

#[cfg(not(windows))]
mod other {
    use super::{Area, State};
    use ess_core::RdpHost;

    const ONLY: &str = "원격 데스크톱 화면은 Windows 에서만 쓸 수 있습니다";

    pub fn open(_parent: isize, _window: &str, _host: &RdpHost, _area: Area) -> Result<(), String> {
        Err(ONLY.into())
    }
    pub fn place(_window: &str, _id: &str, _area: Area, _visible: bool) {}
    pub fn state(_window: &str, _id: &str) -> State {
        State { state: "closed", reason: 0, in_use: false }
    }
    pub fn close(_window: &str, _id: &str) {}
    pub fn close_window(_window: &str) {}
    pub fn close_all() {}
    pub fn count() -> usize {
        0
    }
}
#[cfg(not(windows))]
pub use other::{close, close_all, close_window, count, open, place, state};

#[cfg(windows)]
mod win {
    use super::{Area, State};
    use ess_core::RdpHost;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::ptr::null_mut;
    use std::time::{Duration, Instant};
    use windows::core::{s, w, Interface, IUnknown, BOOL, BSTR, GUID, HRESULT, PCWSTR};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Com::{IDispatch, DISPATCH_FLAGS, DISPATCH_METHOD, DISPATCH_PROPERTYGET, DISPATCH_PROPERTYPUT, DISPPARAMS};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};
    use windows::Win32::System::Ole::DISPID_PROPERTYPUT;
    use windows::Win32::System::SystemInformation::GetTickCount;
    use windows::Win32::System::Variant::VARIANT;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, GetForegroundWindow, GetWindow, GetWindowLongPtrW, IsWindow, SetWindowLongPtrW, SetWindowPos, ShowWindow, GWL_STYLE, GW_CHILD, GW_HWNDNEXT, HWND_TOP, SWP_FRAMECHANGED,
        SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SWP_SHOWWINDOW, SW_HIDE, WINDOW_EX_STYLE, WS_CHILD, WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_VISIBLE,
    };

    const LOCALE_USER_DEFAULT: u32 = 0x0400;

    type AtlInit = unsafe extern "system" fn() -> BOOL;
    type AtlControl = unsafe extern "system" fn(HWND, *mut *mut c_void) -> HRESULT;

    struct Session {
        /// The app window our screen sits in.
        parent: HWND,
        hwnd: HWND,
        ax: IDispatch,
        opened: Instant,
        /// The remote size and scale asked for, and the ones last accepted by the server.
        wanted: (i32, i32, u32),
        applied: (i32, i32, u32),
    }

    type Key = (String, String);

    thread_local! {
        /// Open screens by (app window, host id). Only the UI thread touches it, and never across a COM call
        /// (the control may run a message loop, which can bring another command in here).
        static SESSIONS: RefCell<HashMap<Key, Session>> = RefCell::new(HashMap::new());
    }

    fn key(window: &str, id: &str) -> Key {
        (window.to_string(), id.to_string())
    }

    /// atl.dll from System32 only (never from the folder the program sits in).
    fn atl() -> Result<AtlControl, String> {
        // SAFETY: both functions are called with the signatures atl.h declares for them.
        unsafe {
            let dll = LoadLibraryExW(w!("atl.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32).map_err(|e| format!("atl.dll 을 열지 못했습니다: {e}"))?;
            let init = GetProcAddress(dll, s!("AtlAxWinInit")).ok_or("atl.dll 에 AtlAxWinInit 이 없습니다")?;
            let get = GetProcAddress(dll, s!("AtlAxGetControl")).ok_or("atl.dll 에 AtlAxGetControl 이 없습니다")?;
            let init: AtlInit = std::mem::transmute(init);
            if !init().as_bool() {
                return Err("ActiveX 창을 준비하지 못했습니다".into());
            }
            Ok(std::mem::transmute::<unsafe extern "system" fn() -> isize, AtlControl>(get))
        }
    }

    /// The web page's window is made without `WS_CLIPSIBLINGS`, so it paints over anything laid on top of it. Give it
    /// (and every other child of the app window) the style, so it leaves our screen alone.
    fn make_room(parent: HWND, ours: HWND) {
        // SAFETY: windows of this thread; a handle that just went away only makes the calls fail.
        unsafe {
            let mut next = GetWindow(parent, GW_CHILD).ok();
            while let Some(w) = next {
                next = GetWindow(w, GW_HWNDNEXT).ok();
                if w == ours {
                    continue;
                }
                let style = GetWindowLongPtrW(w, GWL_STYLE);
                let wanted = style | WS_CLIPSIBLINGS.0 as isize;
                if wanted != style {
                    SetWindowLongPtrW(w, GWL_STYLE, wanted);
                    let _ = SetWindowPos(w, None, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
                }
            }
        }
    }

    fn call(obj: &IDispatch, name: &str, flags: DISPATCH_FLAGS, mut args: Vec<VARIANT>) -> Result<VARIANT, String> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let names = [PCWSTR(wide.as_ptr())];
        let fail = |e: windows::core::Error| format!("원격 데스크톱 컨트롤 {name}: {e}");
        let mut id = 0i32;
        args.reverse(); // IDispatch takes the arguments last first
        let put = flags == DISPATCH_PROPERTYPUT;
        let mut named = DISPID_PROPERTYPUT;
        let params = DISPPARAMS {
            rgvarg: if args.is_empty() { null_mut() } else { args.as_mut_ptr() },
            rgdispidNamedArgs: if put { &mut named } else { null_mut() },
            cArgs: args.len() as u32,
            cNamedArgs: u32::from(put),
        };
        let mut out = VARIANT::default();
        // SAFETY: `wide`, `args` and `named` live until both calls have returned.
        unsafe {
            obj.GetIDsOfNames(&GUID::zeroed(), names.as_ptr(), 1, LOCALE_USER_DEFAULT, &mut id).map_err(fail)?;
            obj.Invoke(id, &GUID::zeroed(), LOCALE_USER_DEFAULT, flags, &params, Some(&mut out), None, None).map_err(fail)?;
        }
        Ok(out)
    }

    fn put(obj: &IDispatch, name: &str, v: impl Into<VARIANT>) -> Result<(), String> {
        call(obj, name, DISPATCH_PROPERTYPUT, vec![v.into()]).map(drop)
    }

    fn get_int(obj: &IDispatch, name: &str) -> Result<i32, String> {
        let v = call(obj, name, DISPATCH_PROPERTYGET, Vec::new())?;
        i32::try_from(&v).map_err(|e| e.to_string())
    }

    fn get_object(obj: &IDispatch, name: &str) -> Result<IDispatch, String> {
        let v = call(obj, name, DISPATCH_PROPERTYGET, Vec::new())?;
        IDispatch::try_from(&v).map_err(|e| e.to_string())
    }

    fn text(s: &str) -> VARIANT {
        VARIANT::from(BSTR::from(s))
    }

    fn setup(ax: &IDispatch, h: &RdpHost, area: Area) -> Result<(), String> {
        let (dw, dh) = area.desktop();
        put(ax, "Server", text(&h.host))?;
        if !h.user.is_empty() {
            put(ax, "UserName", text(&h.user))?;
        }
        if !h.domain.is_empty() {
            put(ax, "Domain", text(&h.domain))?;
        }
        put(ax, "DesktopWidth", dw)?;
        put(ax, "DesktopHeight", dh)?;
        let _ = put(ax, "ColorDepth", 32i32);
        let adv = get_object(ax, "AdvancedSettings9").or_else(|_| get_object(ax, "AdvancedSettings7"))?;
        put(&adv, "RDPPort", i32::from(h.port))?;
        // network level authentication (what current Windows asks for) is off unless switched on
        put(&adv, "EnableCredSspSupport", true)?;
        // 2: warn when the PC cannot prove who it is, as mstsc does
        let _ = put(&adv, "AuthenticationLevel", 2u32);
        let _ = put(&adv, "SmartSizing", true);
        let _ = put(&adv, "RedirectClipboard", true);
        if let Some(pw) = &h.password {
            put(&adv, "ClearTextPassword", text(pw.expose()))?;
        }
        Ok(())
    }

    pub fn open(parent: isize, window: &str, h: &RdpHost, area: Area) -> Result<(), String> {
        close(window, &h.id);
        let get_control = atl()?;
        let (x, y, cw, ch) = area.pixels();
        // SAFETY: `parent` is the live app window; the window text is the control's class id, which AtlAxWin creates.
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("AtlAxWin"),
                w!("{8B918B82-7985-4C24-89DF-C33AD2BBFBCD}"), // MsRdpClient9NotSafeForScripting
                WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN,
                x,
                y,
                cw,
                ch,
                Some(HWND(parent as *mut c_void)),
                None,
                None,
                None,
            )
        }
        .map_err(|e| format!("원격 화면 창을 만들지 못했습니다: {e}"))?;
        let parent = HWND(parent as *mut c_void);
        make_room(parent, hwnd);
        // SAFETY: our own window.
        unsafe {
            let _ = SetWindowPos(hwnd, Some(HWND_TOP), x, y, cw, ch, SWP_NOACTIVATE | SWP_SHOWWINDOW);
        }
        let made = (|| {
            let mut raw: *mut c_void = null_mut();
            // SAFETY: on success `raw` is an IUnknown with a reference that is now ours.
            let ax: IDispatch = unsafe {
                get_control(hwnd, &mut raw).ok().map_err(|e| format!("원격 데스크톱 컨트롤을 만들지 못했습니다: {e}"))?;
                if raw.is_null() {
                    return Err("원격 데스크톱 컨트롤을 만들지 못했습니다".to_string());
                }
                IUnknown::from_raw(raw).cast().map_err(|e| format!("원격 데스크톱 컨트롤을 만들지 못했습니다: {e}"))?
            };
            setup(&ax, h, area)?;
            call(&ax, "Connect", DISPATCH_METHOD, Vec::new())?;
            Ok(ax)
        })();
        match made {
            Ok(ax) => {
                let wanted = area.display();
                // at 100 % the size given above is already right; otherwise the scale is sent once logged in
                let applied = if wanted.2 == 100 { wanted } else { (0, 0, 0) };
                SESSIONS.with(|m| m.borrow_mut().insert(key(window, &h.id), Session { parent, hwnd, ax, opened: Instant::now(), wanted, applied }));
                Ok(())
            }
            Err(e) => {
                // SAFETY: our own window.
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                Err(e)
            }
        }
    }

    pub fn place(window: &str, id: &str, area: Area, visible: bool) {
        let hwnd = SESSIONS.with(|m| {
            m.borrow_mut().get_mut(&key(window, id)).map(|s| {
                if visible {
                    s.wanted = area.display();
                }
                (s.parent, s.hwnd)
            })
        });
        let Some((parent, hwnd)) = hwnd else { return };
        if visible {
            make_room(parent, hwnd);
        }
        // SAFETY: a window of ours (a stale handle only makes the call fail).
        unsafe {
            if visible {
                let (x, y, cw, ch) = area.pixels();
                let _ = SetWindowPos(hwnd, Some(HWND_TOP), x, y, cw, ch, SWP_NOACTIVATE | SWP_SHOWWINDOW);
            } else {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
        }
    }

    /// Is our app window in front, with a key or mouse input in the last few seconds? (The page looks about once a second.)
    fn used(parent: HWND) -> bool {
        let mut last = LASTINPUTINFO { cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32, dwTime: 0 };
        // SAFETY: `last` is a LASTINPUTINFO with its size filled in.
        unsafe { GetForegroundWindow() == parent && GetLastInputInfo(&mut last).as_bool() && GetTickCount().wrapping_sub(last.dwTime) < 5_000 }
    }

    pub fn state(window: &str, id: &str) -> State {
        let k = key(window, id);
        let found = SESSIONS.with(|m| m.borrow().get(&k).map(|s| (s.parent, s.ax.clone(), s.opened, s.wanted, s.applied)));
        let Some((parent, ax, opened, wanted, applied)) = found else { return State { state: "closed", reason: 0, in_use: false } };
        match get_int(&ax, "Connected") {
            Ok(1) => {
                if wanted != applied {
                    // refused until the login has finished: it is simply tried again at the next look
                    let (w, h, scale) = wanted;
                    let mm = |px: i32| ((f64::from(px) * 25.4 / (96.0 * f64::from(scale) / 100.0)).round() as u32).clamp(10, 10000);
                    let args = vec![
                        VARIANT::from(w as u32),
                        VARIANT::from(h as u32),
                        VARIANT::from(mm(w)),
                        VARIANT::from(mm(h)),
                        VARIANT::from(0u32),
                        VARIANT::from(scale),
                        VARIANT::from(100u32),
                    ];
                    if call(&ax, "UpdateSessionDisplaySettings", DISPATCH_METHOD, args).is_ok() {
                        SESSIONS.with(|m| {
                            if let Some(s) = m.borrow_mut().get_mut(&k) {
                                s.applied = wanted;
                            }
                        });
                    }
                }
                State { state: "connected", reason: 0, in_use: used(parent) }
            }
            Ok(0) if opened.elapsed() > Duration::from_secs(2) => State { state: "closed", reason: get_int(&ax, "ExtendedDisconnectReason").unwrap_or(0), in_use: false },
            Ok(_) => State { state: "connecting", reason: 0, in_use: used(parent) },
            Err(_) => State { state: "closed", reason: 0, in_use: false },
        }
    }

    fn end(s: Session) {
        if get_int(&s.ax, "Connected").is_ok_and(|c| c != 0) {
            let _ = call(&s.ax, "Disconnect", DISPATCH_METHOD, Vec::new());
        }
        let Session { hwnd, ax, .. } = s;
        drop(ax);
        // SAFETY: our own window, if the app window that held it is still there.
        unsafe {
            if IsWindow(Some(hwnd)).as_bool() {
                let _ = DestroyWindow(hwnd);
            }
        }
    }

    fn close_where(pred: impl Fn(&Key) -> bool) {
        let gone: Vec<Session> = SESSIONS.with(|m| {
            let mut m = m.borrow_mut();
            let keys: Vec<Key> = m.keys().filter(|k| pred(k)).cloned().collect();
            keys.iter().filter_map(|k| m.remove(k)).collect()
        });
        for s in gone {
            end(s);
        }
    }

    pub fn close(window: &str, id: &str) {
        close_where(|k| k.0 == window && k.1 == id);
    }

    pub fn close_window(window: &str) {
        close_where(|k| k.0 == window);
    }

    pub fn close_all() {
        close_where(|_| true);
    }

    /// How many remote screens are open (main thread only, like everything here).
    pub fn count() -> usize {
        SESSIONS.with(|m| m.borrow().len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area(w: f64, h: f64, ratio: f64) -> Area {
        Area { x: 10.0, y: 20.0, width: w, height: h, ratio, fixed_width: 0, fixed_height: 0 }
    }

    #[test]
    fn page_pixels_become_screen_pixels_and_a_size_rdp_accepts() {
        assert_eq!(area(801.0, 600.0, 1.0).pixels(), (10, 20, 801, 600));
        assert_eq!(area(801.0, 600.0, 1.0).desktop(), (800, 600));
        assert_eq!(area(800.0, 600.0, 1.5).pixels(), (15, 30, 1200, 900));
        assert_eq!(area(50.0, 20000.0, 1.0).desktop(), (200, 8192));
        assert_eq!(area(800.0, 600.0, 1.25).scale(), 125);
        assert_eq!(area(800.0, 600.0, f64::NAN).scale(), 100);
        let chosen = Area { fixed_width: 1920, fixed_height: 1080, ..area(800.0, 450.0, 1.5) };
        assert_eq!(chosen.display(), (1920, 1080, 100));
        assert_eq!(chosen.pixels(), (15, 30, 1200, 675));
    }
}
