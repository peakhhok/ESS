use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use windows_sys::Win32::Foundation::{GlobalFree, HWND};
use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard, RegisterClipboardFormatW, SetClipboardData};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use zeroize::Zeroizing;

const CF_UNICODETEXT: u32 = 13;

/// Formats that tell Windows and clipboard managers to leave the content alone. Each takes a DWORD 0.
const PRIVATE: [&str; 3] = ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"];

/// The clipboard's sequence number right after our latest secret; 0 when there is none.
static OURS: AtomicU32 = AtomicU32::new(0);

/// The clipboard, held open until dropped.
struct Open;

impl Open {
    fn new(owner: HWND) -> Result<Open, String> {
        // another program may be holding it for a moment
        for _ in 0..10 {
            if unsafe { OpenClipboard(owner) } != 0 {
                return Ok(Open);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err("클립보드를 다른 프로그램이 쓰고 있습니다".into())
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        unsafe { CloseClipboard() };
    }
}

/// Put one format on the open, emptied clipboard.
fn put(format: u32, bytes: &[u8]) -> Result<(), String> {
    let failed = || "클립보드에 쓰지 못했습니다".to_string();
    unsafe {
        let mem = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
        if mem.is_null() {
            return Err(failed());
        }
        let at = GlobalLock(mem);
        if at.is_null() {
            GlobalFree(mem);
            return Err(failed());
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), at.cast::<u8>(), bytes.len());
        GlobalUnlock(mem);
        // on success the system owns the memory
        if SetClipboardData(format, mem).is_null() {
            GlobalFree(mem);
            return Err(failed());
        }
    }
    Ok(())
}

/// Copy `text` as a secret and take it off again after `keep`, unless something else was copied since.
/// `owner` is the window doing the copying (0 for none).
pub fn copy_secret(owner: isize, text: &str, keep: Duration) -> Result<bool, String> {
    let wide: Zeroizing<Vec<u16>> = Zeroizing::new(text.encode_utf16().chain([0]).collect());
    let bytes: Zeroizing<Vec<u8>> = Zeroizing::new(wide.iter().flat_map(|c| c.to_le_bytes()).collect());
    {
        let _open = Open::new(owner as HWND)?;
        if unsafe { EmptyClipboard() } == 0 {
            return Err("클립보드를 비우지 못했습니다".into());
        }
        // the marks go on first, so a watcher sees them together with the text
        for name in PRIVATE {
            let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
            let id = unsafe { RegisterClipboardFormatW(name.as_ptr()) };
            put(id, &0u32.to_le_bytes())?;
        }
        put(CF_UNICODETEXT, &bytes)?;
    }
    let ours = unsafe { GetClipboardSequenceNumber() };
    OURS.store(ours, Ordering::SeqCst);
    std::thread::spawn(move || {
        std::thread::sleep(keep);
        clear(ours);
    });
    Ok(true)
}

fn clear(ours: u32) -> bool {
    // a newer secret has its own timer
    if ours == 0 || OURS.load(Ordering::SeqCst) != ours {
        return false;
    }
    let Ok(_open) = Open::new(std::ptr::null_mut()) else { return false };
    // looked at while the clipboard is held, so nothing can be copied in between
    let still = unsafe { GetClipboardSequenceNumber() } == ours;
    let _ = OURS.compare_exchange(ours, 0, Ordering::SeqCst, Ordering::SeqCst);
    still && unsafe { EmptyClipboard() } != 0
}

/// Take our latest secret off the clipboard now, if it is still there (when the app closes).
pub fn clear_if_ours() -> bool {
    clear(OURS.load(Ordering::SeqCst))
}
