//! On a real Windows clipboard. It replaces what is there, so it runs only when asked:
//! `cargo test -p ess-clip -- --ignored`
#![cfg(windows)]

use ess_clip::{clear_if_ours, copy_secret};
use std::time::Duration;
use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW, SetClipboardData};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};

const CF_UNICODETEXT: u32 = 13;

fn open() {
    for _ in 0..50 {
        if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("the clipboard stays busy");
}

fn text() -> Option<String> {
    open();
    let got = unsafe {
        let mem = GetClipboardData(CF_UNICODETEXT);
        (!mem.is_null()).then(|| {
            let at = GlobalLock(mem).cast::<u16>();
            let mut n = 0;
            while *at.add(n) != 0 {
                n += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(at, n));
            GlobalUnlock(mem);
            s
        })
    };
    unsafe { CloseClipboard() };
    got
}

/// What another program copying something ordinary does.
fn copy_ordinary(s: &str) {
    let wide: Vec<u16> = s.encode_utf16().chain([0]).collect();
    open();
    unsafe {
        EmptyClipboard();
        let mem = GlobalAlloc(GMEM_MOVEABLE, wide.len() * 2);
        std::ptr::copy_nonoverlapping(wide.as_ptr(), GlobalLock(mem).cast::<u16>(), wide.len());
        GlobalUnlock(mem);
        assert!(!SetClipboardData(CF_UNICODETEXT, mem).is_null());
        CloseClipboard();
    }
}

fn has(name: &str) -> bool {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    unsafe { IsClipboardFormatAvailable(RegisterClipboardFormatW(name.as_ptr())) != 0 }
}

#[test]
#[ignore = "replaces what is on this computer's clipboard"]
fn a_secret_is_marked_private_and_taken_back() {
    // marked, readable, gone after its time
    assert!(copy_secret(0, "s3cret-비밀", Duration::from_millis(700)).unwrap());
    assert_eq!(text().as_deref(), Some("s3cret-비밀"));
    for f in ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"] {
        assert!(has(f), "{f}");
    }
    std::thread::sleep(Duration::from_millis(2000));
    assert_eq!(text(), None, "taken off after its time");

    // something copied afterwards is left alone
    assert!(copy_secret(0, "s3cret", Duration::from_millis(700)).unwrap());
    copy_ordinary("ordinary");
    std::thread::sleep(Duration::from_millis(2000));
    assert_eq!(text().as_deref(), Some("ordinary"));
    assert!(!clear_if_ours());

    // closing the app takes it off at once
    assert!(copy_secret(0, "s3cret", Duration::from_secs(60)).unwrap());
    assert!(clear_if_ours());
    assert_eq!(text(), None);
}
