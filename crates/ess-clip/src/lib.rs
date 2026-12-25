//! Copying a secret: left out of the Windows clipboard history and cloud sync, and taken off the
//! clipboard again after a while. Elsewhere [`copy_secret`] does nothing and says so.

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::{clear_if_ours, copy_secret};

/// Not available here: `Ok(false)`, and the caller copies the ordinary way.
#[cfg(not(windows))]
pub fn copy_secret(_owner: isize, _text: &str, _keep: std::time::Duration) -> Result<bool, String> {
    Ok(false)
}

#[cfg(not(windows))]
pub fn clear_if_ours() -> bool {
    false
}
