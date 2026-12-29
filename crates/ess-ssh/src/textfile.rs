//! Reading and saving a small text file over SFTP for the built-in editor.
//!
//! Guard rails: only regular UTF-8 text up to [`MAX_EDIT_BYTES`] is opened (a file in another
//! encoding would be silently damaged by a save); the save refuses when the file changed on the
//! server since it was opened; the file is rewritten in place so owner, group, mode and links stay
//! as they were, and only when a copy beside it has shown there is room; a one-deep backup (`name.ess-bak`, same mode) can be kept next to it.

use crate::browse::{check_name, Browser};
use crate::sftp::{join, sftp_err};
use ess_core::{Error, Result};
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Larger files are not opened in the editor.
pub const MAX_EDIT_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct TextFile {
    /// The text, with every line break as `\n` (see `crlf`).
    pub content: String,
    pub size: u64,
    /// Modification time (Unix seconds) when it was read; sent back to detect changes on save.
    pub mtime: Option<u32>,
    pub mode: Option<u32>,
    /// Could not be opened for writing (permissions, read-only file system).
    pub readonly: bool,
    /// Every line break in the file is CRLF: the editor shows LF and the save puts CRLF back.
    pub crlf: bool,
    /// CRLF, LF and/or lone CR are mixed: a save would make them all LF.
    pub mixed_eol: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SaveOutcome {
    /// False when nothing was written because the file changed on the server (see `conflict`).
    pub saved: bool,
    pub conflict: bool,
    pub size: u64,
    pub mtime: Option<u32>,
    /// Name of the backup file written next to it, if one was asked for.
    pub backup: Option<String>,
}

/// One save from the editor.
#[derive(Debug, Clone, Copy)]
pub struct SaveRequest<'a> {
    pub dir: &'a str,
    pub name: &'a str,
    pub content: &'a str,
    /// The file as it was when the editor opened it.
    pub seen: Seen,
    /// Put CRLF line breaks back (the file was CRLF when opened).
    pub crlf: bool,
    /// Write even if the file changed (or vanished) since it was opened.
    pub force: bool,
    /// Keep the previous content next to it as `name.ess-bak`.
    pub backup: bool,
}

/// What the file looked like when the editor opened it.
#[derive(Debug, Clone, Copy)]
pub struct Seen {
    pub size: u64,
    pub mtime: Option<u32>,
}

fn edit_err(msg: &str) -> Error {
    Error::Invalid(msg.to_string())
}

impl Browser {
    pub async fn read_text(&self, dir: &str, name: &str) -> Result<TextFile> {
        check_name(name)?;
        let path = join(dir, name);
        // `metadata` follows a link: editing a link edits what it points at, like any editor.
        let meta = self.sftp.metadata(path.clone()).await.map_err(sftp_err)?;
        if meta.is_dir() {
            return Err(edit_err("폴더는 편집할 수 없습니다"));
        }
        if !meta.is_regular() {
            return Err(edit_err("일반 파일이 아니라서 편집할 수 없습니다 (장치·소켓 등)"));
        }
        let size = meta.len();
        if size > MAX_EDIT_BYTES {
            return Err(Error::Invalid(format!(
                "{:.1} MB 파일은 편집기로 열 수 없습니다 (최대 {} MB). 받아서 열어 주세요",
                size as f64 / 1_048_576.0,
                MAX_EDIT_BYTES / 1_048_576
            )));
        }
        let mut file = self.sftp.open_with_flags(path.clone(), OpenFlags::READ).await.map_err(sftp_err)?;
        let mut data = Vec::with_capacity(size as usize);
        (&mut file).take(MAX_EDIT_BYTES + 1).read_to_end(&mut data).await.map_err(sftp_err)?;
        let _ = file.shutdown().await;
        if data.len() as u64 > MAX_EDIT_BYTES {
            return Err(edit_err("파일이 편집기에서 열 수 있는 크기를 넘었습니다"));
        }
        if data.contains(&0) {
            return Err(edit_err("텍스트 파일이 아닙니다 (바이너리). 받아서 열어 주세요"));
        }
        let text = String::from_utf8(data)
            .map_err(|_| edit_err("UTF-8 텍스트가 아닙니다. 다른 인코딩(EUC-KR 등)은 저장할 때 글자가 깨지므로 열지 않습니다"))?;

        // Opening for write (without truncating) tells us whether a save could work at all.
        let readonly = match self.sftp.open_with_flags(path, OpenFlags::READ | OpenFlags::WRITE).await {
            Ok(mut f) => {
                let _ = f.shutdown().await;
                false
            }
            Err(_) => true,
        };

        let crlf_n = text.matches("\r\n").count();
        let lf_n = text.matches('\n').count();
        let lone_cr = text.replace("\r\n", "").contains('\r');
        let all_crlf = crlf_n > 0 && crlf_n == lf_n && !lone_cr;
        let mixed_eol = !all_crlf && (crlf_n > 0 || lone_cr);
        let content = if all_crlf { text.replace("\r\n", "\n") } else { text };
        Ok(TextFile {
            content,
            size,
            mtime: meta.mtime,
            mode: meta.permissions.map(|m| m & 0o7777),
            readonly,
            crlf: all_crlf,
            mixed_eol,
        })
    }

    /// Save `req.content` over `req.name` in `req.dir`. Unless `req.force`, a file that differs from
    /// what the editor opened (`req.seen`) is left alone and reported as a conflict.
    pub async fn write_text(&self, req: &SaveRequest<'_>) -> Result<SaveOutcome> {
        let SaveRequest { dir, name, content, seen, crlf, force, backup } = *req;
        check_name(name)?;
        let path = join(dir, name);
        let bytes: Vec<u8> = if crlf { content.replace("\r\n", "\n").replace('\n', "\r\n").into_bytes() } else { content.as_bytes().to_vec() };
        if bytes.len() as u64 > MAX_EDIT_BYTES {
            return Err(edit_err("내용이 편집기에서 저장할 수 있는 크기를 넘었습니다"));
        }
        let current = self.sftp.metadata(path.clone()).await.ok();
        match &current {
            Some(m) if !force && (m.len() != seen.size || m.mtime != seen.mtime) => {
                return Ok(SaveOutcome { saved: false, conflict: true, size: m.len(), mtime: m.mtime, backup: None });
            }
            Some(m) if !m.is_regular() => return Err(edit_err("일반 파일이 아니라서 저장할 수 없습니다")),
            None if !force => return Err(edit_err("파일이 서버에서 사라졌습니다. 그래도 저장하려면 '덮어쓰기'를 선택하세요")),
            _ => {}
        }

        // The file is emptied before it is rewritten, so a full disk would leave half a file. A copy beside it shows
        // first that there is room (a folder where none can be made is left to the write itself).
        let room = join(dir, &format!(".ess-room.{:x}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)));
        let mut backup_name = None;
        if let (true, Some(m)) = (backup, &current) {
            let bak = format!("{name}.ess-bak");
            check_name(&bak)?;
            let bak_path = join(dir, &bak);
            let original = self.sftp.read(path.clone()).await.map_err(sftp_err)?;
            if original.len() as u64 > MAX_EDIT_BYTES * 2 {
                return Err(edit_err("백업을 만들기에는 파일이 너무 커졌습니다"));
            }
            // The backup is written beside the old one and only then takes its name: a failed write keeps the old
            // backup. A new file with the original's mode is created exclusively (never written through a leftover
            // link; a 0600 secret must not get a world-readable copy).
            let attrs = FileAttributes { permissions: m.permissions.map(|p| p & 0o777), ..Default::default() };
            self.write_new(&room, &original, attrs).await.map_err(|e| Error::Remote(format!("백업 파일을 만들지 못했습니다 ({bak}): {e}. 파일은 바꾸지 않았습니다")))?;
            if !matches!(self.sftp.posix_rename(room.clone(), bak_path.clone()).await, Ok(true)) {
                if self.sftp.symlink_metadata(bak_path.clone()).await.is_ok() {
                    self.sftp.remove_file(bak_path.clone()).await.map_err(|e| Error::Remote(format!("백업 파일을 갱신하지 못했습니다: {e}")))?;
                }
                self.sftp.rename(room.clone(), bak_path.clone()).await.map_err(|e| Error::Remote(format!("백업 파일을 갱신하지 못했습니다: {e}")))?;
            }
            backup_name = Some(bak);
        }

        let attrs = FileAttributes { permissions: Some(0o600), ..Default::default() };
        match self.write_new(&room, &bytes, attrs).await {
            Ok(()) => {
                let _ = self.sftp.remove_file(room.clone()).await;
            }
            Err(russh_sftp::client::error::Error::Status(s)) if s.status_code == StatusCode::PermissionDenied => {}
            Err(e) => return Err(Error::Remote(format!("저장하지 못했습니다: 서버에 쓸 공간이 없는 것 같습니다 ({e}). 파일은 바꾸지 않았습니다"))),
        }

        let mut flags = OpenFlags::WRITE | OpenFlags::TRUNCATE;
        if current.is_none() {
            flags |= OpenFlags::CREATE;
        }
        let mut f = self.sftp.open_with_flags(path.clone(), flags).await.map_err(sftp_err)?;
        let wrote = async {
            f.write_all(&bytes).await?;
            f.shutdown().await
        }
        .await;
        if let Err(e) = wrote {
            let hint = backup_name.as_deref().map(|b| format!(" (원본은 {b} 로 남겨 두었습니다)")).unwrap_or_default();
            return Err(Error::Remote(format!("저장하다 실패했습니다: {e}{hint}")));
        }
        let after = self.sftp.metadata(path).await.map_err(sftp_err)?;
        Ok(SaveOutcome { saved: true, conflict: false, size: after.len(), mtime: after.mtime, backup: backup_name })
    }

    /// Write `bytes` to a file that does not exist yet; nothing is left behind when that fails.
    async fn write_new(&self, path: &str, bytes: &[u8], attrs: FileAttributes) -> std::result::Result<(), russh_sftp::client::error::Error> {
        let mut f = self.sftp.open_with_flags_and_attributes(path.to_string(), OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE, attrs).await?;
        let wrote = async {
            f.write_all(bytes).await?;
            f.shutdown().await
        }
        .await;
        if let Err(e) = wrote {
            let _ = self.sftp.remove_file(path.to_string()).await;
            return Err(russh_sftp::client::error::Error::IO(e.to_string()));
        }
        Ok(())
    }
}
