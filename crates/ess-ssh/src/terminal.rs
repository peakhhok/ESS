//! Interactive shell sessions (PTY) for the built-in terminal. The GUI renders the
//! byte stream (e.g. with xterm.js) and feeds keystrokes back; the private key
//! stays inside this process.

use crate::conn::{connect, remote};
use crate::cwd::{ensure_installed, Tracking};
use crate::vi::{probe as probe_vi, ViState};
use crate::Timeouts;
use ess_core::model::{Hop, KeyEntry, Server};
use ess_core::{Error, Result};
use russh::ChannelMsg;
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalEvent {
    /// Output bytes (stdout + stderr merged by the PTY).
    Data(Vec<u8>),
    /// The remote shell exited.
    Exit(Option<u32>),
    /// The session ended (always the last event).
    Closed,
}

pub(crate) enum Cmd {
    Write(Vec<u8>),
    Resize(u16, u16),
    /// A serial line break (the way a Cisco switch is interrupted into its boot loader). Means nothing over SSH.
    Break,
    Close,
}

#[derive(Clone)]
pub struct TerminalHandle {
    tx: mpsc::Sender<Cmd>,
}

impl TerminalHandle {
    pub async fn write(&self, bytes: Vec<u8>) -> Result<()> {
        self.tx.send(Cmd::Write(bytes)).await.map_err(|_| Error::Remote("session closed".into()))
    }
    pub async fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        self.tx.send(Cmd::Resize(cols, rows)).await.map_err(|_| Error::Remote("session closed".into()))
    }
    pub async fn close(&self) {
        let _ = self.tx.send(Cmd::Close).await;
    }
    /// Send a break on a serial line (no effect on an SSH session).
    pub async fn send_break(&self) -> Result<()> {
        self.tx.send(Cmd::Break).await.map_err(|_| Error::Remote("session closed".into()))
    }
    pub(crate) fn from_sender(tx: mpsc::Sender<Cmd>) -> Self {
        Self { tx }
    }
}

/// Open a login shell with a PTY. Returns a handle for input and a receiver of events.
pub async fn open_terminal(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    cols: u16,
    rows: u16,
    timeouts: Timeouts,
) -> Result<(TerminalHandle, mpsc::Receiver<TerminalEvent>)> {
    let o = open_terminal_with(server, key, via, cols, rows, timeouts, OpenOptions::default()).await?;
    Ok((o.handle, o.events))
}

/// Optional extra steps when a terminal opens. All of them are best effort and never fail the connection.
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenOptions {
    /// Install the folder-tracking block first if it is missing (idempotent).
    pub ensure_tracking: bool,
    /// Look (read-only) at whether the server's `vi` runs in Vi-compatible mode.
    pub probe_vi: bool,
    /// If it does, create `~/.vimrc` right away (only when no vim config exists). Needs `probe_vi`.
    pub fix_vi: bool,
}

/// A terminal that was just opened.
pub struct OpenedTerminal {
    pub handle: TerminalHandle,
    pub events: mpsc::Receiver<TerminalEvent>,
    /// What happened with folder tracking (`Skipped` unless it was requested).
    pub tracking: Tracking,
    /// The server's `vi` state (`Skipped` unless it was requested).
    pub vi: ViState,
}

/// Like [`open_terminal`], plus the optional steps in [`OpenOptions`]. They run over the same
/// authenticated connection *before* the shell starts, so even the first prompt reports its
/// directory, and none of them can make the connection fail.
pub async fn open_terminal_with(
    server: &Server,
    key: &KeyEntry,
    via: &[Hop],
    cols: u16,
    rows: u16,
    timeouts: Timeouts,
    options: OpenOptions,
) -> Result<OpenedTerminal> {
    let session = connect(server, key, via, timeouts.connect, true).await?;
    let tracking = if options.ensure_tracking { ensure_installed(&session).await } else { Tracking::Skipped };
    let vi = if options.probe_vi { probe_vi(&session, options.fix_vi).await } else { ViState::Skipped };
    let mut ch = crate::executor::open_session(&session).await.map_err(remote)?;
    ch.request_pty(true, "xterm-256color", cols as u32, rows as u32, 0, 0, &[]).await.map_err(remote)?;
    ch.request_shell(true).await.map_err(remote)?;

    let (cmd_tx, mut cmd_rx) = mpsc::channel::<Cmd>(256);
    let (ev_tx, ev_rx) = mpsc::channel::<TerminalEvent>(256);

    tokio::spawn(async move {
        let _keep_alive = session; // dropping the handle would tear the connection down
        // The first reply on the channel answers the pty request, the second one the shell request.
        let mut pty_reply_pending = true;
        loop {
            tokio::select! {
                cmd = cmd_rx.recv() => match cmd {
                    Some(Cmd::Write(b)) => { if ch.data(&b[..]).await.is_err() { break; } }
                    Some(Cmd::Resize(c, r)) => { let _ = ch.window_change(c as u32, r as u32, 0, 0).await; }
                    Some(Cmd::Break) => {}
                    Some(Cmd::Close) | None => break,
                },
                msg = ch.wait() => match msg {
                    Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                        if ev_tx.send(TerminalEvent::Data(data.to_vec())).await.is_err() { break; }
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        let _ = ev_tx.send(TerminalEvent::Exit(Some(exit_status))).await;
                    }
                    Some(ChannelMsg::Success) if pty_reply_pending => pty_reply_pending = false,
                    Some(ChannelMsg::Failure) if pty_reply_pending => {
                        // e.g. a login certificate without `permit-pty`: the shell still starts, but with no tty,
                        // so there is no prompt and no line editing. Say so instead of showing a mute terminal.
                        pty_reply_pending = false;
                        let note = "\r\n\x1b[33m[ESS] The server refused to give this session a terminal (PTY), so there is no prompt or line editing. \
                                    서버가 터미널(PTY) 할당을 거부했습니다. 로그인 인증서에 permit-pty 가 없거나 서버 설정이 막고 있는지 확인하세요.\x1b[0m\r\n";
                        if ev_tx.send(TerminalEvent::Data(note.as_bytes().to_vec())).await.is_err() { break; }
                    }
                    Some(_) => {}
                    None => break,
                },
            }
        }
        let _ = ch.close().await;
        let _ = _keep_alive.disconnect(russh::Disconnect::ByApplication, "", "en").await;
        let _ = ev_tx.send(TerminalEvent::Closed).await;
    });

    Ok(OpenedTerminal { handle: TerminalHandle { tx: cmd_tx }, events: ev_rx, tracking, vi })
}
